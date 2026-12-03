"""Profile connection setup and connect_target entrypoint."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import PROFILE_NAME_RE, load_config, load_secrets
from ..logger import log_entry, run_logged
from ..net import UplinkRoute, parse_managed_rules
from ..providers import l2tp
from .bypass import _ensure_bypass_for_prefixes, _resolve_profile_server_ip
from .env import detect_environment
from .firewall import _normalize_existing_rule
from .l2tp_nat import prepare_connect_l2tp_nat
from .profile_connect import _connect_single_profile
from .routes_sync import sync_routes_locked
from .runtime_state import _update_desired_profiles
from .state import CTRL_LOCK_FILE, ROUTES_LOCK_FILE, _eng, _load_tracked_prefs, _lock, _rt_dir
from .trace import clear_trace_stage, finalize_connect_trace, init_connect_trace, set_trace_stage, update_connect_step


def _resolve_targets(cfg: dict[str, Any], target: str, for_up: bool) -> list[str]:
    cleaned = target.strip().lower()
    if cleaned == "all":
        if for_up:
            return [n for n, p in cfg["profiles"].items() if p["enabled"] and p.get("default_connect", True)]
        return list(cfg["profiles"].keys())
    if not PROFILE_NAME_RE.match(cleaned) or cleaned not in cfg["profiles"]:
        raise ValueError(f"Unknown VPN profile: {target}")
    return [cleaned]


def _setup_connect_bypass(cfg: dict[str, Any], names: list[str], uplink: UplinkRoute, bypass_pref: int) -> dict[str, str]:
    resolved_map: dict[str, str] = {}
    if not cfg["routing"].get("bypass_proxy_servers", True):
        return resolved_map
    for n in names:
        if cfg["profiles"][n]["enabled"]:
            try:
                ip = _resolve_profile_server_ip(cfg["profiles"][n])
                resolved_map[cfg["profiles"][n]["server"]] = ip
            except Exception as exc:
                log_entry("WARN", "dns", f"Failed resolving {cfg['profiles'][n]['server']}: {exc}", profile=n)
    bypass_prefixes = list(resolved_map.values()) + list(cfg["routing"].get("bypass_extra_cidrs", []))
    if not bypass_prefixes:
        return resolved_map
    _ensure_bypass_for_prefixes(bypass_prefixes, uplink, bypass_pref)
    with _lock(_rt_dir() / ROUTES_LOCK_FILE.name):
        res = run_logged(["ip", "-4", "rule", "show"], check=False, log_success=False)
        tracked = _load_tracked_prefs(cfg["routing"]) | {bypass_pref}
        existing_norms = {_normalize_existing_rule(toks) for toks in (parse_managed_rules(res.stdout, tracked) if res.returncode == 0 else [])}
        for entry in sorted(set(bypass_prefixes)):
            pfx = entry if "/" in entry else f"{entry}/32"
            if (bypass_pref, "to", pfx, "main") not in existing_norms:
                run_logged(["ip", "-4", "rule", "add", "pref", str(bypass_pref), "to", pfx, "lookup", "main"], check=False, category="route")
    return resolved_map


def connect_target(target: str, *, record_desired: bool = True) -> dict[str, Any]:
    """Connect one or all VPN profiles with dependency check, proxy bypass & Subnet Guard."""
    eng = _eng()
    cfg = getattr(eng, "load_config", load_config)()
    secrets = getattr(eng, "load_secrets", load_secrets)(profile_names=list(cfg["profiles"].keys()))
    names = _resolve_targets(cfg, target, for_up=True)
    if record_desired:
        _update_desired_profiles(add=[n for n in names if cfg["profiles"][n]["enabled"]])

    with _lock(_rt_dir() / CTRL_LOCK_FILE.name):
        env = detect_environment(cfg)
        uplink: UplinkRoute | None = env["uplink"]
        if not uplink:
            log_entry("ERROR", "engine", "No active physical IPv4 default gateway found")
            raise RuntimeError("No active physical IPv4 default gateway found")
        if not Path("/etc/ipsec.d/splitvpn.conf").exists() and any(cfg["profiles"][n]["protocol"] == "l2tp" for n in names):
            l2tp.sync_system_configs(cfg, secrets, left_ip=uplink.src, any_l2tp_up=False)
        for n in names:
            init_connect_trace(n, cfg["profiles"][n])
            update_connect_step(n, "bypass", "running", f"Resolving via {uplink.dev}...")
        set_trace_stage(names, "bypass")
        resolved_map = _setup_connect_bypass(cfg, names, uplink, env["priorities"]["bypass"])
        prepare_connect_l2tp_nat(cfg, names, uplink, resolved_map)
        for n in names:
            rip = resolved_map.get(cfg["profiles"][n]["server"], cfg["profiles"][n]["server"])
            update_connect_step(n, "bypass", "ok", f"{uplink.dev} -> {rip}")
        results: dict[str, Any] = {}
        try:
            results = {
                name: _connect_single_profile(name, cfg["profiles"][name], secrets.get(name, {}), cfg, uplink.src, resolved_map)
                for name in names
            }
        finally:
            ok_names = [n for n, r in results.items() if r.get("ok")]
            set_trace_stage(ok_names, "routes")
            sync_routes_locked(cfg, resolved_endpoints=resolved_map)
            clear_trace_stage()
            for name, res in results.items():
                finalize_connect_trace(name, bool(res.get("ok")), f"{res.get('iface', '')} active" if res.get("ok") else str(res.get("error", "")))
        return results
