"""Global locked route, iptables, mangle & ip-rule orchestrator."""

from __future__ import annotations

from typing import Any

from ..config import collect_all_mangle_rules, iface_for_profile, load_config
from ..logger import run_logged
from ..net import UplinkRoute, build_mangle_rule_iptables_cmd
from .bypass import _bypass_file, _cleanup_unused_bypass, _ensure_bypass_for_prefixes, _resolve_profile_server_ip
from .cross_sync import reconcile_target_cross_routes
from .env import detect_environment, is_profile_alive
from .firewall import _reconcile_ip_rules
from .l2tp_nat import apply_active_l2tp_sport_nat
from .routes_prep import _flush_managed_tables, _sync_iptables_chains
from .routes_profile import apply_active_profile_routes
from .runtime_state import _record_runtime_state
from .state import ROUTES_LOCK_FILE, _eng, _iface_exists, _load_json_dict, _lock, _rt_dir, _touch_state_stamp


def sync_routes_locked(cfg: dict[str, Any] | None = None, *, exclude_profiles: set[str] | None = None, resolved_endpoints: dict[str, str] | None = None) -> dict[str, Any]:
    """Reconcile all routes, Subnet Guard, proxy bypasses, NAT maps, and mangle rules."""
    eng = _eng()
    cfg = cfg or getattr(eng, "load_config", load_config)()
    excluded, routing = exclude_profiles or set(), cfg["routing"]
    alive_fn = getattr(eng, "is_profile_alive", is_profile_alive)
    env_fn = getattr(eng, "detect_environment", detect_environment)

    with _lock(_rt_dir() / ROUTES_LOCK_FILE.name):
        env = env_fn(cfg)
        uplink: UplinkRoute | None = env["uplink"]
        bypass_pref, nat_pref, subnet_pref = env["priorities"]["bypass"], env["priorities"]["nat"], env["priorities"]["subnet"]
        active_ifaces: dict[str, tuple[str, str]] = {}
        for name, prof in cfg["profiles"].items():
            if name in excluded:
                continue
            iface = iface_for_profile(prof)
            alive, local_ip, _ = alive_fn(name, prof)
            if alive and local_ip:
                active_ifaces[name] = (iface, local_ip)
                run_logged(["sysctl", "-q", "-w", f"net.ipv4.conf.{iface}.rp_filter=2"], check=False, log_success=False)

        reconcile_target_cross_routes(cfg, active_ifaces, eng)
        keep_prefixes: set[str] = set(routing.get("bypass_extra_cidrs", []))
        if routing.get("bypass_proxy_servers", True):
            for n in active_ifaces:
                try:
                    keep_prefixes.add(_resolve_profile_server_ip(cfg["profiles"][n], resolved_endpoints))
                except Exception:
                    pass
        _cleanup_unused_bypass(keep_prefixes, uplink=uplink)
        if keep_prefixes and uplink:
            _ensure_bypass_for_prefixes(sorted(keep_prefixes), uplink, bypass_pref)

        bypass, all_mangles = _load_json_dict(_bypass_file()), collect_all_mangle_rules(cfg)
        _flush_managed_tables(cfg, all_mangles)
        desired_rules: set[tuple[int, str, str, str]] = {(bypass_pref, "to", e if "/" in e else f"{e}/32", "main") for e in bypass.keys()}
        enabled_mangles = [mr for mr in all_mangles if mr.get("enabled", True) and (mr["profile"] == "global" or mr["profile"] in active_ifaces)]
        _sync_iptables_chains(cfg, active_ifaces, enabled_mangles)

        active_subnet_rules: set[str] = set()
        all_conflicts: dict[str, list[dict[str, str]]] = {}
        for name, prof in cfg["profiles"].items():
            iface = iface_for_profile(prof)
            if name not in active_ifaces:
                if _iface_exists(iface):
                    run_logged(["ip", "-4", "route", "flush", "table", "main", "dev", iface], check=False, log_success=False)
                continue
            conflicts = apply_active_profile_routes(cfg, name, iface, active_ifaces[name][1], env["local_lans"], nat_pref, bool(routing.get("clamp_mss", True)), active_subnet_rules, desired_rules)
            if conflicts:
                all_conflicts[name] = conflicts

        apply_active_l2tp_sport_nat(cfg, active_ifaces, uplink, resolved_endpoints)
        for mr in enabled_mangles:
            mr_iface = active_ifaces[mr["profile"]][0] if mr["profile"] != "global" else None
            run_logged(build_mangle_rule_iptables_cmd(mr, iface=mr_iface), check=True, profile=mr["profile"], category="iptables")
            if mr["action"] == "MARK" and mr.get("route_table_id"):
                tid = int(mr["route_table_id"])
                desired_rules.add((nat_pref, "fwmark", mr["value"].lower(), str(tid)))
                if mr.get("route_cidr") and mr["profile"] in active_ifaces:
                    pi, pip = active_ifaces[mr["profile"]]
                    run_logged(["ip", "-4", "route", "replace", mr["route_cidr"], "dev", pi, "src", pip, "table", str(tid)], check=True, profile=mr["profile"], category="route")

        for cidr in sorted(active_subnet_rules):
            desired_rules.add((subnet_pref, "to", cidr, "main"))
        _reconcile_ip_rules(desired_rules, routing)
        _record_runtime_state(conflicts=all_conflicts)
        _touch_state_stamp()
        return {"active": {k: {"iface": v[0], "local_ip": v[1]} for k, v in active_ifaces.items()}, "conflicts": all_conflicts, "priorities": env["priorities"]}
