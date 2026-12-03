"""Tunnel disconnect and toggle operations."""

from __future__ import annotations

import time
from typing import Any

from ..config import iface_for_profile, load_config
from ..logger import emit_event, run_logged
from ..providers import get_provider, l2tp
from .env import is_profile_alive
from .lifecycle import _resolve_targets, connect_target
from .routes_sync import sync_routes_locked
from .runtime_state import _record_runtime_state, _update_desired_profiles
from .state import CTRL_LOCK_FILE, _eng, _get_iface_addr, _iface_exists, _lock, _rt_dir
from .trace import mark_trace_disconnected


def disconnect_target(target: str, *, record_desired: bool = True) -> dict[str, Any]:
    """Disconnect one or all profiles and tear down their routes, NAT & mangle rules."""
    cfg = getattr(_eng(), "load_config", load_config)()
    names = _resolve_targets(cfg, target, for_up=False)
    if record_desired:
        _update_desired_profiles(remove=names)

    with _lock(_rt_dir() / CTRL_LOCK_FILE.name):
        results: dict[str, Any] = {}
        l2tp_targets = [n for n in names if cfg["profiles"][n]["protocol"] == "l2tp"]
        other_targets = [n for n in names if cfg["profiles"][n]["protocol"] != "l2tp"]

        for name in other_targets:
            prof = cfg["profiles"][name]
            results[name] = get_provider(prof["protocol"]).disconnect(name, prof)
            _record_runtime_state(errors={name: None})
            mark_trace_disconnected(name)

        if l2tp_targets:
            was_up = [iface_for_profile(cfg["profiles"][n]) for n in l2tp_targets if _iface_exists(iface_for_profile(cfg["profiles"][n]))]
            for name in l2tp_targets:
                l2tp._xl2tpd_cmd("disconnect-lac", name)
            if was_up:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and any(_iface_exists(i) for i in was_up):
                    time.sleep(0.2)
                time.sleep(1.2)
            for name in l2tp_targets:
                prof = cfg["profiles"][name]
                if prof["options"].get("ipsec_enabled", True):
                    run_logged(["ipsec", "down", f"splitvpn-{name}"], check=False, timeout=15, profile=name, category="l2tp")
                _record_runtime_state(errors={name: None})
                mark_trace_disconnected(name)
                results[name] = {"ok": True, "iface": iface_for_profile(prof)}

        sync_routes_locked(cfg, exclude_profiles=set(names))
        if l2tp_targets:
            any_up = any(_get_iface_addr(iface_for_profile(p))[0] is not None for p in cfg["profiles"].values() if p["protocol"] == "l2tp")
            if not any_up:
                run_logged(["systemctl", "restart", "xl2tpd"], check=False, timeout=10, category="l2tp", log_success=False)

        emit_event("disconnected", "Disconnected", ", ".join(names))
        return results


def toggle_target(target: str) -> dict[str, Any]:
    cfg = getattr(_eng(), "load_config", load_config)()
    if target.strip().lower() == "all":
        any_up = any(is_profile_alive(n, p)[0] for n, p in cfg["profiles"].items())
        return {"action": "down", "results": disconnect_target("all")} if any_up else {"action": "up", "results": connect_target("all")}
    name = _resolve_targets(cfg, target, for_up=False)[0]
    alive, _ip, _peer = is_profile_alive(name, cfg["profiles"][name])
    return {"action": "down", "results": disconnect_target(name)} if alive else {"action": "up", "results": connect_target(name)}
