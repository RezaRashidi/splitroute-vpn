"""Single deterministic watchdog check cycle."""

from __future__ import annotations

import sys
import time
from typing import Any

from ..config import load_config
from ..engine import connect_target, detect_environment, get_desired_profiles, reconcile_startup_state, sync_routes_locked
from ..logger import log_entry
from .handlers import handle_network_switch, recover_dropped_profiles
from .signatures import _proxy_signature, _uplink_signature


def run_watchdog_once(state: dict[str, Any]) -> None:
    """Execute one deterministic watchdog check cycle (also unit-testable)."""
    pkg = sys.modules.get("splitvpn.watchdog")
    cfg = getattr(pkg, "load_config", load_config)()
    wd = cfg.get("watchdog", {})
    if not wd.get("enabled", True):
        return

    desired = getattr(pkg, "get_desired_profiles", get_desired_profiles)()
    env = getattr(pkg, "detect_environment", detect_environment)(cfg)
    cur_sig, cur_proxy = _uplink_signature(env), _proxy_signature(env)
    prev_sig, prev_proxy = state.get("uplink_sig"), state.get("proxy_sig")
    now = time.monotonic()

    if prev_sig is None:
        state["uplink_sig"], state["proxy_sig"] = cur_sig, cur_proxy
        try:
            getattr(pkg, "reconcile_startup_state", reconcile_startup_state)(cfg)
            desired = getattr(pkg, "get_desired_profiles", get_desired_profiles)()
        except Exception as exc:
            log_entry("WARN", "watchdog", f"Startup reconcile warning: {exc}")
    else:
        if cur_proxy != prev_proxy:
            state["proxy_sig"] = cur_proxy
            log_entry("INFO", "watchdog", f"Proxy overlay changed: {cur_proxy[0]} (min_pref={cur_proxy[1]})")
            getattr(pkg, "sync_routes_locked", sync_routes_locked)(cfg)
        if cur_sig != prev_sig:
            state["uplink_sig"] = cur_sig
            handle_network_switch(cfg, wd, cur_sig, desired, state)
            return

    if cur_sig[0] is not None and not state.get("boot_autoconnect_done"):
        if desired:
            state["boot_autoconnect_done"] = True
        elif wd.get("autoconnect_on_boot", False):
            state["boot_autoconnect_done"] = True
            log_entry("INFO", "watchdog", "Boot auto-connect triggered for default profiles")
            try:
                getattr(pkg, "connect_target", connect_target)("all", record_desired=True)
                desired = getattr(pkg, "get_desired_profiles", get_desired_profiles)()
            except Exception as exc:
                log_entry("WARN", "watchdog", f"Boot auto-connect warning: {exc}")

    if desired and wd.get("reconnect_on_drop", True) and cur_sig[0] is not None:
        recover_dropped_profiles(cfg, wd, desired, state, now)
