"""Watchdog network-switch and unstable-tunnel recovery handlers."""

from __future__ import annotations

import sys
from typing import Any

from ..config import iface_for_profile
from ..engine import connect_target, disconnect_target, is_profile_alive, sync_routes_locked
from ..engine.trace import mark_watchdog_retry
from ..logger import emit_event, log_entry


def _wd_pkg() -> Any:
    return sys.modules.get("splitvpn.watchdog")


def handle_network_switch(
    cfg: dict[str, Any],
    wd: dict[str, Any],
    cur_sig: tuple[str | None, str | None, str | None, tuple[str, ...]],
    desired: list[str],
    state: dict[str, Any],
) -> None:
    pkg = _wd_pkg()
    emit_fn = getattr(pkg, "emit_event", emit_event)
    disc_fn = getattr(pkg, "disconnect_target", disconnect_target)
    conn_fn = getattr(pkg, "connect_target", connect_target)
    sync_fn = getattr(pkg, "sync_routes_locked", sync_routes_locked)
    retries, next_attempt = state.setdefault("retries", {}), state.setdefault("next_attempt", {})

    new_dev, new_gw, _new_src, new_lans = cur_sig
    if new_dev is None:
        log_entry("WARN", "watchdog", "Physical network disconnected")
        if wd.get("notify_events", True):
            emit_fn("network_down", "Network Disconnected", "Waiting for uplink to reconnect active VPNs", urgency="critical")
        return

    log_entry("INFO", "watchdog", f"Network switched to {new_dev} ({new_gw}, LANs={','.join(new_lans)})")
    if wd.get("notify_events", True):
        emit_fn("network_switch", "Network Switched", f"Active uplink: {new_dev} via {new_gw}. Re-evaluating routes & tunnels.")
    if desired and wd.get("reconnect_on_switch", True):
        for name in desired:
            if name not in cfg["profiles"] or not cfg["profiles"][name]["enabled"]:
                continue
            retries[name], next_attempt[name] = 0, 0.0
            try:
                disc_fn(name, record_desired=False)
            except Exception:
                pass
            res = conn_fn(name, record_desired=False)
            if not res.get(name, {}).get("ok", False) and wd.get("notify_events", True):
                emit_fn("reconnect_failed", f"Reconnect Failed ({name})", res.get(name, {}).get("error", "Unknown"), urgency="critical", profile=name)
    else:
        sync_fn(cfg)


def recover_dropped_profiles(
    cfg: dict[str, Any],
    wd: dict[str, Any],
    desired: list[str],
    state: dict[str, Any],
    now: float,
) -> None:
    pkg = _wd_pkg()
    alive_fn = getattr(pkg, "is_profile_alive", is_profile_alive)
    conn_fn = getattr(pkg, "connect_target", connect_target)
    emit_fn = getattr(pkg, "emit_event", emit_event)
    retries, next_attempt = state.setdefault("retries", {}), state.setdefault("next_attempt", {})
    max_retries = int(wd.get("max_retries", 5))

    for name in desired:
        prof = cfg["profiles"].get(name)
        if not prof or not prof.get("enabled", True):
            continue
        alive, local_ip, _ = alive_fn(name, prof)
        if alive and local_ip is not None:
            if retries.get(name, 0) > 0:
                log_entry("INFO", "watchdog", f"Tunnel {name} recovered ({local_ip})", profile=name)
                if wd.get("notify_events", True):
                    emit_fn("reconnected", f"Reconnected: {prof['label']}", f"{iface_for_profile(prof)} restored ({local_ip})", profile=name)
            retries[name], next_attempt[name] = 0, 0.0
            continue
        attempt = retries.get(name, 0)
        if attempt >= max_retries or now < next_attempt.get(name, 0.0):
            continue
        retries[name] = attempt + 1
        next_attempt[name] = now + min(30, 3 * (2 ** attempt))
        log_entry("WARN", "watchdog", f"Tunnel {name} dropped; reconnect attempt {attempt + 1}/{max_retries}", profile=name)
        if attempt == 0 and wd.get("notify_events", True):
            emit_fn("reconnecting", f"Tunnel Dropped: {prof['label']}", "Attempting automatic reconnect...", profile=name)
        note = state.get("wake_context_note")
        mark_watchdog_retry(name, attempt + 1, max_retries, note=f"{note} • Retry {attempt + 1}/{max_retries}" if note else None)
        if conn_fn(name, record_desired=False).get(name, {}).get("ok"):
            retries[name], next_attempt[name] = 0, 0.0
