"""Pre-sleep tunnel teardown and same/different-network wake recovery handlers."""

from __future__ import annotations

import sys
import time
from typing import Any

from ..config import load_config
from ..engine import connect_target, detect_environment, disconnect_target, get_desired_profiles, is_profile_alive, sync_routes_locked, update_power_state
from ..engine.power_state import uplink_snapshot
from ..logger import emit_event, log_entry
from .signatures import _clock_offset, _proxy_signature, _uplink_signature, format_sleep_duration


def _fns() -> tuple[Any, ...]:
    pkg = sys.modules.get("splitvpn.watchdog")
    return (
        getattr(pkg, "load_config", load_config), getattr(pkg, "detect_environment", detect_environment),
        getattr(pkg, "get_desired_profiles", get_desired_profiles), getattr(pkg, "is_profile_alive", is_profile_alive),
        getattr(pkg, "disconnect_target", disconnect_target), getattr(pkg, "connect_target", connect_target),
        getattr(pkg, "sync_routes_locked", sync_routes_locked), getattr(pkg, "emit_event", emit_event),
        getattr(pkg, "update_power_state", update_power_state),
    )


def handle_sleep_event(state: dict[str, Any]) -> None:
    load_fn, det_fn, des_fn, alive_fn, disc_fn, _conn, _sync, emit_fn, pwr_fn = _fns()
    cfg = load_fn()
    wd = cfg.get("watchdog", {})
    if not wd.get("enabled", True) or not wd.get("sleep_monitor", True):
        return
    env, desired = det_fn(cfg), list(des_fn())
    state.update({"sleeping": True, "pending_wake": False, "sleep_started_at": time.time(), "pre_sleep_sig": _uplink_signature(env), "last_clock_offset": _clock_offset()})
    pwr_fn(phase="sleeping", sleeping=True, last_sleep_at=time.time(), pre_sleep_uplink=uplink_snapshot(env), pre_sleep_desired=desired, note=f"Entering sleep ({len(desired)} desired tunnel(s))")
    if desired and wd.get("disconnect_on_sleep", True):
        if any(alive_fn(n, cfg["profiles"][n])[0] for n in desired if n in cfg["profiles"]):
            disc_fn("all", record_desired=False)
        log_entry("INFO", "watchdog", f"Paused VPN(s) cleanly before sleep (desired: {', '.join(desired)})")
        if wd.get("notify_events", True):
            emit_fn("sleep", "System Suspending", f"Paused {len(desired)} tunnel(s) cleanly before sleep")


def handle_wake_event(state: dict[str, Any], *, slept_sec: float | None = None) -> None:
    load_fn, det_fn, des_fn, *_rest = _fns()
    cfg = load_fn()
    wd = cfg.get("watchdog", {})
    if not wd.get("enabled", True) or not wd.get("sleep_monitor", True):
        return
    dur = slept_sec if slept_sec is not None else max(0.0, time.time() - float(state.get("sleep_started_at") or time.time()))
    state.update({"sleeping": False, "pending_wake": True, "wake_slept_sec": dur, "retries": {}, "next_attempt": {}, "last_clock_offset": _clock_offset()})
    complete_wake_recovery(cfg, wd, det_fn(cfg), None, list(des_fn()), state)


def complete_wake_recovery(cfg: dict[str, Any], wd: dict[str, Any], env: dict[str, Any] | None, cur_sig: Any, desired: list[str] | None, state: dict[str, Any]) -> None:
    _load, det_fn, des_fn, alive_fn, disc_fn, conn_fn, sync_fn, emit_fn, pwr_fn = _fns()
    env = env or det_fn(cfg)
    cur_sig = cur_sig or _uplink_signature(env)
    desired = list(des_fn()) if desired is None else desired
    dur = float(state.get("wake_slept_sec") or 0.0)
    if cur_sig[0] is None:
        pwr_fn(phase="waking_wait_net", sleeping=False, last_wake_at=time.time(), sleep_duration_sec=round(dur, 1), wake_uplink=None, wake_network="offline", note=f"Woke ({format_sleep_duration(dur)}) — waiting for physical uplink...")
        return
    state["pending_wake"] = False
    pre_sig = state.pop("pre_sleep_sig", None) or state.get("uplink_sig")
    net_changed = bool(pre_sig and pre_sig[0] is not None and cur_sig != pre_sig)
    state.update({"uplink_sig": cur_sig, "proxy_sig": _proxy_signature(env), "retries": {}, "next_attempt": {}})
    diff = f"{pre_sig[0]} ({pre_sig[2]}) -> {cur_sig[0]} ({cur_sig[2]})" if net_changed else f"{cur_sig[0]} ({cur_sig[2]})"
    net_kind, hdr_note = ("changed" if net_changed else "same"), f"Woke ({format_sleep_duration(dur)}) on {'different' if net_changed else 'same'} network: {diff}"
    log_entry("INFO", "watchdog", hdr_note)
    if wd.get("notify_events", True):
        emit_fn("wake", "System Woke From Sleep", hdr_note)
    if not desired or not wd.get("reconnect_on_wake", True):
        sync_fn(cfg)
        pwr_fn(phase="awake", sleeping=False, last_wake_at=time.time(), sleep_duration_sec=round(dur, 1), wake_uplink=uplink_snapshot(env), wake_network=net_kind, note=hdr_note)
        return
    state["wake_context_note"] = hdr_note
    pwr_fn(phase="reconnecting", sleeping=False, last_wake_at=time.time(), sleep_duration_sec=round(dur, 1), wake_uplink=uplink_snapshot(env), wake_network=net_kind, note=f"{hdr_note} • Reconnecting...")
    ok_cnt, total, sync_needed = 0, 0, False
    for name in desired:
        prof = cfg["profiles"].get(name)
        if not prof or not prof.get("enabled", True):
            continue
        total += 1
        alive, _lip, _ = alive_fn(name, prof)
        if not net_changed and alive and prof.get("protocol") == "wireguard":
            ok_cnt, sync_needed = ok_cnt + 1, True
            continue
        if alive:
            try:
                disc_fn(name, record_desired=False)
            except Exception:
                pass
        if conn_fn(name, record_desired=False).get(name, {}).get("ok"):
            ok_cnt += 1
    if sync_needed:
        sync_fn(cfg)
    pwr_fn(phase="awake", note=f"{hdr_note} • {ok_cnt}/{total} active" if total else hdr_note)
