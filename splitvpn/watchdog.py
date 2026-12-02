"""Event-driven network switch & unstable-connection watchdog daemon."""

from __future__ import annotations

import os
import select
import signal
import subprocess
import time
from typing import Any

from .config import iface_for_profile, load_config
from .engine import (
    connect_target,
    detect_environment,
    disconnect_target,
    get_desired_profiles,
    is_profile_alive,
    reconcile_startup_state,
    sync_routes_locked,
)
from .logger import emit_event, log_entry

_STOP = False


def _handle_sig(_signum: int, _frame: Any) -> None:
    global _STOP
    _STOP = True


def _uplink_signature(env: dict[str, Any]) -> tuple[str | None, str | None, str | None, tuple[str, ...]]:
    up = env.get("uplink")
    lans = tuple(sorted(lan.cidr for lan in env.get("local_lans", [])))
    if not up:
        return (None, None, None, lans)
    return (up.dev, up.gateway, up.src, lans)


def _proxy_signature(env: dict[str, Any]) -> tuple[tuple[str, ...], int | None]:
    p = env.get("proxy", {})
    return (tuple(p.get("interfaces", [])), p.get("min_rule_pref"))


def run_watchdog_once(state: dict[str, Any]) -> None:
    """Execute one deterministic watchdog check cycle (also unit-testable)."""
    cfg = load_config()
    wd = cfg.get("watchdog", {})
    if not wd.get("enabled", True):
        return

    desired = get_desired_profiles()
    env = detect_environment(cfg)
    cur_sig = _uplink_signature(env)
    cur_proxy = _proxy_signature(env)
    prev_sig = state.get("uplink_sig")
    prev_proxy = state.get("proxy_sig")
    retries: dict[str, int] = state.setdefault("retries", {})
    next_attempt: dict[str, float] = state.setdefault("next_attempt", {})
    now = time.monotonic()

    if prev_sig is None:
        state["uplink_sig"] = cur_sig
        state["proxy_sig"] = cur_proxy
        try:
            reconcile_startup_state(cfg)
            desired = get_desired_profiles()
        except Exception as exc:
            log_entry("WARN", "watchdog", f"Startup reconcile warning: {exc}")
    else:
        # 1. Proxy TUN overlay appeared/disappeared or priority shifted -> re-sync rule priorities
        if cur_proxy != prev_proxy:
            state["proxy_sig"] = cur_proxy
            log_entry("INFO", "watchdog", f"Proxy overlay changed: {cur_proxy[0]} (min_pref={cur_proxy[1]})")
            sync_routes_locked(cfg)

        # 2. Physical network switched or went offline/online
        if cur_sig != prev_sig:
            state["uplink_sig"] = cur_sig
            new_dev, new_gw, _new_src, new_lans = cur_sig
            if new_dev is None:
                log_entry("WARN", "watchdog", "Physical network disconnected")
                if wd.get("notify_events", True):
                    emit_event("network_down", "Network Disconnected", "Waiting for uplink to reconnect active VPNs", urgency="critical")
                return

            log_entry("INFO", "watchdog", f"Network switched to {new_dev} ({new_gw}, LANs={','.join(new_lans)})")
            if wd.get("notify_events", True):
                emit_event("network_switch", "Network Switched", f"Active uplink: {new_dev} via {new_gw}. Re-evaluating routes & tunnels.")

            if desired and wd.get("reconnect_on_switch", True):
                for name in desired:
                    if name not in cfg["profiles"] or not cfg["profiles"][name]["enabled"]:
                        continue
                    retries[name] = 0
                    next_attempt[name] = 0.0
                    try:
                        disconnect_target(name, record_desired=False)
                    except Exception:
                        pass
                    res = connect_target(name, record_desired=False)
                    ok = res.get(name, {}).get("ok", False)
                    if not ok and wd.get("notify_events", True):
                        emit_event("reconnect_failed", f"Reconnect Failed ({name})", res.get(name, {}).get("error", "Unknown"), urgency="critical", profile=name)
            else:
                sync_routes_locked(cfg)
            return

    # 2b. Optional one-shot boot auto-connect for default profiles (once uplink is up)
    if cur_sig[0] is not None and not state.get("boot_autoconnect_done"):
        if desired:
            state["boot_autoconnect_done"] = True
        elif wd.get("autoconnect_on_boot", False):
            state["boot_autoconnect_done"] = True
            log_entry("INFO", "watchdog", "Boot auto-connect triggered for default profiles")
            try:
                connect_target("all", record_desired=True)
                desired = get_desired_profiles()
            except Exception as exc:
                log_entry("WARN", "watchdog", f"Boot auto-connect warning: {exc}")

    # 3. Unstable network drop detection for desired profiles
    if not desired or not wd.get("reconnect_on_drop", True):
        return
    if cur_sig[0] is None:
        return

    max_retries = int(wd.get("max_retries", 5))
    for name in desired:
        prof = cfg["profiles"].get(name)
        if not prof or not prof.get("enabled", True):
            continue
        alive, local_ip, _ = is_profile_alive(name, prof)
        if alive and local_ip is not None:
            if retries.get(name, 0) > 0:
                log_entry("INFO", "watchdog", f"Tunnel {name} recovered ({local_ip})", profile=name)
                if wd.get("notify_events", True):
                    emit_event("reconnected", f"Reconnected: {prof['label']}", f"{iface} restored ({local_ip})", profile=name)
            retries[name] = 0
            next_attempt[name] = 0.0
            continue

        attempt = retries.get(name, 0)
        if attempt >= max_retries:
            continue
        if now < next_attempt.get(name, 0.0):
            continue

        retries[name] = attempt + 1
        backoff = min(30, 3 * (2 ** attempt))
        next_attempt[name] = now + backoff
        log_entry("WARN", "watchdog", f"Tunnel {name} dropped; reconnect attempt {attempt + 1}/{max_retries}", profile=name)
        if attempt == 0 and wd.get("notify_events", True):
            emit_event("reconnecting", f"Tunnel Dropped: {prof['label']}", "Attempting automatic reconnect...", profile=name)
        res = connect_target(name, record_desired=False)
        if res.get(name, {}).get("ok"):
            retries[name] = 0
            next_attempt[name] = 0.0


def main() -> int:
    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    log_entry("INFO", "watchdog", "SplitRoute VPN watchdog started")

    state: dict[str, Any] = {}
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            ["ip", "-4", "monitor", "route", "link"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        os.set_blocking(proc.stdout.fileno(), False)  # type: ignore[union-attr]
    except Exception:
        proc = None

    try:
        while not _STOP:
            try:
                cfg = load_config()
                interval = float(cfg.get("watchdog", {}).get("check_interval_sec", 10))
            except Exception:
                interval = 10.0

            try:
                run_watchdog_once(state)
            except Exception as exc:
                log_entry("ERROR", "watchdog", f"Watchdog cycle error: {exc}")

            if proc and proc.stdout:
                ready, _, _ = select.select([proc.stdout], [], [], interval)
                if ready:
                    try:
                        proc.stdout.read()
                    except Exception:
                        pass
                    time.sleep(0.8)  # debounce rapid DHCP/Wi-Fi events
            else:
                time.sleep(interval)
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=3)
        log_entry("INFO", "watchdog", "SplitRoute VPN watchdog stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
