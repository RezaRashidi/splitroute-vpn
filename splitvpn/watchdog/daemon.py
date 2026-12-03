"""Watchdog long-running event-driven daemon entrypoint."""

from __future__ import annotations

import os
import select
import signal
import subprocess
import time
from typing import Any

from ..engine import update_power_state
from ..logger import log_entry
from .cycle import run_watchdog_once
from .idle import cached_load_config, can_skip_idle_cycle, mark_full_cycle
from .sleep_handlers import handle_sleep_event, handle_wake_event
from .sleep_mon import SleepMonitor

_STOP = False


def _handle_sig(_signum: int, _frame: Any) -> None:
    global _STOP
    _STOP = True


def main() -> int:
    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    log_entry("INFO", "watchdog", "SplitRoute VPN watchdog started")

    state: dict[str, Any] = {}
    update_power_state(phase="awake", sleeping=False)
    smon = SleepMonitor()
    smon.start()
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(["ip", "-4", "monitor", "route", "link"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        os.set_blocking(proc.stdout.fileno(), False)  # type: ignore[union-attr]
    except Exception:
        proc = None

    def _drain_sleep() -> bool:
        acted = False
        for kind, ev in smon.drain_events():
            acted = True
            try:
                handle_sleep_event(state) if kind == "sleep" else handle_wake_event(state)
            except Exception as exc:
                log_entry("ERROR", "watchdog", f"Sleep/{kind} handler error: {exc}")
            finally:
                if ev:
                    ev.set()
        return acted

    had_net_event = True
    try:
        while not _STOP:
            try:
                interval = float(cached_load_config().get("watchdog", {}).get("check_interval_sec", 10))
            except Exception:
                interval = 10.0
            if not _drain_sleep() and not state.get("sleeping"):
                now = time.monotonic()
                if had_net_event or not can_skip_idle_cycle(state, now):
                    try:
                        run_watchdog_once(state)
                        mark_full_cycle(state, time.monotonic())
                    except Exception as exc:
                        log_entry("ERROR", "watchdog", f"Watchdog cycle error: {exc}")
            had_net_event = False

            wait_sec = min(interval, 2.0) if state.get("pending_wake") else interval
            watch_fds = [fd for fd in (proc.stdout if proc and proc.stdout else None, smon.wake_fd) if fd is not None]
            if watch_fds:
                ready, _, _ = select.select(watch_fds, [], [], wait_sec)
                if proc and proc.stdout and proc.stdout in ready:
                    had_net_event = True
                    try:
                        data = proc.stdout.read()
                        if data == "" and proc.poll() is not None:
                            proc = None
                    except Exception:
                        pass
                    time.sleep(0.6)
            else:
                time.sleep(wait_sec)
    finally:
        smon.stop()
        if proc:
            proc.terminate()
            proc.wait(timeout=3)
        log_entry("INFO", "watchdog", "SplitRoute VPN watchdog stopped")
    return 0
