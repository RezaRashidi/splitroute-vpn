"""Watchdog long-running event-driven daemon entrypoint."""

from __future__ import annotations

import os
import select
import signal
import subprocess
import time
from typing import Any

from ..config import load_config
from ..logger import log_entry
from .cycle import run_watchdog_once

_STOP = False


def _handle_sig(_signum: int, _frame: Any) -> None:
    global _STOP
    _STOP = True


def main() -> int:
    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    log_entry("INFO", "watchdog", "SplitRoute VPN watchdog started")

    state: dict[str, Any] = {}
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(["ip", "-4", "monitor", "route", "link"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        os.set_blocking(proc.stdout.fileno(), False)  # type: ignore[union-attr]
    except Exception:
        proc = None

    try:
        while not _STOP:
            try:
                interval = float(load_config().get("watchdog", {}).get("check_interval_sec", 10))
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
                    time.sleep(0.8)
            else:
                time.sleep(interval)
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=3)
        log_entry("INFO", "watchdog", "SplitRoute VPN watchdog stopped")
    return 0
