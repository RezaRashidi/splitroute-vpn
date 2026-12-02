"""Tray CLI entrypoint managing single-instance PID lock and GLib MainLoop."""

from __future__ import annotations

import os
import signal
import sys
import time
from gi.repository import GLib

from ..config import load_config
from ..desktop import tray_pid_file
from .icons import _tray_pkg
from .service import SplitVpnTrayService


def main(argv: list[str] | None = None) -> int:
    args = list(argv) if argv is not None else list(sys.argv[1:])
    pkg = _tray_pkg()
    if "--autostart" in args:
        try:
            tr_cfg = getattr(pkg, "load_config", load_config)().get("tray", {})
            if not tr_cfg.get("enabled", True) or not tr_cfg.get("autostart", True):
                return 0
        except Exception:
            pass
    replace = "--replace" in args
    pid_file = getattr(pkg, "tray_pid_file", tray_pid_file)()
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    if pid_file.exists():
        try:
            old_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if old_pid > 0 and old_pid != os.getpid():
                if replace:
                    os.kill(old_pid, signal.SIGTERM)
                    time.sleep(0.3)
                else:
                    os.kill(old_pid, 0)
                    return 0
        except (ValueError, ProcessLookupError, PermissionError, OSError):
            pass
    pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")

    loop = GLib.MainLoop()
    _svc = getattr(pkg, "SplitVpnTrayService", SplitVpnTrayService)(loop)
    try:
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, lambda: (loop.quit(), False)[1])
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGINT, lambda: (loop.quit(), False)[1])
    except Exception:
        pass
    try:
        loop.run()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if pid_file.exists() and pid_file.read_text(encoding="utf-8").strip() == str(os.getpid()):
                pid_file.unlink(missing_ok=True)
        except OSError:
            pass
    return 0
