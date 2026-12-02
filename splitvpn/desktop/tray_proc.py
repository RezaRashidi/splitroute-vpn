"""System tray background daemon PID verification, start, and shutdown."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

from ..config import load_config

TRAY_BIN = "/usr/local/bin/splitvpn-tray"


def tray_pid_file() -> Path:
    """Return per-session PID file path for splitvpn-tray."""
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    return (Path(xdg) / "splitvpn-tray.pid") if xdg else (Path.home() / ".cache" / "splitvpn-tray.pid")


def _live_tray_pid(pid_file: Path | None = None) -> int | None:
    pf = pid_file or tray_pid_file()
    if not pf.exists():
        return None
    try:
        pid = int(pf.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    if pid <= 0:
        return None
    try:
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace")
        stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        if "splitvpn.tray" not in cmd or ") Z " in stat_txt:
            return None
        return pid
    except OSError:
        return None


def is_tray_running(pid_file: Path | None = None) -> bool:
    """Return True if a live splitvpn-tray process owns the session PID file."""
    return _live_tray_pid(pid_file) is not None


def ensure_tray_running(*, replace: bool = False) -> bool:
    """Spawn splitvpn-tray detached when tray.enabled is True and tray isn't running."""
    pkg = sys.modules.get("splitvpn.desktop")
    load_fn = getattr(pkg, "load_config", load_config)
    alive_fn = getattr(pkg, "is_tray_running", is_tray_running)
    try:
        if not load_fn().get("tray", {}).get("enabled", True):
            return False
    except Exception:
        pass

    if not replace and alive_fn():
        return False

    cmd = [TRAY_BIN] if Path(TRAY_BIN).exists() else [sys.executable, "-m", "splitvpn.tray"]
    if replace:
        cmd.append("--replace")
    subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    return True


def stop_tray_process(pid_file: Path | None = None) -> bool:
    """Terminate the running splitvpn-tray process cleanly if active."""
    pid = _live_tray_pid(pid_file)
    if pid is None:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except OSError:
        return False
