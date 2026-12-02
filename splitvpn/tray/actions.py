"""Background CLI execution and desktop GUI launch actions for tray."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable
from gi.repository import Gio, GLib

from .icons import CTL_BIN, GUI_BIN


def run_ctl_bg(args: list[str], on_done: Callable[[], Any]) -> None:
    cmd = [CTL_BIN, *args] if os.geteuid() == 0 else ["pkexec", CTL_BIN, *args]
    threading.Thread(
        target=lambda: (subprocess.run(cmd, capture_output=True, text=True, check=False), GLib.idle_add(on_done)),
        daemon=True,
    ).start()


def launch_gui() -> None:
    try:
        Gio.Subprocess.new([GUI_BIN] if Path(GUI_BIN).exists() else [sys.executable, "-m", "splitvpn.gui"], Gio.SubprocessFlags.NONE)
    except Exception:
        pass


def execute_tray_action(action_name: str, profile_name: str, on_done: Callable[[], Any]) -> None:
    if action_name in ("open_gui", "verify"):
        launch_gui()
    elif action_name == "toggle_all":
        run_ctl_bg(["toggle", "all"], on_done)
    elif action_name == "toggle_profile" and profile_name:
        run_ctl_bg(["toggle", profile_name], on_done)
