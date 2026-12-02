"""User-level XDG Desktop Shortcut, Tray Autostart & Tray lifecycle helpers."""

from __future__ import annotations

from ..config import load_config
from .shortcuts import (
    _mark_gio_trusted,
    get_desktop_status,
    is_desktop_shortcut_installed,
    is_user_autostart_enabled,
    set_desktop_shortcut,
    set_user_autostart,
)
from .templates import (
    DESKTOP_ENTRY_NAME,
    TRAY_AUTOSTART_NAME,
    resolve_autostart_dir,
    resolve_desktop_dir,
)
from .tray_proc import (
    TRAY_BIN,
    ensure_tray_running,
    is_tray_running,
    stop_tray_process,
    tray_pid_file,
)

__all__ = [
    "DESKTOP_ENTRY_NAME",
    "TRAY_AUTOSTART_NAME",
    "TRAY_BIN",
    "_mark_gio_trusted",
    "ensure_tray_running",
    "get_desktop_status",
    "is_desktop_shortcut_installed",
    "is_tray_running",
    "is_user_autostart_enabled",
    "load_config",
    "resolve_autostart_dir",
    "resolve_desktop_dir",
    "set_desktop_shortcut",
    "set_user_autostart",
    "stop_tray_process",
    "tray_pid_file",
]
