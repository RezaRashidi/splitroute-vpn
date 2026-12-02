"""XDG Desktop shortcut and user autostart file management."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from ..config import atomic_write_text
from .templates import (
    DESKTOP_ENTRY_NAME,
    TRAY_AUTOSTART_NAME,
    desktop_entry_content,
    resolve_autostart_dir,
    resolve_desktop_dir,
    tray_autostart_content,
)
from .tray_proc import is_tray_running


def _mark_gio_trusted(path: Path) -> None:
    if not shutil.which("gio"):
        return
    try:
        subprocess.run(["gio", "set", str(path), "metadata::trusted", "true"], capture_output=True, text=True, check=False, timeout=3)
    except Exception:
        pass


def set_desktop_shortcut(enabled: bool, *, desktop_dir: Path | None = None) -> dict[str, Any]:
    """Create (0755 + GNOME metadata::trusted) or remove the Desktop shortcut."""
    target = (desktop_dir or resolve_desktop_dir()) / DESKTOP_ENTRY_NAME
    if enabled:
        atomic_write_text(target, desktop_entry_content(), mode=0o755)
        pkg = sys.modules.get("splitvpn.desktop")
        getattr(pkg, "_mark_gio_trusted", _mark_gio_trusted)(target)
    else:
        target.unlink(missing_ok=True)
    return {"ok": True, "enabled": bool(enabled), "path": str(target)}


def set_user_autostart(enabled: bool, *, autostart_dir: Path | None = None) -> dict[str, Any]:
    """Write ~/.config/autostart/splitvpn-tray.desktop overriding system autostart cleanly."""
    target = (autostart_dir or resolve_autostart_dir()) / TRAY_AUTOSTART_NAME
    atomic_write_text(target, tray_autostart_content(bool(enabled)), mode=0o644)
    return {"ok": True, "enabled": bool(enabled), "path": str(target)}


def is_desktop_shortcut_installed(desktop_dir: Path | None = None) -> bool:
    return ((desktop_dir or resolve_desktop_dir()) / DESKTOP_ENTRY_NAME).exists()


def is_user_autostart_enabled(autostart_dir: Path | None = None) -> bool:
    target = (autostart_dir or resolve_autostart_dir()) / TRAY_AUTOSTART_NAME
    if target.exists():
        txt = target.read_text(encoding="utf-8", errors="replace").lower()
        return not ("hidden=true" in txt or "x-gnome-autostart-enabled=false" in txt)
    return (Path("/etc/xdg/autostart") / TRAY_AUTOSTART_NAME).exists()


def get_desktop_status(
    *,
    desktop_dir: Path | None = None,
    autostart_dir: Path | None = None,
) -> dict[str, Any]:
    d_dir = desktop_dir or resolve_desktop_dir()
    a_dir = autostart_dir or resolve_autostart_dir()
    return {
        "desktop_shortcut": is_desktop_shortcut_installed(d_dir),
        "shortcut_path": str(d_dir / DESKTOP_ENTRY_NAME),
        "autostart_enabled": is_user_autostart_enabled(a_dir),
        "autostart_path": str(a_dir / TRAY_AUTOSTART_NAME),
        "system_autostart_exists": (Path("/etc/xdg/autostart") / TRAY_AUTOSTART_NAME).exists(),
        "tray_running": is_tray_running(),
    }
