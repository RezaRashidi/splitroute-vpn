"""Shared tray paths and SVG/ARGB pixmap & notification helpers."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gio", "2.0")
gi.require_version("GLib", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

CTL_BIN = "/usr/local/bin/splitvpn-ctl"
GUI_BIN = "/usr/local/bin/splitvpn-gui"
HICOLOR_STATUS_DIR = Path("/usr/share/icons/hicolor/scalable/status")
LOCAL_ICONS_DIRS = [
    Path("/opt/splitvpn/icons"),
    Path(__file__).resolve().parent.parent.parent / "icons",
]

_PIXMAP_CACHE: dict[str, list[tuple[int, int, bytes]]] = {}


def _tray_pkg() -> Any:
    return sys.modules.get("splitvpn.tray")


def _svg_to_argb_pixmaps(svg_path: Path) -> list[tuple[int, int, bytes]]:
    """Render an SVG file into network-byte-order ARGB pixmaps (24px & 32px) cached in RAM."""
    key = str(svg_path)
    if key in _PIXMAP_CACHE:
        return _PIXMAP_CACHE[key]
    pixmaps: list[tuple[int, int, bytes]] = []
    if not svg_path.exists():
        return pixmaps
    try:
        gi.require_version("GdkPixbuf", "2.0")
        from gi.repository import GdkPixbuf  # noqa: E402

        for size in (24, 32):
            pb = GdkPixbuf.Pixbuf.new_from_file_at_size(key, size, size)
            if not pb or not pb.get_has_alpha():
                continue
            rgba = pb.get_pixels()
            argb = bytearray(len(rgba))
            argb[0::4] = rgba[3::4]
            argb[1::4] = rgba[0::4]
            argb[2::4] = rgba[1::4]
            argb[3::4] = rgba[2::4]
            pixmaps.append((pb.get_width(), pb.get_height(), bytes(argb)))
    except Exception:
        pixmaps = []
    _PIXMAP_CACHE[key] = pixmaps
    return pixmaps


def _resolve_icon_spec(icon_name: str) -> tuple[str, str, list[tuple[int, int, bytes]]]:
    """Return (IconThemePath, IconName_or_SVG_path, ARGB_Pixmaps) for GNOME/KDE/XFCE/Waybar."""
    for d in (HICOLOR_STATUS_DIR, *LOCAL_ICONS_DIRS):
        candidate = d / f"{icon_name}.svg"
        if candidate.exists():
            return "", str(candidate), _svg_to_argb_pixmaps(candidate)
    return "", "network-vpn-symbolic", []


def send_desktop_notification(title: str, body: str, icon: str = "splitvpn") -> None:
    """Send a cross-desktop notification over org.freedesktop.Notifications."""
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        bus.call_sync(
            "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications", "Notify",
            GLib.Variant("(susssasa{sv}i)", ("SplitRoute VPN", 0, icon, title, body, [], {}, 4500)),
            None, Gio.DBusCallFlags.NONE, 2000, None,
        )
    except Exception:
        pass
