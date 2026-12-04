"""StatusNotifierItem status projection, properties & signal helpers."""

from __future__ import annotations

from typing import Any
from gi.repository import Gio, GLib

from .icons import _resolve_icon_spec


def sni_status_and_icon(st: dict[str, Any]) -> tuple[str, str, str, str, list[tuple[int, int, bytes]]]:
    """Return (SNI Status, IconThemePath, IconName, Title, Pixmaps). Never Passive while enabled."""
    if not st.get("tray", {}).get("enabled", True):
        theme, icon, px = _resolve_icon_spec("splitvpn-disconnected")
        return "Passive", theme, icon, "SplitRoute VPN: Hidden", px
    active = int(st.get("active_count", 0))
    has_err = any(p.get("last_error") for p in st.get("profiles", {}).values())
    if active > 0:
        up_names = ", ".join(p["label"] for p in st["profiles"].values() if p["connected"])
        theme, icon, px = _resolve_icon_spec("splitvpn-connected")
        return ("NeedsAttention" if has_err else "Active"), theme, icon, f"SplitRoute VPN: {up_names}", px
    if has_err:
        theme, icon, px = _resolve_icon_spec("splitvpn-error")
        return "NeedsAttention", theme, icon, "SplitRoute VPN: Attention needed", px
    theme, icon, px = _resolve_icon_spec("splitvpn-disconnected")
    return "Active", theme, icon, "SplitRoute VPN: Disconnected", px


def sni_property_variant(st: dict[str, Any], prop: str) -> GLib.Variant | None:
    sni_status, theme_path, icon_name, title, pixmaps = sni_status_and_icon(st)
    _, attn_icon, attn_px = _resolve_icon_spec("splitvpn-error")
    return {
        "Category": GLib.Variant("s", "SystemServices"),
        "Id": GLib.Variant("s", "splitvpn-tray"),
        "Title": GLib.Variant("s", title),
        "Status": GLib.Variant("s", sni_status),
        "WindowId": GLib.Variant("i", 0),
        "IconThemePath": GLib.Variant("s", theme_path),
        "Menu": GLib.Variant("o", "/MenuBar"),
        "ItemIsMenu": GLib.Variant("b", st.get("tray", {}).get("left_click_action") == "open_menu"),
        "IconName": GLib.Variant("s", icon_name),
        "IconPixmap": GLib.Variant("a(iiay)", pixmaps),
        "OverlayIconName": GLib.Variant("s", ""),
        "OverlayIconPixmap": GLib.Variant("a(iiay)", []),
        "AttentionIconName": GLib.Variant("s", attn_icon),
        "AttentionIconPixmap": GLib.Variant("a(iiay)", attn_px),
        "AttentionMovieName": GLib.Variant("s", ""),
    }.get(prop)


def emit_sni_updates(bus: Gio.DBusConnection, st: dict[str, Any], revision: int) -> None:
    sni_status, theme_path, icon_name, title, pixmaps = sni_status_and_icon(st)
    for sig in ("NewIcon", "NewTitle"):
        bus.emit_signal(None, "/StatusNotifierItem", "org.kde.StatusNotifierItem", sig, None)
    bus.emit_signal(None, "/StatusNotifierItem", "org.kde.StatusNotifierItem", "NewStatus", GLib.Variant("(s)", (sni_status,)))
    bus.emit_signal(
        None, "/StatusNotifierItem", "org.freedesktop.DBus.Properties", "PropertiesChanged",
        GLib.Variant("(sa{sv}as)", ("org.kde.StatusNotifierItem", {
            "Status": GLib.Variant("s", sni_status), "IconName": GLib.Variant("s", icon_name),
            "IconPixmap": GLib.Variant("a(iiay)", pixmaps), "IconThemePath": GLib.Variant("s", theme_path),
            "Title": GLib.Variant("s", title),
        }, [])),
    )
    bus.emit_signal(None, "/MenuBar", "com.canonical.dbusmenu", "LayoutUpdated", GLib.Variant("(ui)", (revision, 0)))
