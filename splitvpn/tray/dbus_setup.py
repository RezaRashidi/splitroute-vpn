"""DBus object export, watcher registration, and directory monitor helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable
from gi.repository import Gio, GLib

from ..config import RUNTIME_DIR
from .icons import _SENT_NOTIFS, _tray_pkg
from .menu_xml import DBUSMENU_XML
from .sni_xml import SNI_XML


def register_dbus_objects(svc: Any) -> None:
    sni_info = Gio.DBusNodeInfo.new_for_xml(SNI_XML)
    menu_info = Gio.DBusNodeInfo.new_for_xml(DBUSMENU_XML)
    svc._bus.register_object("/StatusNotifierItem", sni_info.interfaces[0], svc._on_sni_call, svc._on_sni_get_prop, None)
    svc._bus.register_object("/MenuBar", menu_info.interfaces[0], svc._on_menu_call, svc._on_menu_get_prop, None)
    svc._bus.signal_subscribe(
        "org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged",
        "/org/freedesktop/DBus", "org.kde.StatusNotifierWatcher",
        Gio.DBusSignalFlags.NONE, lambda *_a: register_watcher(svc._bus),
    )

    def _on_notif_action(_c: Any, _s: str, _p: str, _i: str, _sig: str, params: GLib.Variant) -> None:
        nid, _act = params.unpack()
        if int(nid) in _SENT_NOTIFS:
            _SENT_NOTIFS.discard(int(nid))
            GLib.idle_add(svc._launch_gui)

    def _on_notif_closed(_c: Any, _s: str, _p: str, _i: str, _sig: str, params: GLib.Variant) -> None:
        _SENT_NOTIFS.discard(int(params.unpack()[0]))

    for member, cb in (("ActionInvoked", _on_notif_action), ("NotificationClosed", _on_notif_closed)):
        svc._bus.signal_subscribe(
            "org.freedesktop.Notifications", "org.freedesktop.Notifications",
            member, "/org/freedesktop/Notifications", None, Gio.DBusSignalFlags.NONE, cb,
        )


def register_watcher(bus: Gio.DBusConnection) -> None:
    try:
        bus.call(
            "org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher",
            "org.kde.StatusNotifierWatcher", "RegisterStatusNotifierItem",
            GLib.Variant("(s)", (bus.get_unique_name(),)),
            None, Gio.DBusCallFlags.NONE, 2000, None, None,
        )
    except Exception:
        pass


_WATCH_FILES = {"state-stamp", "config.json", "desired.json", "events.jsonl"}


def setup_state_monitors(on_changed: Callable[[], Any]) -> list[Gio.FileMonitor]:
    monitors: list[Gio.FileMonitor] = []
    rt_dir = getattr(_tray_pkg(), "RUNTIME_DIR", RUNTIME_DIR)
    pending: dict[str, int | None] = {"id": None}

    def _fire() -> bool:
        pending["id"] = None
        on_changed()
        return GLib.SOURCE_REMOVE

    def _on_fs(_mon: Any, gfile: Any, *_a: Any) -> None:
        name = gfile.get_basename() if gfile else ""
        if name and name not in _WATCH_FILES:
            return
        if pending["id"] is not None:
            GLib.source_remove(pending["id"])
        pending["id"] = GLib.timeout_add(150, _fire)

    for path in (rt_dir, Path("/etc/splitvpn")):
        try:
            if Path(path).exists():
                mon = Gio.File.new_for_path(str(path)).monitor_directory(Gio.FileMonitorFlags.NONE, None)
                mon.connect("changed", _on_fs)
                monitors.append(mon)
        except Exception:
            pass
    return monitors
