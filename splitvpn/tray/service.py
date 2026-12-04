"""SplitVpnTrayService orchestrating StatusNotifierItem, DBusMenu & monitors."""

from __future__ import annotations

import time
from typing import Any
from gi.repository import Gio, GLib

from ..engine import get_status
from .actions import execute_tray_action, launch_gui, run_ctl_bg
from .dbus_menu import handle_menu_call, menu_property_variant
from .dbus_setup import register_dbus_objects, register_watcher, setup_state_monitors
from .events import build_status_snapshot, poll_new_events
from .icons import _tray_pkg
from .menu_builder import build_tray_menu
from .sni_status import emit_sni_updates, sni_property_variant, sni_status_and_icon


class SplitVpnTrayService:
    """StatusNotifierItem + DBusMenu tray daemon with configurable left/middle/right clicks."""

    def __init__(self, loop: GLib.MainLoop) -> None:
        self._loop = loop
        self._bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        self._revision = 1
        self._status: dict[str, Any] = self._fetch_status()
        self._menu_items: list[tuple[int, dict[str, GLib.Variant], Any]] = []
        self._last_snapshot, self._last_event_ts = "", time.time()
        self._activation_token: str | None = None

        register_dbus_objects(self)
        self._rebuild_menu()
        register_watcher(self._bus)
        self._monitors = setup_state_monitors(self.refresh)
        GLib.timeout_add_seconds(60, self._periodic_refresh)

    def _fetch_status(self) -> dict[str, Any]:
        fn = getattr(_tray_pkg(), "get_status", get_status)
        try:
            return fn(light=True)
        except TypeError:
            return fn()

    def _periodic_refresh(self) -> bool:
        self.refresh()
        return GLib.SOURCE_CONTINUE

    def refresh(self) -> bool:
        try:
            self._status = self._fetch_status()
            snap = build_status_snapshot(self._status)
            if snap != self._last_snapshot:
                self._last_snapshot = snap
                self._rebuild_menu()
                self._emit_sni_updates()
            self._last_event_ts = poll_new_events(self._status, self._last_event_ts)
        except Exception:
            pass
        return False

    def _sni_status_and_icon(self) -> tuple[str, str, str, str, list[tuple[int, int, bytes]]]:
        return sni_status_and_icon(self._status)

    def _emit_sni_updates(self) -> None:
        self._revision += 1
        emit_sni_updates(self._bus, self._status, self._revision)

    def _run_ctl_bg(self, args: list[str]) -> None:
        run_ctl_bg(args, self.refresh)

    def _launch_gui(self) -> None:
        tok, self._activation_token = self._activation_token, None
        launch_gui(tok) if tok else launch_gui()

    def _rebuild_menu(self) -> None:
        self._menu_items = build_tray_menu(self._status, run_ctl=self._run_ctl_bg, launch_gui=self._launch_gui, quit_loop=self._loop.quit)

    def _on_sni_get_prop(self, _c: Any, _s: str, _p: str, _i: str, prop: str) -> GLib.Variant | None:
        return sni_property_variant(self._status, prop)

    def _on_sni_call(self, _c: Any, _s: str, _p: str, _i: str, method: str, params: GLib.Variant, inv: Gio.DBusMethodInvocation) -> None:
        tray_cfg = self._status.get("tray", {})
        if method == "ProvideXdgActivationToken":
            vals = params.unpack() if params else ()
            self._activation_token = str(vals[0]) if vals else None
        elif method == "Activate":
            execute_tray_action(tray_cfg.get("left_click_action", "open_gui"), tray_cfg.get("left_click_profile", ""), self.refresh, launch_fn=self._launch_gui)
        elif method in ("SecondaryActivate", "XAyatanaSecondaryActivate"):
            execute_tray_action(tray_cfg.get("middle_click_action", "toggle_all"), tray_cfg.get("left_click_profile", ""), self.refresh, launch_fn=self._launch_gui)
        elif method == "ContextMenu":
            self._emit_sni_updates()
        inv.return_value(None)

    def _on_menu_get_prop(self, _c: Any, _s: str, _p: str, _i: str, prop: str) -> GLib.Variant | None:
        return menu_property_variant(prop)

    def _on_menu_call(self, _c: Any, _s: str, _p: str, _i: str, method: str, params: GLib.Variant, inv: Gio.DBusMethodInvocation) -> None:
        handle_menu_call(method, params, inv, menu_items=self._menu_items, revision=self._revision, on_refresh=self.refresh)
