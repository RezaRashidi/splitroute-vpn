"""Base Adw.ApplicationWindow shell and lifecycle coordination."""

from __future__ import annotations

from typing import Any, Callable
from gi.repository import Adw, GLib, Gtk

from .. import APP_ID, APP_NAME, __version__
from ..config import load_config
from ..engine import get_status
from .constants import _gui_pkg
from .live_monitor import attach_live_status_monitor, detach_live_status_monitor
from .logs_tab import refresh_log_profile_dropdown
from .window_layout import add_plain_page, add_scrolled_page, rebuild_preserving_scroll, setup_window_chrome


class SplitVpnWindowCore(Adw.ApplicationWindow):
    """Window frame, view stack, toasts, dialogs, and scroll-preserving rebuilds."""

    def __init__(self, app: Adw.Application, initial_tab: str = "control") -> None:
        super().__init__(application=app, title=f"{APP_NAME} v{__version__}")
        self.set_default_size(1020, 760)
        self.set_icon_name(APP_ID)

        pkg = _gui_pkg()
        self.cfg: dict[str, Any] = getattr(pkg, "load_config", load_config)()
        self.status: dict[str, Any] = getattr(pkg, "get_status", get_status)()
        self.secret_drafts: dict[str, dict[str, str]] = {}
        self.selected_profile: str = next(iter(self.cfg["profiles"].keys()))
        self._busy_toggle = False
        self._profile_editors: dict[str, Any] = {}
        self._settings_editors: dict[str, Any] = {}
        self._page_scrolls: dict[str, Gtk.ScrolledWindow] = {}
        self._log_auto_timer_id: int | None = None
        setup_window_chrome(self)
        self._build_logs_tab()
        self.rebuild_control_tab()
        self.rebuild_profiles_tab()
        self.rebuild_settings_tab()
        if initial_tab in ("control", "profiles", "logs", "settings"):
            self.view_stack.set_visible_child_name(initial_tab)
        self.view_stack.connect("notify::visible-child-name", self._on_tab_changed)
        self.connect("close-request", self._on_close_request)
        attach_live_status_monitor(self)

    def _add_scrolled_page(self, name: str, title: str, icon: str, child_box: Gtk.Box) -> None:
        add_scrolled_page(self, name, title, icon, child_box)
    def _add_page(self, name: str, title: str, icon: str, child_box: Gtk.Box) -> None:
        add_plain_page(self, name, title, icon, child_box)
    def _toast(self, msg: str, timeout: int = 4) -> None:
        self.toast_overlay.add_toast(Adw.Toast(title=str(msg), timeout=timeout))
    def _show_error_dialog(self, heading: str, body: str) -> None:
        dlg = Adw.AlertDialog(heading=heading, body=body)
        dlg.add_response("ok", "OK")
        dlg.present(self)

    def _on_tab_changed(self, stack: Adw.ViewStack, _pspec: Any) -> None:
        tab = stack.get_visible_child_name()
        if tab == "logs":
            self.refresh_logs_view()
        elif tab == "control":
            self.status = getattr(_gui_pkg(), "get_status", get_status)()
            self.rebuild_control_tab()

    def _on_open_guide(self, _btn: Gtk.Button) -> None:
        self.view_stack.set_visible_child_name("settings")
        if hasattr(self, "_guide_rows") and self._guide_rows:
            self._guide_rows[0].set_expanded(True)

    def _rebuild_preserving_scroll(self, page_name: str, rebuild_fn: Callable[[], None], after_rebuild: Callable[[], None] | None = None) -> None:
        rebuild_preserving_scroll(self, page_name, rebuild_fn, after_rebuild)

    def _expand_last_editor_row(self, editors: dict[str, Any], key: str) -> None:
        items = editors.get(key) or []
        if items and items[-1].get("row") is not None:
            items[-1]["row"].set_expanded(True)

    def _on_close_request(self, _win: Gtk.Window) -> bool:
        detach_live_status_monitor(self)
        if self._log_auto_timer_id is not None:
            GLib.source_remove(self._log_auto_timer_id)
            self._log_auto_timer_id = None
        return False

    def refresh_all(self, *, reload_cfg: bool = False) -> None:
        pkg = _gui_pkg()
        if reload_cfg:
            self.cfg = getattr(pkg, "load_config", load_config)()
            if self.selected_profile not in self.cfg["profiles"]:
                self.selected_profile = next(iter(self.cfg["profiles"].keys()))
        self.status = getattr(pkg, "get_status", get_status)()
        refresh_log_profile_dropdown(self)
        self.rebuild_control_tab()
        self.rebuild_profiles_tab()
        self.rebuild_settings_tab()
        self.refresh_logs_view()
