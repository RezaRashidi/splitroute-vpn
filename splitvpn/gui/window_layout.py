"""Window chrome, page wrappers, and scroll-position preservation helpers."""

from __future__ import annotations

from typing import Any, Callable
from gi.repository import Adw, GLib, Gtk


def setup_window_chrome(win: Any) -> None:
    win.toast_overlay, toolbar_view, header = Adw.ToastOverlay(), Adw.ToolbarView(), Adw.HeaderBar()
    win.view_stack, win.view_switcher = Adw.ViewStack(), Adw.ViewSwitcher()
    win.view_switcher.set_stack(win.view_stack)
    win.view_switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
    header.set_title_widget(win.view_switcher)

    refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh Status")
    refresh_btn.connect("clicked", lambda _b: win.refresh_all())
    help_btn = Gtk.Button(icon_name="help-about-symbolic", tooltip_text="Open Plain-Language Help & Scenarios Guide")
    help_btn.connect("clicked", win._on_open_guide)
    header.pack_end(refresh_btn)
    header.pack_end(help_btn)
    toolbar_view.add_top_bar(header)
    toolbar_view.set_content(win.view_stack)
    win.toast_overlay.set_child(toolbar_view)
    win.set_content(win.toast_overlay)

    win.control_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
    win.profiles_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
    win.logs_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    win.settings_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
    win._add_scrolled_page("control", "Control", "network-vpn-symbolic", win.control_box)
    win._add_scrolled_page("profiles", "Profiles", "preferences-other-symbolic", win.profiles_box)
    win._add_page("logs", "Logs", "utilities-terminal-symbolic", win.logs_box)
    win._add_scrolled_page("settings", "Settings", "emblem-system-symbolic", win.settings_box)


def add_scrolled_page(win: Any, name: str, title: str, icon: str, child_box: Gtk.Box) -> None:
    for prop, val in (("margin_top", 16), ("margin_bottom", 24), ("margin_start", 18), ("margin_end", 18)):
        setattr(child_box, prop, val)
    clamp = Adw.Clamp(maximum_size=920)
    clamp.set_child(child_box)
    scroll = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
    scroll.set_child(clamp)
    win._page_scrolls[name] = scroll
    win.view_stack.add_titled_with_icon(scroll, name, title, icon).set_name(name)


def add_plain_page(win: Any, name: str, title: str, icon: str, child_box: Gtk.Box) -> None:
    for prop, val in (("margin_top", 14), ("margin_bottom", 14), ("margin_start", 16), ("margin_end", 16)):
        setattr(child_box, prop, val)
    win.view_stack.add_titled_with_icon(child_box, name, title, icon).set_name(name)


def rebuild_preserving_scroll(win: Any, page_name: str, rebuild_fn: Callable[[], None], after_rebuild: Callable[[], None] | None = None) -> None:
    scroll = win._page_scrolls.get(page_name)
    saved_y = scroll.get_vadjustment().get_value() if scroll else 0.0
    rebuild_fn()
    if after_rebuild:
        after_rebuild()
    if not scroll or saved_y <= 0:
        return

    def _restore() -> bool:
        vadj = scroll.get_vadjustment()
        vadj.set_value(min(saved_y, max(0.0, vadj.get_upper() - vadj.get_page_size())))
        return GLib.SOURCE_REMOVE

    GLib.idle_add(_restore)
    GLib.timeout_add(35, _restore)
