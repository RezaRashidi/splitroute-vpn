"""Logs tab UI builder, filter controls, and live refresh logic."""

from __future__ import annotations

from typing import Any
from gi.repository import Gdk, GLib, Gtk

from ..logger import format_log_record, read_logs
from .constants import LOG_CATEGORIES


def build_logs_tab(win: Any) -> None:
    bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    win.log_level_dd = Gtk.DropDown.new_from_strings(["ALL", "CMD", "INFO", "WARN", "ERROR"])
    win.log_cat_dd = Gtk.DropDown.new_from_strings([c.upper() for c in LOG_CATEGORIES])
    win.log_prof_dd = Gtk.DropDown.new_from_strings(["ALL", "system", *list(win.cfg["profiles"].keys())])
    win.log_search = Gtk.SearchEntry(placeholder_text="Filter commands, IPs, errors...", hexpand=True)
    win.log_auto_sw = Gtk.CheckButton(label="Auto (3s)")

    refresh_btn = Gtk.Button(label="Refresh")
    refresh_btn.connect("clicked", lambda _b: win.refresh_logs_view())
    copy_btn = Gtk.Button(label="Copy")
    copy_btn.connect("clicked", win._on_copy_logs)

    for dd in (win.log_level_dd, win.log_cat_dd, win.log_prof_dd):
        dd.connect("notify::selected", lambda *_a: win.refresh_logs_view())
    win.log_search.connect("search-changed", lambda _e: win.refresh_logs_view())
    win.log_auto_sw.connect("toggled", win._on_log_auto_toggled)

    for w in (win.log_level_dd, win.log_cat_dd, win.log_prof_dd, win.log_search, win.log_auto_sw, refresh_btn, copy_btn):
        bar.append(w)
    win.logs_box.append(bar)

    win.log_tv = Gtk.TextView(editable=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
    win.log_buf = win.log_tv.get_buffer()
    scroll = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
    scroll.set_child(win.log_tv)
    win.logs_box.append(scroll)


def on_log_auto_toggled(win: Any, btn: Gtk.CheckButton) -> None:
    if btn.get_active() and win._log_auto_timer_id is None:
        win._log_auto_timer_id = GLib.timeout_add_seconds(3, win._auto_log_tick)
    elif not btn.get_active() and win._log_auto_timer_id is not None:
        GLib.source_remove(win._log_auto_timer_id)
        win._log_auto_timer_id = None


def refresh_log_profile_dropdown(win: Any) -> None:
    if not hasattr(win, "log_prof_dd"):
        return
    cur_model = win.log_prof_dd.get_model()
    cur_sel = cur_model.get_string(win.log_prof_dd.get_selected()) if cur_model else "ALL"
    new_items = ["ALL", "system", *list(win.cfg["profiles"].keys())]
    win.log_prof_dd.set_model(Gtk.StringList.new(new_items))
    if cur_sel in new_items:
        win.log_prof_dd.set_selected(new_items.index(cur_sel))


def refresh_logs_view(win: Any) -> None:
    if not hasattr(win, "log_buf"):
        return
    lvl = ["ALL", "CMD", "INFO", "WARN", "ERROR"][win.log_level_dd.get_selected()]
    cat = LOG_CATEGORIES[win.log_cat_dd.get_selected()]
    prof_model = win.log_prof_dd.get_model()
    prof = prof_model.get_string(win.log_prof_dd.get_selected()) if prof_model else "ALL"
    recs = read_logs(
        lines=300,
        level_filter=None if lvl == "ALL" else lvl,
        category_filter=None if cat == "all" else cat,
        profile_filter=None if prof == "ALL" else prof,
        search=win.log_search.get_text().strip() or None,
    )
    txt = "\n".join(format_log_record(r) for r in recs) if recs else "(No log entries matching current filters)"
    win.log_buf.set_text(txt)


def copy_logs_to_clipboard(win: Any) -> None:
    txt = win.log_buf.get_text(win.log_buf.get_start_iter(), win.log_buf.get_end_iter(), True)
    Gdk.Display.get_default().get_clipboard().set(txt)
    win._toast("Logs copied to clipboard")
