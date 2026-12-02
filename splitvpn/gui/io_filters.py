"""JSON file dialog filter and async finish helper."""

from __future__ import annotations

from typing import Any
from gi.repository import Gio, Gtk


def json_file_filters() -> Gio.ListStore:
    store = Gio.ListStore.new(Gtk.FileFilter)
    f_json, f_all = Gtk.FileFilter(), Gtk.FileFilter()
    f_json.set_name("SplitRoute JSON files (*.json)")
    f_json.add_pattern("*.json")
    f_all.set_name("All files")
    f_all.add_pattern("*")
    store.append(f_json)
    store.append(f_all)
    return store


def safe_dialog_finish(fn: Any, res: Gio.AsyncResult) -> Any:
    try:
        return fn(res)
    except Exception:
        return None
