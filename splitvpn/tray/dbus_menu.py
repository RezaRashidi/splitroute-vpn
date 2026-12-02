"""DBusMenu property and method invocation handlers."""

from __future__ import annotations

from typing import Any, Callable
from gi.repository import Gio, GLib


def menu_property_variant(prop: str) -> GLib.Variant | None:
    return {
        "Version": GLib.Variant("u", 3),
        "TextDirection": GLib.Variant("s", "ltr"),
        "Status": GLib.Variant("s", "normal"),
        "IconThemePath": GLib.Variant("as", []),
    }.get(prop)


def menu_layout_tuple(menu_items: list[tuple[int, dict[str, GLib.Variant], Any]], item_id: int) -> GLib.Variant:
    if item_id == 0:
        children = [GLib.Variant("(ia{sv}av)", (mid, props, [])) for mid, props, _cb in menu_items]
        return GLib.Variant("(ia{sv}av)", (0, {"children-display": GLib.Variant("s", "submenu")}, children))
    for mid, props, _cb in menu_items:
        if mid == item_id:
            return GLib.Variant("(ia{sv}av)", (mid, props, []))
    return GLib.Variant("(ia{sv}av)", (item_id, {}, []))


def _dispatch_click(menu_items: list[tuple[int, dict[str, GLib.Variant], Any]], item_id: int) -> None:
    for mid, _props, cb in menu_items:
        if mid == item_id and callable(cb):
            GLib.idle_add(cb)
            break


def handle_menu_call(
    method: str,
    params: GLib.Variant,
    inv: Gio.DBusMethodInvocation,
    *,
    menu_items: list[tuple[int, dict[str, GLib.Variant], Any]],
    revision: int,
    on_refresh: Callable[[], Any],
) -> None:
    if method == "GetLayout":
        parent_id, _depth, _props = params.unpack()
        inv.return_value(GLib.Variant.new_tuple(GLib.Variant("u", revision), menu_layout_tuple(menu_items, parent_id)))
    elif method == "GetGroupProperties":
        ids, _props = params.unpack()
        inv.return_value(GLib.Variant("(a(ia{sv}))", ([(mid, props) for mid, props, _ in menu_items if not ids or mid in ids],)))
    elif method == "GetProperty":
        item_id, prop_name = params.unpack()
        val = next((props[prop_name] for mid, props, _ in menu_items if mid == item_id and prop_name in props), GLib.Variant("s", ""))
        inv.return_value(GLib.Variant("(v)", (val,)))
    elif method == "Event":
        item_id, ev_id, _data, _ts = params.unpack()
        if ev_id == "clicked":
            _dispatch_click(menu_items, item_id)
        inv.return_value(None)
    elif method == "EventGroup":
        for item_id, ev_id, _data, _ts in params.unpack()[0]:
            if ev_id == "clicked":
                _dispatch_click(menu_items, item_id)
        inv.return_value(GLib.Variant("(ai)", ([],)))
    elif method == "AboutToShow":
        on_refresh()
        inv.return_value(GLib.Variant("(b)", (True,)))
    elif method == "AboutToShowGroup":
        on_refresh()
        inv.return_value(GLib.Variant("(aiai)", (params.unpack()[0], [])))
    else:
        inv.return_value(None)
