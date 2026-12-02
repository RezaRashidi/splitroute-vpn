"""Reusable Libadwaita preference rows, help popovers, and file filters."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from ..help_texts import FIELD_HELP
from .priv import _esc


def _build_help_popover(help_key: str) -> Gtk.Popover:
    """Create a plain-language help & scenario popover for a form field."""
    title, summary, scenario = FIELD_HELP[help_key]
    pop = Gtk.Popover()
    pop.set_autohide(True)
    pop.set_has_arrow(True)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
    for prop, val in (("margin_top", 12), ("margin_bottom", 12), ("margin_start", 14), ("margin_end", 14)):
        setattr(box, prop, val)
    head = Gtk.Label(xalign=0, wrap=True, max_width_chars=44)
    head.set_markup(f"<b>{_esc(title)}</b>")
    box.append(head)
    body = Gtk.Label(label=summary, xalign=0, wrap=True, max_width_chars=44)
    body.set_use_markup(False)
    box.append(body)
    if scenario:
        box.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
        tip = Gtk.Label(label=scenario, xalign=0, wrap=True, max_width_chars=44)
        tip.set_use_markup(False)
        tip.add_css_class("dim-label")
        tip.add_css_class("caption")
        box.append(tip)
    pop.set_child(box)
    return pop


def _attach_help(row: Any, help_key: str | None) -> Any:
    """Attach a clickable `?` help icon popover to any Libadwaita preference row."""
    if not help_key or help_key not in FIELD_HELP:
        return row
    btn = Gtk.MenuButton(icon_name="help-about-symbolic", valign=Gtk.Align.CENTER, tooltip_text=f"Help: {FIELD_HELP[help_key][0]}")
    btn.add_css_class("flat")
    btn.add_css_class("circular")
    btn.set_popover(_build_help_popover(help_key))
    row.add_suffix(btn)
    return row


def _spin_row(title: str, subtitle: str, val: int, lo: int, hi: int, step: int = 1, help_key: str | None = None) -> Adw.SpinRow:
    adj = Gtk.Adjustment(value=float(val), lower=float(lo), upper=float(hi), step_increment=float(step), page_increment=float(step * 10))
    row = Adw.SpinRow(adjustment=adj, climb_rate=1.0, digits=0)
    row.set_title(_esc(title))
    if subtitle:
        row.set_subtitle(_esc(subtitle))
    return _attach_help(row, help_key)


def _combo_row(title: str, subtitle: str, items: list[tuple[str, str]], selected: str, help_key: str | None = None) -> tuple[Adw.ComboRow, list[str]]:
    row = Adw.ComboRow()
    row.set_title(_esc(title))
    if subtitle:
        row.set_subtitle(_esc(subtitle))
    model, keys, sel_idx = Gtk.StringList(), [], 0
    for idx, (k, label) in enumerate(items):
        keys.append(k)
        model.append(label)
        if k == selected:
            sel_idx = idx
    row.set_model(model)
    row.set_selected(sel_idx)
    _attach_help(row, help_key)
    return row, keys


def _entry_row(title: str, text: str = "", *, password: bool = False, help_key: str | None = None) -> Adw.EntryRow:
    row = Adw.PasswordEntryRow() if password else Adw.EntryRow()
    row.set_title(_esc(title))
    if text:
        row.set_text(str(text))
    return _attach_help(row, help_key)


def _switch_row(title: str, subtitle: str, active: bool, help_key: str | None = None) -> Adw.SwitchRow:
    row = Adw.SwitchRow()
    row.set_title(_esc(title))
    if subtitle:
        row.set_subtitle(_esc(subtitle))
    row.set_active(bool(active))
    return _attach_help(row, help_key)
