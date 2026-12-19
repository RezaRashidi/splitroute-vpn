"""Profiles tab selector pill bar, missing-dep banner & base group builders."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from ..config import PROTOCOLS_SUPPORTED
from .priv import _esc
from .widgets import _attach_help, _combo_row, _entry_row, _spin_row, _switch_row


def build_profile_selector_bar(win: Any, profiles: dict[str, Any]) -> Gtk.Box:
    bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    pills_scroll = Gtk.ScrolledWindow(hexpand=True)
    pills_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.NEVER)
    pills_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
    for pkey, pdata in profiles.items():
        btn = Gtk.Button(label=f"{pdata['label']} ({pdata['protocol'].upper()})")
        btn.add_css_class("suggested-action" if pkey == win.selected_profile else "pill")
        btn.connect("clicked", win._on_select_profile, pkey)
        pills_box.append(btn)
    pills_scroll.set_child(pills_box)
    bar.append(pills_scroll)

    add_btn = Gtk.Button(label="+ Add Profile")
    add_btn.connect("clicked", win._on_add_profile_dialog)
    del_btn = Gtk.Button(label="Delete")
    del_btn.add_css_class("destructive-action")
    del_btn.set_sensitive(len(profiles) > 1)
    del_btn.connect("clicked", win._on_delete_profile)
    top_save_btn = Gtk.Button(label="Save & Apply")
    top_save_btn.add_css_class("suggested-action")
    top_save_btn.connect("clicked", lambda _b: win._on_save_and_apply())
    for b in (add_btn, del_btn, top_save_btn):
        bar.append(b)
    return bar


def build_profile_base_group(win: Any, pkey: str, prof: dict[str, Any]) -> tuple[Adw.PreferencesGroup, dict[str, Any]]:
    proto = prof["protocol"]
    base_grp = Adw.PreferencesGroup(title=_esc(f"Profile: {pkey} ({proto.upper()})"), description="Protocol, endpoint, credentials, and network interface unit")
    lbl_row = _entry_row("Display Label", prof["label"], help_key="prof_label")
    desc_row = _entry_row("Description (AI / Notes)", prof.get("description", ""), help_key="prof_description")
    en_row = _switch_row("Profile Enabled", "", prof.get("enabled", True), help_key="prof_enabled")
    def_row = _switch_row("Connect with All On", "Include in bulk connect / autostart defaults", prof.get("default_connect", True), help_key="prof_default_connect")
    proto_row, proto_keys = _combo_row("VPN Protocol", "Changing protocol refreshes protocol options below", [(p, p.upper()) for p in PROTOCOLS_SUPPORTED], proto, help_key="prof_protocol")
    proto_row.connect("notify::selected", win._on_protocol_combo_changed)
    srv_row = _entry_row("Server Host / IPv4", prof["server"], help_key="prof_server")
    user_row = _entry_row("Username (leave empty if cert/key auth)", prof.get("username", ""), help_key="prof_username")
    unit_row = _spin_row("Interface Unit Number", f"Assigned interface will be {proto} / ppp/wg/ovpn{prof['unit']}", int(prof["unit"]), 0, 999, help_key="prof_unit")

    for r in (lbl_row, desc_row, en_row, def_row, proto_row, srv_row, user_row, unit_row):
        base_grp.add(r)

    if proto in ("wireguard", "openvpn"):
        imp_row = Adw.ActionRow(title=_esc(f"Import {'WireGuard .conf' if proto == 'wireguard' else 'OpenVPN .ovpn'}"), subtitle="Automatically strips default-gateway hijack directives on import")
        _attach_help(imp_row, "prof_import")
        imp_btn = Gtk.Button(label="Browse File...", valign=Gtk.Align.CENTER)
        imp_btn.connect("clicked", lambda _b, p=proto: win._on_import_profile_file(p))
        imp_row.add_suffix(imp_btn)
        base_grp.add(imp_row)

    ed: dict[str, Any] = {
        "profile_key": pkey, "rendered_protocol": proto,
        "label": lbl_row, "description": desc_row, "enabled": en_row, "default_connect": def_row,
        "protocol": proto_row, "protocol_keys": proto_keys,
        "server": srv_row, "username": user_row, "unit": unit_row,
    }
    return base_grp, ed
