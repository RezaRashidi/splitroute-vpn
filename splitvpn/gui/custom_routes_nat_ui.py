"""Custom kernel routes, 1:1 NAT Map, per-profile mangle & footer UI builders."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from .priv import _esc
from .widgets import _entry_row, _spin_row, _switch_row


def build_custom_routes_group(win: Any, prof: dict[str, Any], ed: dict[str, Any]) -> Adw.PreferencesGroup:
    route_grp = Adw.PreferencesGroup(title="Custom Kernel Routes")
    add_rt_btn = Gtk.Button(label="+ Add Route")
    add_rt_btn.connect("clicked", win._on_add_custom_route)
    route_grp.set_header_suffix(add_rt_btn)
    ed["custom_route_rows"] = []
    for idx, cr in enumerate(prof.get("custom_routes", [])):
        rt_exp = Adw.ExpanderRow(
            title=_esc(cr.get("cidr", "")),
            subtitle=_esc(f"metric={cr.get('metric', 100)} table={cr.get('table', 'main')} via={cr.get('via') or '-'}"),
        )
        rt_en = _switch_row("Enabled", "", cr.get("enabled", True), help_key="rt_enabled")
        rt_cidr = _entry_row("CIDR", cr.get("cidr", ""), help_key="rt_cidr")
        rt_met = _spin_row("Metric", "", int(cr.get("metric", 100)), 1, 65535, help_key="rt_metric")
        rt_tbl = _entry_row("Routing Table (main or number)", str(cr.get("table", "main")), help_key="rt_table")
        rt_via = _entry_row("Next Hop IP (optional)", str(cr.get("via") or ""), help_key="rt_via")
        rm_rt_row = Adw.ActionRow(title="Remove Route")
        rm_rt_btn = Gtk.Button(label="Remove", valign=Gtk.Align.CENTER)
        rm_rt_btn.add_css_class("destructive-action")
        rm_rt_btn.connect("clicked", lambda _b, i=idx: win._on_remove_custom_route(i))
        rm_rt_row.add_suffix(rm_rt_btn)
        for r in (rt_en, rt_cidr, rt_met, rt_tbl, rt_via, rm_rt_row):
            rt_exp.add_row(r)
        route_grp.add(rt_exp)
        ed["custom_route_rows"].append({"row": rt_exp, "enabled": rt_en, "cidr": rt_cidr, "metric": rt_met, "table": rt_tbl, "via": rt_via})
    return route_grp


def build_nat_map_group(prof: dict[str, Any], ed: dict[str, Any]) -> Adw.PreferencesGroup:
    nat_map = prof.get("nat_map") or {}
    nat_grp = Adw.PreferencesGroup(title="1:1 NAT Map (Overlapping Subnet Safe Isolation)")
    nat_grp.set_description("Reach remote overlapping subnets via a distinct local alias CIDR without hijacking local LAN")
    ed["nat_enabled"] = _switch_row("Enable 1:1 NAT Map", "", bool(prof.get("nat_map") and nat_map.get("enabled", True)), help_key="nat_enabled")
    ed["nat_from"] = _entry_row("Remote Tunnel CIDR (from_cidr)", nat_map.get("from_cidr", ""), help_key="nat_from")
    ed["nat_to"] = _entry_row("Local Alias CIDR (to_cidr)", nat_map.get("to_cidr", ""), help_key="nat_to")
    ed["nat_fwmark"] = _entry_row("Fwmark (hex, e.g. 0x110)", nat_map.get("fwmark", "0x110"), help_key="nat_fwmark")
    ed["nat_table"] = _spin_row("Dedicated Routing Table ID", "", int(nat_map.get("table_id", 1100 + int(prof["unit"]))), 1, 60000, help_key="nat_table")
    ed["nat_masq"] = _switch_row("Masquerade SNAT on Tunnel Egress", "", nat_map.get("masquerade", True), help_key="nat_masq")
    for r in (ed["nat_enabled"], ed["nat_from"], ed["nat_to"], ed["nat_fwmark"], ed["nat_table"], ed["nat_masq"]):
        nat_grp.add(r)
    return nat_grp


def build_profile_mangle_and_footer(win: Any, prof: dict[str, Any], ed: dict[str, Any]) -> tuple[Adw.PreferencesGroup, Gtk.Box]:
    mg_grp = Adw.PreferencesGroup(title="Per-Profile Mangle &amp; Custom Netfilter Rules")
    add_mg_btn = Gtk.Button(label="+ Add Rule")
    add_mg_btn.connect("clicked", lambda _b: win._on_add_mangle_rule(profile_scoped=True))
    mg_grp.set_header_suffix(add_mg_btn)
    ed["mangle_rows"] = []
    for idx, mr in enumerate(prof.get("mangle_rules", [])):
        exp, m_ed = win._build_mangle_editor_row(mr, lambda i=idx: win._on_remove_mangle_rule(i, profile_scoped=True))
        mg_grp.add(exp)
        ed["mangle_rows"].append(m_ed)

    foot = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10, halign=Gtk.Align.END)
    reload_btn = Gtk.Button(label="Discard / Reload")
    reload_btn.connect("clicked", lambda _b: win.refresh_all(reload_cfg=True))
    save_btn = Gtk.Button(label="Save & Apply All Configuration")
    save_btn.add_css_class("suggested-action")
    save_btn.connect("clicked", lambda _b: win._on_save_and_apply())
    foot.append(reload_btn)
    foot.append(save_btn)
    return mg_grp, foot
