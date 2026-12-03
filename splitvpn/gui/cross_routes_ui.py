"""Profiles-tab customizable cross-routes group builder."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from .priv import _esc
from .widgets import _combo_row, _entry_row, _spin_row, _switch_row


def build_cross_routes_group(win: Any, prof: dict[str, Any], pkey: str, profiles: dict[str, Any], ed: dict[str, Any]) -> Adw.PreferencesGroup:
    cr_grp = Adw.PreferencesGroup(title="Customizable Cross-Routes (Profile-Scoped)")
    cr_grp.set_description("Route other tunnels' traffic or custom subnets through this tunnel on demand")
    add_cr_btn = Gtk.Button(label="+ Add Cross-Route")
    add_cr_btn.connect("clicked", win._on_add_cross_route)
    cr_grp.set_header_suffix(add_cr_btn)

    peer_choices = [("", "(Custom Subnets Only)"), *[(k, f"{v['label']} ({k})") for k, v in profiles.items() if k != pkey]]
    ed["cross_rows"] = []
    if not prof.get("cross_routes"):
        cr_grp.add(Adw.ActionRow(title="No cross-routes configured", subtitle="Click + Add Cross-Route to forward another profile or custom subnets through this tunnel"))
    for idx, cr in enumerate(prof.get("cross_routes", [])):
        src_desc = cr.get("target_profile") or (", ".join(cr.get("subnets", [])) or "Custom Subnets")
        cr_exp = Adw.ExpanderRow(
            title=_esc(cr.get("label") or src_desc),
            subtitle=_esc(f"Exit via {prof['label']} ← {src_desc} | Metric: {cr['metric']} | {'Quick Toggle' if cr.get('quick_toggle', True) else 'Hidden'}"),
        )
        cr_exit_row = Adw.ActionRow(title="Target Tunnel (Exit / Current Profile)", subtitle=_esc(f"{prof['label']} ({pkey})"))
        cr_en = _switch_row("Cross-Route Active", "Auto-disabled when source profile is up and auto-enabled when down", cr.get("enabled", False), help_key="cr_enabled")
        cr_q = _switch_row("Show in Quick Toggles & Tray", "", cr.get("quick_toggle", True), help_key="cr_quick")
        cr_lbl = _entry_row("Label", cr.get("label", ""), help_key="cr_label")
        cr_tgt, cr_tgt_keys = _combo_row("Source Profile to Route (optional)", "", peer_choices, cr.get("target_profile", ""), help_key="cr_target")
        cr_subs = _entry_row("Custom Subnets (or override)", ", ".join(cr.get("subnets", [])), help_key="cr_subnets")
        cr_met = _spin_row("Metric", "", int(cr.get("metric", 200)), 1, 65535, help_key="cr_metric")
        del_cr_row = Adw.ActionRow(title="Remove Cross-Route")
        del_cr_btn = Gtk.Button(label="Remove", valign=Gtk.Align.CENTER)
        del_cr_btn.add_css_class("destructive-action")
        del_cr_btn.connect("clicked", lambda _b, i=idx: win._on_remove_cross_route(i))
        del_cr_row.add_suffix(del_cr_btn)
        for row in (cr_exit_row, cr_en, cr_q, cr_lbl, cr_tgt, cr_subs, cr_met, del_cr_row):
            cr_exp.add_row(row)
        cr_grp.add(cr_exp)
        ed["cross_rows"].append({
            "id": cr["id"], "row": cr_exp, "enabled": cr_en, "quick": cr_q,
            "label": cr_lbl, "target": cr_tgt, "target_keys": cr_tgt_keys, "subnets": cr_subs, "metric": cr_met,
        })
    return cr_grp
