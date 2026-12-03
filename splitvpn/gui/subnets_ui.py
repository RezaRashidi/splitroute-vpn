"""Dynamic unlimited Tunnel Subnets GTK4 group builder & collector."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from .priv import _esc
from .widgets import _combo_row, _entry_row, _switch_row


def _initial_subnet_items(prof: dict[str, Any]) -> list[dict[str, Any]]:
    if "subnets" in prof:
        return list(prof.get("subnets") or [])
    return [
        *({"enabled": True, "cidr": c, "role": "primary", "metric": None} for c in (prof.get("primary_subnets") or [])),
        *({"enabled": True, "cidr": c, "role": "extra", "metric": None} for c in (prof.get("extra_subnets") or [])),
    ]


def build_tunnel_subnets_group(win: Any, prof: dict[str, Any], ed: dict[str, Any]) -> Adw.PreferencesGroup:
    sub_grp = Adw.PreferencesGroup(
        title="Tunnel Subnets",
        description="IPv4 networks/hosts routed through this tunnel (add as many subnets as needed)",
    )
    add_btn = Gtk.Button(label="+ Add Subnet")
    add_btn.connect("clicked", win._on_add_tunnel_subnet)
    sub_grp.set_header_suffix(add_btn)

    ed["subnet_rows"] = []
    items = _initial_subnet_items(prof)
    if not items:
        sub_grp.add(Adw.ActionRow(
            title="No tunnel subnets configured",
            subtitle="Click + Add Subnet to add CIDRs (or leave empty when using only 1:1 NAT Map / Custom Routes)",
        ))
    role_choices = [("primary", "Primary (Direct + Cross)"), ("extra", "Extra (Direct Only)")]
    for idx, sub in enumerate(items):
        cidr = sub.get("cidr", "")
        state_txt = "Active" if sub.get("enabled", True) else "Disabled"
        role_txt = "Primary" if sub.get("role", "primary") == "primary" else "Extra"
        met_val = sub.get("metric")
        met_txt = str(met_val) if met_val is not None else "Auto (Primary)"
        sub_exp = Adw.ExpanderRow(
            title=_esc(cidr or "(new subnet)"),
            subtitle=_esc(f"{state_txt} | Role: {role_txt} | Metric: {met_txt}"),
        )
        en_row = _switch_row("Subnet Active", "Temporarily pause routing this CIDR without removing it", sub.get("enabled", True), help_key="sub_enabled")
        cidr_row = _entry_row("Subnet CIDR (IPv4/mask)", cidr, help_key="sub_cidr")
        role_row, role_keys = _combo_row("Subnet Role", "Primary subnets are also forwarded by peer cross-routes targeting this profile", role_choices, sub.get("role", "primary"), help_key="sub_role")
        met_row = _entry_row("Metric Override (blank = Global Primary Metric)", "" if met_val is None else str(met_val), help_key="sub_metric")
        rm_row = Adw.ActionRow(title="Remove Subnet")
        rm_btn = Gtk.Button(label="Remove", valign=Gtk.Align.CENTER)
        rm_btn.add_css_class("destructive-action")
        rm_btn.connect("clicked", lambda _b, i=idx: win._on_remove_tunnel_subnet(i))
        rm_row.add_suffix(rm_btn)
        for r in (en_row, cidr_row, role_row, met_row, rm_row):
            sub_exp.add_row(r)
        sub_grp.add(sub_exp)
        ed["subnet_rows"].append({"row": sub_exp, "enabled": en_row, "cidr": cidr_row, "role": role_row, "role_keys": role_keys, "metric": met_row})
    return sub_grp


def collect_subnet_rows(ed: dict[str, Any], prof: dict[str, Any]) -> None:
    entries: list[dict[str, Any]] = []
    for s_ed in ed.get("subnet_rows", []):
        cidr = s_ed["cidr"].get_text().strip()
        if not cidr:
            continue
        raw_m = s_ed["metric"].get_text().strip()
        metric = int(raw_m) if raw_m else None
        role = s_ed["role_keys"][s_ed["role"].get_selected()]
        entries.append({"enabled": s_ed["enabled"].get_active(), "cidr": cidr, "role": role, "metric": metric})
    prof["subnets"] = entries
    prof["primary_subnets"] = [s["cidr"] for s in entries if s["enabled"] and s["role"] == "primary"]
    prof["extra_subnets"] = [s["cidr"] for s in entries if s["enabled"] and s["role"] == "extra"]
