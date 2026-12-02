"""Settings tab Guide, Import/Export, and Global Routing group builders."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from ..help_texts import SETTINGS_GUIDE_SECTIONS
from .priv import _esc
from .widgets import _attach_help, _entry_row, _spin_row, _switch_row


def build_guide_and_io_groups(win: Any) -> tuple[Adw.PreferencesGroup, Adw.PreferencesGroup]:
    guide_grp = Adw.PreferencesGroup(
        title=_esc("Help & Scenario Guide"),
        description=_esc("Click any guide below for plain-English explanations & examples, or click (?) beside any setting."),
    )
    win._guide_rows = []
    for g_title, g_sub, g_body in SETTINGS_GUIDE_SECTIONS:
        g_exp = Adw.ExpanderRow(title=_esc(g_title), subtitle=_esc(g_sub))
        g_lbl = Gtk.Label(label=g_body, xalign=0, wrap=True, selectable=True)
        g_lbl.set_use_markup(False)
        for prop, val in (("margin_top", 10), ("margin_bottom", 12), ("margin_start", 14), ("margin_end", 14)):
            setattr(g_lbl, prop, val)
        g_exp.add_row(g_lbl)
        guide_grp.add(g_exp)
        win._guide_rows.append(g_exp)

    io_grp = Adw.PreferencesGroup(
        title=_esc("Configuration Backup, Import & Export"),
        description=_esc("Create full encrypted-disk backups (with passwords & private keys) or restore/merge JSON files."),
    )
    exp_row = Adw.ActionRow(title=_esc("Backup / Export Configuration"), subtitle=_esc("Saves full config + credentials/keys (mode 0600); optionally turn secrets off for sharing"))
    _attach_help(exp_row, "config_export")
    exp_btn = Gtk.Button(label="Backup / Export...", valign=Gtk.Align.CENTER)
    exp_btn.connect("clicked", win._on_export_config_dialog)
    exp_row.add_suffix(exp_btn)

    imp_row = Adw.ActionRow(title=_esc("Import Configuration"), subtitle=_esc("Restore a backup or merge team profiles from JSON (auto-saves .bak)"))
    _attach_help(imp_row, "config_import")
    imp_btn = Gtk.Button(label="Import...", valign=Gtk.Align.CENTER)
    imp_btn.connect("clicked", win._on_import_config_dialog)
    imp_row.add_suffix(imp_btn)

    io_grp.add(exp_row)
    io_grp.add(imp_row)
    return guide_grp, io_grp


def build_routing_group(rt: dict[str, Any], ed: dict[str, Any]) -> Adw.PreferencesGroup:
    rt_grp = Adw.PreferencesGroup(title="Global Routing, Proxy Auto-Priority &amp; Subnet Guard")
    ed["primary_metric"] = _spin_row("Primary Route Metric", "Default tunnel subnet metric", rt["primary_metric"], 1, 65534, help_key="primary_metric")
    ed["cross_metric"] = _spin_row("Cross-Route Default Metric", "Must be higher than Primary Metric", rt["cross_metric"], 2, 65535, help_key="cross_metric")
    ed["mtu"] = _spin_row("PPP/Tunnel MTU", "", rt["mtu"], 576, 1500, help_key="mtu")
    ed["mru"] = _spin_row("PPP MRU", "", rt["mru"], 576, 1500, help_key="mru")
    ed["clamp_mss"] = _switch_row("Clamp TCP MSS to PMTU", "Fixes stalled TLS/SSH over VPN encapsulation", rt["clamp_mss"], help_key="clamp_mss")
    ed["bypass_proxy_servers"] = _switch_row("Bypass Tunnel Endpoints Around Proxy", "Forces VPN endpoint IPs over physical uplink", rt["bypass_proxy_servers"], help_key="bypass_proxy_servers")
    ed["bypass_extra_cidrs"] = _entry_row("Extra Bypass CIDRs (comma-separated)", ", ".join(rt.get("bypass_extra_cidrs", [])), help_key="bypass_extra_cidrs")
    ed["auto_proxy_priority"] = _switch_row("Auto-Position Rules Above Proxy", "Automatically calculates rule prefs strictly above detected proxy TUNs", rt["auto_proxy_priority"], help_key="auto_proxy_priority")
    ed["bypass_rule_pref"] = _spin_row("Manual Bypass Rule Priority", "", rt["bypass_rule_pref"], 221, 32700, help_key="bypass_rule_pref")
    ed["nat_rule_pref"] = _spin_row("Manual NAT Mark Rule Priority", "", rt["nat_rule_pref"], 221, 32700, help_key="nat_rule_pref")
    ed["subnet_rule_pref"] = _spin_row("Manual Subnet Rule Priority", "", rt["subnet_rule_pref"], 221, 32700, help_key="subnet_rule_pref")
    ed["subnet_guard_enabled"] = _switch_row("Enable Local LAN Subnet Guard", "Detects host Wi-Fi/Ethernet subnets automatically", rt["subnet_guard_enabled"], help_key="subnet_guard_enabled")
    ed["subnet_guard_block_overlap"] = _switch_row("Block Overlapping VPN Routes", "Protects local LAN reachability and recommends 1:1 NAT Map", rt["subnet_guard_block_overlap"], help_key="subnet_guard_block_overlap")
    for k in ("primary_metric", "cross_metric", "mtu", "mru", "clamp_mss", "bypass_proxy_servers", "bypass_extra_cidrs", "auto_proxy_priority", "bypass_rule_pref", "nat_rule_pref", "subnet_rule_pref", "subnet_guard_enabled", "subnet_guard_block_overlap"):
        rt_grp.add(ed[k])
    return rt_grp
