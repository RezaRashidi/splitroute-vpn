"""Mangle & custom Netfilter rule editor row and mutation helpers."""

from __future__ import annotations

from typing import Any, Callable
from gi.repository import Adw, Gtk

from ..config import L4_PROTOCOLS, MANGLE_ACTIONS, MANGLE_CHAINS, NAT_ACTIONS
from .priv import _esc
from .widgets import _combo_row, _entry_row, _spin_row, _switch_row


def read_mangle_editor(m_ed: dict[str, Any], default_profile: str) -> dict[str, Any]:
    return {
        "id": m_ed["id"],
        "enabled": m_ed["enabled"].get_active(),
        "profile": default_profile,
        "action": m_ed["action_keys"][m_ed["action"].get_selected()],
        "chain": m_ed["chain_keys"][m_ed["chain"].get_selected()],
        "protocol": m_ed["proto_keys"][m_ed["proto"].get_selected()],
        "src_cidr": m_ed["src_cidr"].get_text().strip(),
        "dst_cidr": m_ed["dst_cidr"].get_text().strip(),
        "dport": m_ed["dport"].get_text().strip(),
        "value": m_ed["value"].get_text().strip(),
        "route_table_id": int(m_ed["route_table_id"].get_value()) or None,
        "route_cidr": m_ed["route_cidr"].get_text().strip(),
        "comment": m_ed["comment"].get_text().strip(),
    }


def build_mangle_editor_row(rule: dict[str, Any], on_remove: Callable[[], None]) -> tuple[Adw.ExpanderRow, dict[str, Any]]:
    act = rule.get("action", "MARK")
    sub = f"{rule.get('chain', 'OUTPUT')} | {rule.get('protocol', 'all')} | value={rule.get('value', '')}"
    exp = Adw.ExpanderRow(title=_esc(f"[{act}] {rule.get('comment') or rule.get('id', 'rule')}"), subtitle=_esc(sub))
    en = _switch_row("Rule Enabled", "", rule.get("enabled", True), help_key="mr_enabled")
    act_row, act_keys = _combo_row("Action", "", [(a, a) for a in sorted(MANGLE_ACTIONS | NAT_ACTIONS)], act, help_key="mr_action")
    chain_row, chain_keys = _combo_row("Chain", "", [(c, c) for c in sorted(MANGLE_CHAINS)], rule.get("chain", "OUTPUT"), help_key="mr_chain")
    proto_row, proto_keys = _combo_row("L4 Protocol", "", [(p, p) for p in sorted(L4_PROTOCOLS)], rule.get("protocol", "all"), help_key="mr_protocol")
    src_row = _entry_row("Source CIDR (optional)", rule.get("src_cidr", ""), help_key="mr_src_cidr")
    dst_row = _entry_row("Destination CIDR (optional)", rule.get("dst_cidr", ""), help_key="mr_dst_cidr")
    dport_row = _entry_row("Dest Ports (tcp/udp, e.g. 443 or 8000:8100)", rule.get("dport", ""), help_key="mr_dport")
    val_row = _entry_row("Target Value (fwmark/CIDR/IP/MSS/TTL/DSCP)", rule.get("value", ""), help_key="mr_value")
    rt_row = _spin_row("Policy Route Table ID (0=none, for MARK)", "", int(rule.get("route_table_id") or 0), 0, 60000, help_key="mr_route_table_id")
    rcidr_row = _entry_row("Policy Route CIDR (optional, with MARK table)", rule.get("route_cidr", ""), help_key="mr_route_cidr")
    cmt_row = _entry_row("Comment", rule.get("comment", ""), help_key="mr_comment")
    del_row = Adw.ActionRow(title="Delete Rule")
    del_btn = Gtk.Button(label="Remove", valign=Gtk.Align.CENTER)
    del_btn.add_css_class("destructive-action")
    del_btn.connect("clicked", lambda _b: on_remove())
    del_row.add_suffix(del_btn)
    for r in (en, act_row, chain_row, proto_row, src_row, dst_row, dport_row, val_row, rt_row, rcidr_row, cmt_row, del_row):
        exp.add_row(r)
    return exp, {
        "id": rule.get("id", "rule-1"), "row": exp, "enabled": en,
        "action": act_row, "action_keys": act_keys, "chain": chain_row, "chain_keys": chain_keys,
        "proto": proto_row, "proto_keys": proto_keys, "src_cidr": src_row, "dst_cidr": dst_row,
        "dport": dport_row, "value": val_row, "route_table_id": rt_row, "route_cidr": rcidr_row, "comment": cmt_row,
    }


def add_mangle_rule(win: Any, *, profile_scoped: bool) -> None:
    win._collect_profile_editor_into_cfg()
    win._collect_settings_editor_into_cfg()
    new_rule = {
        "id": "rule-new", "enabled": True, "profile": win.selected_profile if profile_scoped else "global",
        "table": "mangle", "chain": "OUTPUT", "protocol": "all", "src_cidr": "", "dst_cidr": "",
        "dport": "", "action": "MARK", "value": "0x120", "route_table_id": None, "route_cidr": "", "comment": "Custom rule",
    }
    if profile_scoped:
        win.cfg["profiles"][win.selected_profile].setdefault("mangle_rules", []).append(new_rule)
        win._rebuild_preserving_scroll("profiles", win.rebuild_profiles_tab, lambda: win._expand_last_editor_row(win._profile_editors, "mangle_rows"))
    else:
        win.cfg.setdefault("mangle_rules", []).append(new_rule)
        win._rebuild_preserving_scroll("settings", win.rebuild_settings_tab, lambda: win._expand_last_editor_row(win._settings_editors, "global_mangle_rows"))


def remove_mangle_rule(win: Any, idx: int, *, profile_scoped: bool) -> None:
    if profile_scoped:
        win._collect_profile_editor_into_cfg()
        lst = win.cfg["profiles"][win.selected_profile].get("mangle_rules", [])
        if 0 <= idx < len(lst):
            lst.pop(idx)
        win._rebuild_preserving_scroll("profiles", win.rebuild_profiles_tab)
    else:
        win._collect_settings_editor_into_cfg()
        lst = win.cfg.get("mangle_rules", [])
        if 0 <= idx < len(lst):
            lst.pop(idx)
        win._rebuild_preserving_scroll("settings", win.rebuild_settings_tab)
