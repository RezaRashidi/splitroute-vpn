"""Collect Profiles tab widget edits into in-memory config & secret drafts."""

from __future__ import annotations

from typing import Any

from .priv import _split_csv
from .proto_collect import collect_protocol_fields
from .subnets_ui import collect_subnet_rows


def collect_profile_editor(win: Any) -> None:
    """Persist current profile tab widget state into in-memory self.cfg before switching or saving."""
    ed = win._profile_editors
    if not ed or ed.get("profile_key") not in win.cfg["profiles"]:
        return
    key = ed["profile_key"]
    prof = win.cfg["profiles"][key]
    prof["label"] = ed["label"].get_text().strip() or prof["label"]
    if "description" in ed:
        prof["description"] = ed["description"].get_text().strip()
    prof["enabled"] = ed["enabled"].get_active()
    prof["default_connect"] = ed["default_connect"].get_active()
    rendered_proto = ed.get("rendered_protocol", prof["protocol"])
    selected_proto = ed["protocol_keys"][ed["protocol"].get_selected()]
    prof["server"] = ed["server"].get_text().strip()
    prof["username"] = ed["username"].get_text().strip()
    prof["unit"] = int(ed["unit"].get_value())
    collect_subnet_rows(ed, prof)

    sec = win.secret_drafts.setdefault(key, {})
    if prof["username"]:
        sec["username"] = prof["username"]
    collect_protocol_fields(ed, prof, sec, rendered_proto)

    prof["protocol"] = selected_proto
    if selected_proto != rendered_proto:
        prof["options"] = {}

    prof["cross_routes"] = []
    for cr_ed in ed["cross_rows"]:
        target, subnets = cr_ed["target_keys"][cr_ed["target"].get_selected()], _split_csv(cr_ed["subnets"].get_text())
        if target == key or (not target and not subnets):
            continue
        prof["cross_routes"].append({
            "id": cr_ed["id"], "enabled": cr_ed["enabled"].get_active(),
            "label": cr_ed["label"].get_text().strip() or (f"Route to {target}" if target else f"Custom route ({subnets[0]})"),
            "target_profile": target, "subnets": subnets, "metric": int(cr_ed["metric"].get_value()), "quick_toggle": cr_ed["quick"].get_active(),
        })

    prof["custom_routes"] = []
    for r_ed in ed["custom_route_rows"]:
        cidr = r_ed["cidr"].get_text().strip()
        if not cidr:
            continue
        tbl_txt = r_ed["table"].get_text().strip() or "main"
        prof["custom_routes"].append({
            "enabled": r_ed["enabled"].get_active(), "cidr": cidr, "metric": int(r_ed["metric"].get_value()),
            "table": "main" if tbl_txt.lower() == "main" else int(tbl_txt), "via": r_ed["via"].get_text().strip() or None,
        })

    if ed["nat_enabled"].get_active() or ed["nat_from"].get_text().strip():
        prof["nat_map"] = {
            "enabled": ed["nat_enabled"].get_active(), "from_cidr": ed["nat_from"].get_text().strip(),
            "to_cidr": ed["nat_to"].get_text().strip(), "fwmark": ed["nat_fwmark"].get_text().strip() or "0x110",
            "table_id": int(ed["nat_table"].get_value()), "masquerade": ed["nat_masq"].get_active(),
        }
    else:
        prof["nat_map"] = None
    prof["mangle_rules"] = [win._read_mangle_editor(m_ed, key) for m_ed in ed["mangle_rows"]]
