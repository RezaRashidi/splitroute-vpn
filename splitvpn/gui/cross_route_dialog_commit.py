"""Add Cross-Route modal commit and custom-route list handlers."""

from __future__ import annotations

from typing import Any

from .priv import _split_csv


def commit_cross_route_dialog(win: Any, pkey: str, fields: dict[str, Any]) -> bool:
    label_txt = fields["label"].get_text().strip()
    target = fields["target_keys"][fields["target"].get_selected()]
    custom_subs = _split_csv(fields["subnets"].get_text())
    if not label_txt or (not target and not custom_subs):
        win._show_error_dialog("Missing Fields", "Enter a label and pick a source profile or custom subnet(s).")
        return False
    cur_prof = win.cfg["profiles"][pkey]
    existing_ids = {c["id"] for c in cur_prof.get("cross_routes", [])}
    idx = len(existing_ids) + 1
    base_slug = (target or "custom")[:16]
    rid = f"x-{base_slug}-{idx}"
    while rid in existing_ids:
        idx += 1
        rid = f"x-{base_slug}-{idx}"
    cur_prof.setdefault("cross_routes", []).append({
        "id": rid,
        "enabled": fields["enabled"].get_active(),
        "label": label_txt,
        "target_profile": target,
        "subnets": custom_subs,
        "metric": int(fields["metric"].get_value()),
        "quick_toggle": fields["quick"].get_active(),
    })
    win._rebuild_preserving_scroll(
        "profiles", win.rebuild_profiles_tab,
        lambda: win._expand_last_editor_row(win._profile_editors, "cross_rows"),
    )
    return True
