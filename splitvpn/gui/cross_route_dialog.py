"""Add Cross-Route modal dialog preserving test inspection hooks."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, GLib

from .cross_route_dialog_commit import commit_cross_route_dialog
from .priv import _esc, _split_csv
from .widgets import _combo_row, _entry_row, _spin_row, _switch_row


def show_add_cross_route_dialog(win: Any) -> None:
    win._collect_profile_editor_into_cfg()
    pkey = win.selected_profile
    profiles = win.cfg["profiles"]
    prof = profiles[pkey]
    other_profiles = [(k, f"{v['label']} ({k})") for k, v in profiles.items() if k != pkey]
    peer_choices = [("", "(Custom Subnets Only)"), *other_profiles]

    dlg = Adw.AlertDialog(
        heading="Add Cross-Route",
        body=f"Exit Tunnel (Target): {prof['label']} ({pkey}). Choose what traffic this tunnel should carry.",
    )
    form = Adw.PreferencesGroup()
    form.set_size_request(460, -1)

    exit_row = Adw.ActionRow(title="Target Tunnel (Current Profile)", subtitle=_esc(f"{prof['label']} ({pkey}) carries traffic for the source/subnets below"))
    tgt_row, tgt_keys = _combo_row("Route Subnets From Profile (optional)", "Pick another profile or keep Custom Subnets Only", peer_choices, other_profiles[0][0] if other_profiles else "", help_key="cr_target")
    lbl_row = _entry_row("Label (required)", "", help_key="cr_label")
    subs_row = _entry_row("Custom Subnets (required if no profile selected)", "", help_key="cr_subnets")
    met_row = _spin_row("Metric", "", int(win.cfg["routing"]["cross_metric"]), 1, 65535, help_key="cr_metric")
    en_row = _switch_row("Activate Cross-Route", "", True, help_key="cr_enabled")
    quick_row = _switch_row("Show in Quick Toggles & Tray", "", True, help_key="cr_quick")
    for r in (exit_row, tgt_row, lbl_row, subs_row, met_row, en_row, quick_row):
        form.add(r)

    dlg.set_extra_child(form)
    dlg.add_response("cancel", "Cancel")
    dlg.add_response("add", "Add Cross-Route")
    dlg.set_response_appearance("add", Adw.ResponseAppearance.SUGGESTED)
    dlg.set_response_enabled("add", False)

    def _sync_add_sensitive(*_args: Any) -> None:
        has_src = bool(tgt_keys[tgt_row.get_selected()]) or bool(_split_csv(subs_row.get_text()))
        dlg.set_response_enabled("add", bool(lbl_row.get_text().strip()) and has_src)

    lbl_row.connect("notify::text", _sync_add_sensitive)
    subs_row.connect("notify::text", _sync_add_sensitive)
    tgt_row.connect("notify::selected", _sync_add_sensitive)

    fields = {
        "exit_row": exit_row, "label": lbl_row, "target": tgt_row, "target_keys": tgt_keys,
        "subnets": subs_row, "metric": met_row, "enabled": en_row, "quick": quick_row, "current_profile": pkey,
    }
    dlg._test_commit = lambda: commit_cross_route_dialog(win, pkey, fields)
    dlg._test_fields = fields
    win._last_dialog = dlg

    def _resp(_d: Adw.AlertDialog, resp_id: str) -> None:
        if resp_id == "add" and dlg._test_commit():
            win._on_save_and_apply()

    dlg._test_response = _resp
    dlg.connect("response", _resp)
    dlg.present(win)
    GLib.idle_add(lambda: lbl_row.grab_focus() and False)
