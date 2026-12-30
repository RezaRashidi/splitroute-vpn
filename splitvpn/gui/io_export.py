"""Configuration Backup / Export dialogs and file writer."""

from __future__ import annotations

import copy
import json
from datetime import date
from pathlib import Path
from typing import Any
from gi.repository import Adw, Gtk

from ..config import atomic_write_text, build_export_bundle, validate_config
from .constants import ADMIN_BIN, _gui_pkg
from .io_filters import json_file_filters, safe_dialog_finish
from .priv import _esc, _run_privileged_bg
from .widgets import _attach_help


def export_bundle_to_path(win: Any, dest_path: str, validated_cfg: dict[str, Any], include_secrets: bool) -> None:
    if not include_secrets:
        try:
            bundle = build_export_bundle(validated_cfg, include_secrets=False)
            atomic_write_text(Path(dest_path), json.dumps(bundle, indent=2) + "\n", mode=0o644)
            win._toast(f"Exported config (no secrets) to {Path(dest_path).name}")
        except Exception as exc:
            win._show_error_dialog("Export Failed", str(exc))
        return

    win._toast("Reading secrets for full backup export...")

    def _done(res: Any) -> None:
        if isinstance(res, Exception) or res.returncode != 0:
            msg = str(res) if isinstance(res, Exception) else (res.stderr or res.stdout or "Unknown error").strip()
            win._show_error_dialog("Export Failed", msg)
            return
        try:
            sec: dict[str, Any] = dict(json.loads(res.stdout or "{}").get("secrets") or {})
            for pname, draft in win.secret_drafts.items():
                cur = dict(sec.get(pname) or {})
                for sk, sv in draft.items():
                    if sv:
                        cur[sk] = sv
                if cur:
                    sec[pname] = cur
            bundle = build_export_bundle(validated_cfg, secrets=sec, include_secrets=True)
            atomic_write_text(Path(dest_path), json.dumps(bundle, indent=2) + "\n", mode=0o600)
            win._toast(f"Exported full backup (mode 0600) to {Path(dest_path).name}")
        except Exception as exc:
            win._show_error_dialog("Export Failed", str(exc))

    getattr(_gui_pkg(), "_run_privileged_bg", _run_privileged_bg)([ADMIN_BIN, "export-json", "--include-secrets"], on_done=_done)


def show_export_config_dialog(win: Any) -> None:
    try:
        win._collect_profile_editor_into_cfg()
        win._collect_settings_editor_into_cfg()
        validated_cfg = validate_config(copy.deepcopy(win.cfg))
    except Exception as exc:
        win._show_error_dialog("Validation Error", str(exc))
        return

    dlg = Adw.AlertDialog(
        heading="Backup / Export Configuration",
        body="Full backups include passwords, PSKs, WireGuard private keys, and OpenVPN keys (saved mode 0600). Turn off only when sharing a template with others.",
    )
    grp = Adw.PreferencesGroup()
    sec_row = Adw.SwitchRow(
        title=_esc("Include Passwords & Private Keys (Full Backup)"),
        subtitle=_esc("On = full restorable backup (saved 0600, requires admin auth) | Off = shareable template without secrets"),
        active=False,
    )
    _attach_help(sec_row, "config_export")
    grp.add(sec_row)
    dlg.set_extra_child(grp)
    dlg.add_response("cancel", "Cancel")
    dlg.add_response("next", "Choose Save File...")
    dlg.set_response_appearance("next", Adw.ResponseAppearance.SUGGESTED)
    dlg.set_default_response("next")
    dlg.set_close_response("cancel")

    def _resp(_d: Adw.AlertDialog, resp_id: str) -> None:
        if resp_id != "next":
            return
        include_sec = sec_row.get_active()
        fd = Gtk.FileDialog(title="Save SplitRoute VPN Configuration", initial_name=f"splitvpn-{'backup' if include_sec else 'config'}-{date.today().isoformat()}.json", filters=json_file_filters())
        fd.save(win, None, lambda d, res: (lambda gf: win._export_bundle_to_path(gf.get_path(), validated_cfg, include_sec) if gf and gf.get_path() else None)(safe_dialog_finish(d.save_finish, res)))

    dlg._test_sec_row = sec_row
    dlg.connect("response", _resp)
    dlg.present(win)
