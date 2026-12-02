"""Configuration Import dialogs and privileged apply handler."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from gi.repository import Adw, Gio, Gtk

from ..config import parse_import_bundle
from .constants import ADMIN_BIN, _gui_pkg
from .io_filters import json_file_filters
from .priv import _run_privileged_bg
from .widgets import _combo_row


def apply_import_bundle(win: Any, raw_obj: dict[str, Any], mode: str, prof_count: int) -> None:
    def _done(res: Any) -> None:
        if isinstance(res, Exception):
            win._show_error_dialog("Import Failed", str(res))
            return
        if res.returncode != 0:
            win._show_error_dialog("Import Failed", (res.stderr or res.stdout or "Unknown error").strip())
            return
        win.secret_drafts.clear()
        win._toast(f"Imported {prof_count} profile(s) ({mode}); saved .bak backup")
        win.refresh_all(reload_cfg=True)

    getattr(_gui_pkg(), "_run_privileged_bg", _run_privileged_bg)(
        [ADMIN_BIN, "import-bundle", "--mode", mode, "-"],
        stdin_text=json.dumps(raw_obj),
        on_done=_done,
    )


def show_import_preview_dialog(win: Any, raw_obj: dict[str, Any], meta: dict[str, Any], source_name: str) -> Adw.AlertDialog:
    profs = meta["profiles"]
    preview = ", ".join(profs[:6]) + (f" (+{len(profs) - 6} more)" if len(profs) > 6 else "")
    dlg = Adw.AlertDialog(
        heading="Import Configuration",
        body=(
            f"File: {source_name}\n"
            f"Format: {meta['format']} | Profiles ({len(profs)}): {preview}\n"
            f"Includes Secrets: {'Yes' if meta['includes_secrets'] else 'No'}\n\n"
            "Current config.json / secrets.json will be backed up to .bak before applying."
        ),
    )
    grp = Adw.PreferencesGroup()
    mode_row, mode_keys = _combo_row(
        "Import Mode",
        "Merge keeps existing profiles & settings; Replace restores the entire file",
        [
            ("merge", "Merge Profiles (Keep existing settings & other profiles)"),
            ("replace", "Replace All Config (Full backup restore)"),
        ],
        "merge",
        help_key="config_import",
    )
    grp.add(mode_row)
    dlg.set_extra_child(grp)
    dlg.add_response("cancel", "Cancel")
    dlg.add_response("apply", "Import & Apply")
    dlg.set_response_appearance("apply", Adw.ResponseAppearance.SUGGESTED)
    dlg.set_default_response("apply")
    dlg.set_close_response("cancel")

    def _commit() -> None:
        win._apply_import_bundle(raw_obj, mode=mode_keys[mode_row.get_selected()], prof_count=len(profs))

    dlg._test_mode_row = mode_row
    dlg._test_commit = _commit
    dlg.connect("response", lambda _d, rid: _commit() if rid == "apply" else None)
    dlg.present(win)
    return dlg


def show_import_config_dialog(win: Any) -> None:
    fd = Gtk.FileDialog(title="Select SplitRoute VPN JSON Config or Backup", filters=json_file_filters())

    def _opened(d: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
        try:
            gfile = d.open_finish(res)
        except Exception:
            return
        path = gfile.get_path()
        if not path:
            return
        try:
            raw_obj = json.loads(Path(path).read_text(encoding="utf-8"))
            _cfg, _sec, meta = parse_import_bundle(raw_obj)
        except Exception as exc:
            win._show_error_dialog("Invalid Config File", str(exc))
            return
        win._show_import_preview_dialog(raw_obj, meta, Path(path).name)

    fd.open(win, None, _opened)
