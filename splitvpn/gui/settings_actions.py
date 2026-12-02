"""Settings tab interactive actions (desktop shortcut, tray, deps install, save)."""

from __future__ import annotations

import copy
import json
from typing import Any
from gi.repository import Gtk

from ..config import validate_config
from ..desktop import ensure_tray_running, set_desktop_shortcut, set_user_autostart, stop_tray_process
from ..logger import log_entry
from .constants import ADMIN_BIN, _gui_pkg
from .priv import _run_privileged_bg


def toggle_desktop_shortcut_action(win: Any, sw: Gtk.Switch, state: bool) -> bool:
    try:
        res = set_desktop_shortcut(state)
        sw.set_state(state)
        win._toast("Desktop shortcut created" if state else "Desktop shortcut removed")
        log_entry("INFO", "tray", f"Desktop shortcut {'created' if state else 'removed'}: {res['path']}")
    except Exception as exc:
        win._show_error_dialog("Desktop Shortcut Error", str(exc))
        sw.set_state(not state)
    return True


def restart_tray_action(win: Any) -> None:
    try:
        if not win.cfg.get("tray", {}).get("enabled", True):
            win._toast("Enable System Tray Icon in Settings first")
            return
        getattr(_gui_pkg(), "ensure_tray_running", ensure_tray_running)(replace=True)
        win._toast("System tray restarted")
    except Exception as exc:
        win._show_error_dialog("Tray Error", str(exc))


def install_deps_action(win: Any, target: str) -> None:
    win._toast(f"Installing packages for {target}...")

    def _done(res: Any) -> None:
        if isinstance(res, Exception):
            win._show_error_dialog("Install Failed", str(res))
            return
        try:
            data = json.loads(res.stdout or "{}")
        except Exception:
            data = {}
        if res.returncode == 0 and data.get("ok"):
            win._toast(f"Installed packages for {target}")
            win.refresh_all()
            return
        err = data.get("error") or (res.stderr or res.stdout or "Installation failed").strip()
        manual = data.get("manual_command", "")
        win._show_error_dialog("Dependency Installation Error", f"{err}\n\nManual install command:\n{manual}" if manual else err)
        win.refresh_logs_view()

    getattr(_gui_pkg(), "_run_privileged_bg", _run_privileged_bg)([ADMIN_BIN, "install-deps", target], on_done=_done)


def save_and_apply_action(win: Any) -> None:
    try:
        win._collect_profile_editor_into_cfg()
        win._collect_settings_editor_into_cfg()
        validated = validate_config(copy.deepcopy(win.cfg))
    except Exception as exc:
        win._show_error_dialog("Validation Error", str(exc))
        return

    payload = json.dumps({"config": validated, "secrets": win.secret_drafts})

    def _done(res: Any) -> None:
        if isinstance(res, Exception):
            win._show_error_dialog("Save Failed", str(res))
            return
        if res.returncode != 0:
            win._show_error_dialog("Apply Error", (res.stderr or res.stdout or "Unknown error").strip())
            return
        try:
            set_user_autostart(bool(validated["tray"]["autostart"]))
            if validated["tray"]["enabled"]:
                getattr(_gui_pkg(), "ensure_tray_running", ensure_tray_running)(replace=True)
            else:
                stop_tray_process()
        except Exception as exc:
            log_entry("WARN", "tray", f"Tray lifecycle sync warning: {exc}")
        win.secret_drafts.clear()
        win._toast("Configuration saved & applied")
        win.refresh_all(reload_cfg=True)

    getattr(_gui_pkg(), "_run_privileged_bg", _run_privileged_bg)([ADMIN_BIN, "import-json", "-"], stdin_text=payload, on_done=_done)
