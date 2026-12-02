"""Control-tab background toggle and routing verification actions."""

from __future__ import annotations

import threading
from typing import Any
from gi.repository import Adw, GLib, Gtk

from ..engine import verify_routing
from .constants import CTL_BIN, _gui_pkg
from .priv import _esc, _run_privileged_bg


def ctl_action(win: Any, args: list[str], ok_msg: str) -> None:
    win._busy_toggle = True

    def _done(res: Any) -> None:
        win._busy_toggle = False
        if isinstance(res, Exception):
            win._show_error_dialog("Control Error", str(res))
        elif res.returncode != 0:
            detail = (res.stderr or res.stdout or f"Exit code {res.returncode}").strip()
            win._show_error_dialog("Action Failed", detail)
        else:
            win._toast(ok_msg)
        win.refresh_all(reload_cfg=True)

    getattr(_gui_pkg(), "_run_privileged_bg", _run_privileged_bg)([CTL_BIN, *args], on_done=_done)


def run_verify_bg(win: Any) -> None:
    def _worker() -> None:
        out = verify_routing()
        GLib.idle_add(win._render_verify_results, out)

    threading.Thread(target=_worker, daemon=True).start()


def render_verify_results(win: Any, out: dict[str, Any]) -> None:
    for w in win._verify_rows:
        win.verify_grp.remove(w)
    win._verify_rows.clear()
    checks = out.get("checks", [])
    if not checks:
        r = Adw.ActionRow(title="No active tunnels to verify", subtitle="Connect at least one tunnel or inspect proxy path")
        win.verify_grp.add(r)
        win._verify_rows.append(r)
        return
    for chk in checks:
        prefix = "PASS" if chk["ok"] else "FAIL"
        row = Adw.ActionRow(title=_esc(f"[{prefix}] {chk['label']}"), subtitle=_esc(chk.get("output") or chk.get("command") or ""))
        row.add_prefix(Gtk.Image.new_from_icon_name("emblem-ok-symbolic" if chk["ok"] else "dialog-error-symbolic"))
        win.verify_grp.add(row)
        win._verify_rows.append(row)
    win._toast("Verification passed" if out.get("ok") else "Verification detected issues")
