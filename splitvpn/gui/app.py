"""GTK4/Libadwaita application wrapper and GUI entrypoint."""

from __future__ import annotations

import os
import sys
from typing import Any
from gi.repository import Adw, Gio

from .. import APP_ID
from ..desktop import ensure_tray_running
from ..logger import log_entry
from .constants import _gui_pkg
from .window import SplitVpnWindow


class SplitVpnApp(Adw.Application):
    """GTK4/Libadwaita application wrapper."""

    def __init__(self, initial_tab: str = "control") -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.FLAGS_NONE)
        self.initial_tab = initial_tab

    def do_activate(self) -> None:
        if self.get_application_id() == APP_ID and not os.environ.get("SPLITVPN_NO_AUTO_TRAY"):
            try:
                getattr(_gui_pkg(), "ensure_tray_running", ensure_tray_running)(replace=False)
            except Exception as exc:
                log_entry("WARN", "tray", f"Auto-start tray from GUI failed: {exc}")
        win = self.props.active_window
        if not win:
            win = SplitVpnWindow(self, initial_tab=self.initial_tab)
        win.present()


def main(argv: list[str] | None = None) -> int:
    """Launch SplitRoute VPN graphical manager."""
    orig_hook = sys.excepthook

    def _safe_excepthook(exc_type: type[BaseException], exc_val: BaseException, exc_tb: Any) -> None:
        try:
            log_entry("ERROR", "gui", f"Unhandled GUI exception: {exc_type.__name__}: {exc_val}")
        except Exception:
            pass
        orig_hook(exc_type, exc_val, exc_tb)

    sys.excepthook = _safe_excepthook
    args = list(argv) if argv is not None else list(sys.argv[1:])
    tab = args[0] if args and args[0] in ("control", "profiles", "logs", "settings") else "control"
    app = SplitVpnApp(initial_tab=tab)
    return int(app.run([sys.argv[0]]))
