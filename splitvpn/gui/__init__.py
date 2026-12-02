"""GTK4 + Libadwaita 4-tab GUI package facade."""

from __future__ import annotations

import subprocess

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from ..config import load_config  # noqa: E402
from ..desktop import ensure_tray_running  # noqa: E402
from ..engine import get_status  # noqa: E402
from .app import SplitVpnApp, main  # noqa: E402
from .constants import ADMIN_BIN, CTL_BIN, LOG_CATEGORIES, TRAY_ACTION_LABELS  # noqa: E402
from .priv import _clear_box, _esc, _run_privileged_bg, _split_csv  # noqa: E402
from .widgets import _attach_help, _build_help_popover, _combo_row, _entry_row, _spin_row, _switch_row  # noqa: E402
from .window import SplitVpnWindow  # noqa: E402

__all__ = [
    "ADMIN_BIN", "CTL_BIN", "LOG_CATEGORIES", "SplitVpnApp", "SplitVpnWindow",
    "TRAY_ACTION_LABELS", "_attach_help", "_build_help_popover", "_clear_box",
    "_combo_row", "_entry_row", "_esc", "_run_privileged_bg", "_spin_row",
    "_split_csv", "_switch_row", "ensure_tray_running", "get_status",
    "load_config", "main", "subprocess",
]
