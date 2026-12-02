"""GUI constants, log filter categories, and tray action labels."""

from __future__ import annotations

import sys
from typing import Any

CTL_BIN = "/usr/local/bin/splitvpn-ctl"
ADMIN_BIN = "/usr/local/bin/splitvpn-admin"
LOG_CATEGORIES = [
    "all", "cmd", "route", "iptables", "watchdog",
    "subnet_guard", "deps", "config", "provider", "hook", "event", "tray",
]
TRAY_ACTION_LABELS = [
    ("open_gui", "Open Manager Window"),
    ("toggle_all", "Toggle All Default Tunnels"),
    ("toggle_profile", "Toggle Target Profile"),
    ("open_menu", "Open Tray Menu"),
    ("verify", "Run Routing Verification"),
]


def _gui_pkg() -> Any:
    return sys.modules.get("splitvpn.gui")
