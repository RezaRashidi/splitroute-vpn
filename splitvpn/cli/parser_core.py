"""Runtime, logs, deps, and desktop subparsers for splitvpn CLI."""

from __future__ import annotations

import argparse
from ..config import PROTOCOLS_SUPPORTED


def add_core_subparsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    for cmd_name in ("up", "down", "toggle"):
        p = sub.add_parser(cmd_name, help=f"{cmd_name} one or all profiles")
        p.add_argument("target", nargs="?", default="all", help="Profile name or 'all'")

    st = sub.add_parser("status", help="Show tunnel, proxy overlay, LAN & route status")
    st.add_argument("--json", action="store_true", help="Output JSON")
    st.add_argument("--light", action="store_true", help="Skip route-table & dependency probes (low-power)")

    ver = sub.add_parser("verify", help="Verify routing isolation, NAT & proxy bypass")
    ver.add_argument("--json", action="store_true", help="Output JSON")

    sub.add_parser("apply", help="Regenerate provider configs and sync routes")
    sub.add_parser("gui", help="Launch GTK4 GUI")
    tr = sub.add_parser("tray", help="Launch System Tray Icon")
    tr.add_argument("--replace", action="store_true", help="Replace existing tray icon process")
    sub.add_parser("watchdog", help="Run network-switch watchdog daemon")

    lg = sub.add_parser("logs", help="View command, error, and watchdog logs")
    lg.add_argument("-n", "--lines", type=int, default=100)
    lg.add_argument("--errors", action="store_true", help="Show only errors and warnings")
    lg.add_argument("--profile", default=None)
    lg.add_argument("-f", "--follow", action="store_true")

    dp = sub.add_parser("deps", help="Check or install protocol packages (Debian/Ubuntu)")
    dp_sub = dp.add_subparsers(dest="deps_cmd", required=True)
    dp_sub.add_parser("check", help="Check installed binaries and missing packages")
    dp_inst = dp_sub.add_parser("install", help="Install missing packages via apt-get")
    dp_inst.add_argument("target", choices=["all", "core", *PROTOCOLS_SUPPORTED])

    dk = sub.add_parser("desktop", help="Manage desktop shortcut and XDG tray autostart")
    dk_sub = dk.add_subparsers(dest="desktop_cmd", required=True)
    dk_sub.add_parser("status", help="Show desktop shortcut & tray autostart status")
    dk_sc = dk_sub.add_parser("shortcut", help="Create or remove Desktop launcher shortcut")
    dk_sc.add_argument("state", choices=["on", "off"])
    dk_as = dk_sub.add_parser("autostart", help="Enable or disable XDG user tray autostart")
    dk_as.add_argument("state", choices=["on", "off"])
