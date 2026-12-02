"""Config show, cross-route, routing, export/backup, and import subparsers."""

from __future__ import annotations

import argparse


def add_cfg_main_subparsers(cfg_sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    cfg_sub.add_parser("show", help="Show non-secret configuration JSON")

    cross = cfg_sub.add_parser("cross", help="Manage customizable cross-routes inside a profile")
    cross_sub = cross.add_subparsers(dest="cross_cmd", required=True)
    ctog = cross_sub.add_parser("toggle", help="Toggle a cross-route on/off live")
    ctog.add_argument("profile")
    ctog.add_argument("cross_id")
    ctog.add_argument("state", choices=["on", "off"])
    cadd = cross_sub.add_parser("add", help="Add custom cross-route to a profile")
    cadd.add_argument("profile")
    cadd.add_argument("--id", default=None)
    cadd.add_argument("--label", default=None)
    cadd.add_argument("--target", default="", help="Optional peer profile whose primary subnets route through this profile")
    cadd.add_argument("--subnets", default="", help="Custom CIDRs (required if --target omitted; overrides target subnets)")
    cadd.add_argument("--metric", type=int, default=200)
    cadd.add_argument("--quick-toggle", choices=["on", "off"], default="on")
    cdel = cross_sub.add_parser("remove", help="Remove a cross-route from a profile")
    cdel.add_argument("profile")
    cdel.add_argument("cross_id")

    rset = cfg_sub.add_parser("set-routing", help="Modify global routing, MTU, proxy bypass & Subnet Guard")
    rset.add_argument("--primary-metric", type=int, default=None)
    rset.add_argument("--cross-metric", type=int, default=None)
    rset.add_argument("--mtu", type=int, default=None)
    rset.add_argument("--mru", type=int, default=None)
    rset.add_argument("--clamp-mss", choices=["on", "off"], default=None)
    rset.add_argument("--bypass-servers", choices=["on", "off"], default=None)
    rset.add_argument("--auto-priority", choices=["on", "off"], default=None)
    rset.add_argument("--bypass-pref", type=int, default=None)
    rset.add_argument("--nat-pref", type=int, default=None)
    rset.add_argument("--subnet-pref", type=int, default=None)
    rset.add_argument("--bypass-extra", default=None)
    rset.add_argument("--subnet-guard", choices=["on", "off"], default=None)
    rset.add_argument("--autoconnect-boot", choices=["on", "off"], default=None)

    cexp = cfg_sub.add_parser("export", help="Export portable configuration JSON")
    cexp.add_argument("file", nargs="?", default="-", help="Output file path (default '-' prints JSON to stdout)")
    cexp.add_argument("--include-secrets", action="store_true", help="Include credentials/keys (prompts admin auth; file mode 0600)")

    cbak = cfg_sub.add_parser("backup", help="Create full configuration backup JSON including secrets (mode 0600)")
    cbak.add_argument("file", nargs="?", default="-", help="Backup file path (default '-' prints JSON to stdout)")
    cbak.add_argument("--no-secrets", action="store_true", help="Omit secrets when saving a template")

    cimp = cfg_sub.add_parser("import", help="Import bundle or config.json from file or '-' (creates .bak backup)")
    cimp.add_argument("file")
    cimp.add_argument("--mode", choices=["replace", "merge"], default="replace", help="Replace full config or merge profiles into existing config")
