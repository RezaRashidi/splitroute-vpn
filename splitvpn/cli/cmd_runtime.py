"""Tunnel runtime and UI/daemon launcher CLI command handlers."""

from __future__ import annotations

import argparse
import json
import sys

from ..engine import apply_full_config, connect_target, disconnect_target, get_status, toggle_target, verify_routing
from .helpers import ADMIN_BIN, CTL_BIN, _cli_pkg, _exec_privileged, _print_status_human


def handle_runtime_command(args: argparse.Namespace, is_root: bool) -> int | None:
    cli = _cli_pkg()
    if args.command == "up":
        if is_root:
            res = getattr(cli, "connect_target", connect_target)(args.target)
            print(json.dumps(res, indent=2))
            return 0 if all(v.get("ok") for v in res.values()) else 1
        return _exec_privileged(CTL_BIN, ["up", args.target])

    if args.command == "down":
        if is_root:
            print(json.dumps(getattr(cli, "disconnect_target", disconnect_target)(args.target), indent=2))
            return 0
        return _exec_privileged(CTL_BIN, ["down", args.target])

    if args.command == "toggle":
        if is_root:
            res = getattr(cli, "toggle_target", toggle_target)(args.target)
            print(json.dumps(res, indent=2))
            return 0 if all(v.get("ok") for v in res.get("results", {}).values()) else 1
        return _exec_privileged(CTL_BIN, ["toggle", args.target])

    if args.command == "status":
        fn = getattr(cli, "get_status", get_status)
        st = fn(light=True) if getattr(args, "light", False) else fn()
        print(json.dumps(st, indent=2)) if args.json else _print_status_human(st)
        return 0

    if args.command == "verify":
        rep = getattr(cli, "verify_routing", verify_routing)()
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            for chk in rep["checks"]:
                print(f"[{'PASS' if chk['ok'] else 'FAIL'}] {chk['label']}: {chk['output']}")
            if not rep["checks"]:
                print("No connected tunnels to verify.")
        return 0 if rep["ok"] else 1

    if args.command == "apply":
        if is_root:
            getattr(cli, "apply_full_config", apply_full_config)({})
            return 0
        return _exec_privileged(ADMIN_BIN, ["apply"])

    if args.command == "gui":
        from ..gui import main as gui_main
        return gui_main([sys.argv[0]])

    if args.command == "tray":
        from ..tray import main as tray_main
        return tray_main(["--replace"] if getattr(args, "replace", False) else [])

    if args.command == "watchdog":
        if not is_root:
            print("Watchdog must run as root (systemd service splitvpn-watchdog).", file=sys.stderr)
            return 1
        from ..watchdog import main as wd_main
        return wd_main()
    return None
