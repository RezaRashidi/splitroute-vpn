"""CLI handlers for `logs`, `desktop`, and `deps` subcommands."""

from __future__ import annotations

import argparse
import json
import time

from ..deps import check_all_deps, install_protocol_deps
from ..desktop import get_desktop_status, set_desktop_shortcut, set_user_autostart
from ..logger import format_log_record, read_logs
from .helpers import ADMIN_BIN, _exec_privileged


def handle_tools_command(args: argparse.Namespace, is_root: bool) -> int | None:
    if args.command == "logs":
        seen = set()
        while True:
            for r in read_logs(lines=args.lines, level_filter="ERRORS" if args.errors else None, profile_filter=args.profile):
                key = (r.get("ts"), r.get("category"), r.get("message"), r.get("command"))
                if not args.follow or key not in seen:
                    print(format_log_record(r))
                    seen.add(key)
            if not args.follow:
                break
            time.sleep(1.5)
        return 0

    if args.command == "desktop":
        actions = {
            "status": get_desktop_status,
            "shortcut": lambda: set_desktop_shortcut(args.state == "on"),
            "autostart": lambda: set_user_autostart(args.state == "on"),
        }
        print(json.dumps(actions[args.desktop_cmd](), indent=2))
        return 0

    if args.command == "deps":
        if args.deps_cmd == "check":
            print(json.dumps(check_all_deps(), indent=2))
            return 0
        if is_root:
            res = install_protocol_deps(args.target)
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        return _exec_privileged(ADMIN_BIN, ["install-deps", args.target])
    return None
