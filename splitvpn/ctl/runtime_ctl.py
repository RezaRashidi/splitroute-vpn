"""Polkit-authorized unprompted runtime VPN control helper (`splitvpn-ctl`)."""

from __future__ import annotations

import json
import sys

from ..config import PROFILE_NAME_RE
from ..engine import connect_target, disconnect_target, set_cross_route_enabled, sync_routes_locked, toggle_target
from ..logger import log_entry


def _valid_target(raw: str) -> str:
    target = raw.strip().lower()
    if target != "all" and not PROFILE_NAME_RE.match(target):
        raise ValueError(f"Invalid target: {raw!r}")
    return target


def main_ctl(argv: list[str] | None = None) -> int:
    """Entrypoint for unprompted runtime VPN control via PolicyKit."""
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print("Usage: splitvpn-ctl <up|down|toggle|set-cross|sync-routes|iface-event> ...", file=sys.stderr)
        return 2

    cmd = args[0]
    try:
        if cmd == "up" and len(args) == 2:
            out = connect_target(_valid_target(args[1]))
            print(json.dumps(out, indent=2))
            return 0 if all(v.get("ok") for v in out.values()) else 1
        if cmd == "down" and len(args) == 2:
            print(json.dumps(disconnect_target(_valid_target(args[1])), indent=2))
            return 0
        if cmd == "toggle" and len(args) == 2:
            out = toggle_target(_valid_target(args[1]))
            print(json.dumps(out, indent=2))
            return 0 if all(v.get("ok") for v in out.get("results", {}).values()) else 1
        if cmd == "set-cross" and len(args) == 4:
            out = set_cross_route_enabled(_valid_target(args[1]), _valid_target(args[2]), args[3] in ("1", "true", "on", "yes"))
            print(json.dumps(out, indent=2))
            return 0
        if cmd == "sync-routes":
            print(json.dumps(sync_routes_locked(), indent=2))
            return 0
        if cmd == "iface-event" and len(args) >= 3:
            event_type, prof_name = args[1], _valid_target(args[2])
            log_entry("INFO", "hook", f"Interface event {event_type}", profile=prof_name)
            print(json.dumps(sync_routes_locked(exclude_profiles={prof_name} if event_type == "down" else set()), indent=2))
            return 0
    except Exception as exc:
        log_entry("ERROR", "ctl", str(exc))
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print("Invalid arguments for splitvpn-ctl", file=sys.stderr)
    return 2
