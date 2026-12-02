"""Polkit-authorized unprompted control helper (`splitvpn-ctl`) and admin helper (`splitvpn-admin`)."""

from __future__ import annotations

import json
import sys

from .config import PROFILE_NAME_RE
from .deps import install_protocol_deps
from .engine import (
    apply_full_config,
    connect_target,
    disconnect_target,
    export_config_bundle,
    import_config_bundle,
    set_cross_route_enabled,
    sync_routes_locked,
    toggle_target,
)
from .logger import log_entry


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
            out = disconnect_target(_valid_target(args[1]))
            print(json.dumps(out, indent=2))
            return 0
        if cmd == "toggle" and len(args) == 2:
            out = toggle_target(_valid_target(args[1]))
            print(json.dumps(out, indent=2))
            ok = all(v.get("ok") for v in out.get("results", {}).values())
            return 0 if ok else 1
        if cmd == "set-cross" and len(args) == 4:
            prof_name = _valid_target(args[1])
            cross_id = _valid_target(args[2])
            enabled = args[3] in ("1", "true", "on", "yes")
            out = set_cross_route_enabled(prof_name, cross_id, enabled)
            print(json.dumps(out, indent=2))
            return 0
        if cmd == "sync-routes":
            out = sync_routes_locked()
            print(json.dumps(out, indent=2))
            return 0
        if cmd == "iface-event" and len(args) >= 3:
            event_type = args[1]
            prof_name = _valid_target(args[2])
            excluded = {prof_name} if event_type == "down" else set()
            log_entry("INFO", "hook", f"Interface event {event_type}", profile=prof_name)
            out = sync_routes_locked(exclude_profiles=excluded)
            print(json.dumps(out, indent=2))
            return 0
    except Exception as exc:
        log_entry("ERROR", "ctl", str(exc))
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print("Invalid arguments for splitvpn-ctl", file=sys.stderr)
    return 2


def main_admin(argv: list[str] | None = None) -> int:
    """Entrypoint for admin-authenticated configuration persistence, reload & package install."""
    args = argv if argv is not None else sys.argv[1:]
    try:
        if len(args) >= 1 and args[0] == "import-json":
            src = args[1] if len(args) > 1 else "-"
            raw = sys.stdin.read() if src == "-" else open(src, "r", encoding="utf-8").read()
            payload = json.loads(raw)
            saved = apply_full_config(payload)
            print(json.dumps(saved, indent=2))
            return 0
        if len(args) >= 1 and args[0] == "export-json":
            include_secrets = "--include-secrets" in args[1:]
            bundle = export_config_bundle(include_secrets=include_secrets)
            print(json.dumps(bundle, indent=2))
            return 0
        if len(args) >= 1 and args[0] == "import-bundle":
            mode = "replace"
            src = "-"
            idx = 1
            while idx < len(args):
                tok = args[idx]
                if tok == "--mode" and idx + 1 < len(args):
                    mode = args[idx + 1]
                    idx += 2
                else:
                    src = tok
                    idx += 1
            raw = sys.stdin.read() if src == "-" else open(src, "r", encoding="utf-8").read()
            out = import_config_bundle(json.loads(raw), mode=mode)
            print(json.dumps(out, indent=2))
            return 0
        if len(args) == 1 and args[0] == "apply":
            saved = apply_full_config({})
            print(json.dumps(saved, indent=2))
            return 0
        if len(args) == 2 and args[0] == "install-deps":
            res = install_protocol_deps(args[1])
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
    except Exception as exc:
        log_entry("ERROR", "admin", str(exc))
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print("Usage: splitvpn-admin <export-json [--include-secrets] | import-bundle [--mode replace|merge] [-|file] | import-json [-|file] | apply | install-deps <proto>>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main_ctl())
