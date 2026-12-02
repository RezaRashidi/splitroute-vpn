"""Config show, cross-route, global routing, export/backup & import CLI handlers."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from ..config import atomic_write_text, load_config, parse_import_bundle, validate_config
from ..engine import export_config_bundle, import_config_bundle, set_cross_route_enabled
from .helpers import ADMIN_BIN, CTL_BIN, _apply_payload, _cli_pkg, _exec_privileged


def _handle_cross(args: argparse.Namespace, is_root: bool, cli: object) -> int:
    if args.cross_cmd == "toggle":
        if is_root:
            res = getattr(cli, "set_cross_route_enabled", set_cross_route_enabled)(args.profile, args.cross_id, args.state == "on")
            print(json.dumps(res, indent=2))
            return 0
        return _exec_privileged(CTL_BIN, ["set-cross", args.profile, args.cross_id, "1" if args.state == "on" else "0"])
    cfg = load_config()
    pname = args.profile.strip().lower()
    if pname not in cfg["profiles"]:
        raise ValueError(f"Unknown profile: {pname}")
    if args.cross_cmd == "add":
        clist = cfg["profiles"][pname].setdefault("cross_routes", [])
        peer, subs = args.target.strip().lower(), [s.strip() for s in args.subnets.split(",") if s.strip()]
        if not peer and not subs:
            raise ValueError("Provide --target <profile> and/or --subnets <cidr,...>")
        clist.append({"id": args.id or (f"x-{peer}" if peer else f"x-custom-{len(clist) + 1}"), "enabled": True, "label": args.label or (f"Route to {peer}" if peer else f"Custom route ({subs[0]})"), "target_profile": peer, "subnets": subs, "metric": args.metric, "quick_toggle": args.quick_toggle == "on"})
    elif args.cross_cmd == "remove":
        cfg["profiles"][pname]["cross_routes"] = [c for c in cfg["profiles"][pname].get("cross_routes", []) if c["id"] != args.cross_id]
    return _apply_payload({"config": validate_config(cfg)}, is_root)


def handle_config_io_command(args: argparse.Namespace, is_root: bool) -> int | None:
    cli = _cli_pkg()
    if args.cfg_cmd == "show":
        print(json.dumps(load_config(), indent=2))
        return 0
    if args.cfg_cmd == "cross":
        return _handle_cross(args, is_root, cli)
    if args.cfg_cmd == "set-routing":
        cfg = load_config()
        rt = cfg["routing"]
        for attr, key in (("primary_metric", "primary_metric"), ("cross_metric", "cross_metric"), ("mtu", "mtu"), ("mru", "mru"), ("bypass_pref", "bypass_rule_pref"), ("nat_pref", "nat_rule_pref"), ("subnet_pref", "subnet_rule_pref")):
            val = getattr(args, attr)
            if val is not None:
                rt[key] = val
        for attr, key in (("clamp_mss", "clamp_mss"), ("bypass_servers", "bypass_proxy_servers"), ("auto_priority", "auto_proxy_priority"), ("subnet_guard", "subnet_guard_enabled")):
            if getattr(args, attr) is not None:
                rt[key] = getattr(args, attr) == "on"
        if args.bypass_extra is not None:
            rt["bypass_extra_cidrs"] = [s.strip() for s in args.bypass_extra.split(",") if s.strip()]
        if args.autoconnect_boot is not None:
            cfg["watchdog"]["autoconnect_on_boot"] = args.autoconnect_boot == "on"
        return _apply_payload({"config": validate_config(cfg)}, is_root)

    if args.cfg_cmd in ("export", "backup"):
        inc_secrets = (not bool(args.no_secrets)) if args.cfg_cmd == "backup" else bool(args.include_secrets)
        if inc_secrets and not is_root:
            sp = getattr(cli, "subprocess", subprocess)
            proc = sp.run(["pkexec", ADMIN_BIN, "export-json", "--include-secrets"], capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                if proc.stderr:
                    print(proc.stderr.strip(), file=sys.stderr)
                return proc.returncode
            out_text = proc.stdout if proc.stdout.endswith("\n") else proc.stdout + "\n"
        else:
            bundle = getattr(cli, "export_config_bundle", export_config_bundle)(include_secrets=inc_secrets)
            out_text = json.dumps(bundle, indent=2) + "\n"
        if args.file == "-":
            sys.stdout.write(out_text)
        else:
            atomic_write_text(Path(args.file), out_text, mode=0o600 if inc_secrets else 0o644)
            print(json.dumps({"ok": True, "path": args.file, "includes_secrets": inc_secrets}, indent=2))
        return 0

    if args.cfg_cmd == "import":
        raw_obj = json.loads(sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8"))
        parse_import_bundle(raw_obj)
        if is_root:
            print(json.dumps(getattr(cli, "import_config_bundle", import_config_bundle)(raw_obj, mode=args.mode), indent=2))
            return 0
        return _exec_privileged(ADMIN_BIN, ["import-bundle", "--mode", args.mode, "-"], stdin_data=json.dumps(raw_obj))
    return None
