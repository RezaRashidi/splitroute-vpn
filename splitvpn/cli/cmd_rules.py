"""CLI handlers for `splitvpn config route` and `splitvpn config mangle`."""

from __future__ import annotations

import argparse
import json

from ..config import collect_all_mangle_rules, load_config, validate_config
from .helpers import _apply_payload


def _handle_route(args: argparse.Namespace, is_root: bool) -> int:
    cfg = load_config()
    if args.route_cmd == "list":
        target_profs = [args.profile.lower()] if args.profile else list(cfg["profiles"].keys())
        for p_name in target_profs:
            print(json.dumps({p_name: cfg["profiles"][p_name].get("custom_routes", [])}, indent=2))
        return 0
    pname = args.profile.strip().lower()
    if pname not in cfg["profiles"]:
        raise ValueError(f"Unknown profile: {pname}")
    if args.route_cmd == "add":
        cfg["profiles"][pname].setdefault("custom_routes", []).append(
            {"enabled": True, "cidr": args.cidr, "metric": args.metric, "table": args.table, "via": args.via}
        )
    elif args.route_cmd == "remove":
        cfg["profiles"][pname]["custom_routes"] = [r for r in cfg["profiles"][pname].get("custom_routes", []) if r["cidr"] != args.cidr]
    return _apply_payload({"config": validate_config(cfg)}, is_root)


def _handle_mangle(args: argparse.Namespace, is_root: bool) -> int:
    cfg = load_config()
    if args.mangle_cmd == "list":
        print(json.dumps(collect_all_mangle_rules(cfg), indent=2))
        return 0
    if args.mangle_cmd == "add":
        target_prof = args.profile.strip().lower()
        rule_obj = {
            "id": args.id or f"rule-{len(collect_all_mangle_rules(cfg)) + 1}",
            "enabled": True, "profile": target_prof, "chain": args.chain, "protocol": args.protocol,
            "src_cidr": args.src, "dst_cidr": args.dst, "dport": args.dport, "action": args.action,
            "value": args.value, "route_table_id": args.route_table, "route_cidr": args.route_cidr, "comment": args.comment,
        }
        if target_prof == "global":
            cfg.setdefault("mangle_rules", []).append(rule_obj)
        elif target_prof in cfg["profiles"]:
            cfg["profiles"][target_prof].setdefault("mangle_rules", []).append(rule_obj)
        else:
            raise ValueError(f"Unknown profile: {args.profile}")
        return _apply_payload({"config": validate_config(cfg)}, is_root)
    if args.mangle_cmd == "remove":
        cfg["mangle_rules"] = [r for r in cfg.get("mangle_rules", []) if r["id"] != args.id]
        for p in cfg["profiles"].values():
            p["mangle_rules"] = [r for r in p.get("mangle_rules", []) if r["id"] != args.id]
        return _apply_payload({"config": validate_config(cfg)}, is_root)
    found = False
    for container in (cfg.get("mangle_rules", []), *[p.get("mangle_rules", []) for p in cfg["profiles"].values()]):
        for r in container:
            if r["id"] == args.id:
                r["enabled"] = args.state == "on"
                found = True
    if not found:
        raise ValueError(f"Mangle rule not found: {args.id}")
    return _apply_payload({"config": validate_config(cfg)}, is_root)


def handle_config_rules(args: argparse.Namespace, is_root: bool) -> int | None:
    if args.cfg_cmd == "route":
        return _handle_route(args, is_root)
    if args.cfg_cmd == "mangle":
        return _handle_mangle(args, is_root)
    return None
