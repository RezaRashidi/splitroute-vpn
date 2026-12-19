"""CLI handler for `splitvpn config set`."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from ..config import load_config, rebuild_subnets_from_lists, validate_config
from ..providers import openvpn, wireguard
from .helpers import _apply_payload


def _apply_nat_flags(prof: dict[str, Any], args: argparse.Namespace) -> None:
    if args.clear_nat:
        prof["nat_map"] = None
        return
    if not any(v is not None for v in (args.nat_enabled, args.nat_from, args.nat_to, args.nat_mark, args.nat_table, args.nat_masq)):
        return
    cur = prof.get("nat_map") or {"enabled": True, "from_cidr": "172.30.1.0/24", "to_cidr": "192.168.1.0/24", "fwmark": hex(0x100 + int(prof["unit"])), "table_id": 1100 + int(prof["unit"]), "masquerade": True}
    if args.nat_enabled is not None:
        cur["enabled"] = args.nat_enabled == "on"
    if args.nat_from is not None:
        cur["from_cidr"] = args.nat_from
    if args.nat_to is not None:
        cur["to_cidr"] = args.nat_to
    if args.nat_mark is not None:
        cur["fwmark"] = args.nat_mark
    if args.nat_table is not None:
        cur["table_id"] = args.nat_table
    if args.nat_masq is not None:
        cur["masquerade"] = args.nat_masq == "on"
    prof["nat_map"] = cur


def handle_config_set(args: argparse.Namespace, is_root: bool) -> int:
    cfg = load_config()
    name = args.profile.strip().lower()
    if name not in cfg["profiles"]:
        max_unit = max((int(p["unit"]) for p in cfg["profiles"].values()), default=9)
        cfg["profiles"][name] = {
            "label": args.label or name.title(), "protocol": args.protocol or "l2tp", "enabled": True,
            "default_connect": True, "server": args.server or "198.51.100.1", "username": args.user or "",
            "unit": args.unit if args.unit is not None else max_unit + 1, "primary_subnets": [], "extra_subnets": [],
            "cross_routes": [], "custom_routes": [], "nat_map": None, "mangle_rules": [], "options": {},
        }
    prof = cfg["profiles"][name]
    for attr, key in (("label", "label"), ("description", "description"), ("protocol", "protocol"), ("server", "server"), ("unit", "unit"), ("user", "username")):
        if getattr(args, attr) is not None:
            prof[key] = getattr(args, attr)
    if args.subnets is not None:
        prof["primary_subnets"] = [s.strip() for s in args.subnets.split(",") if s.strip()]
    if args.extra_subnets is not None:
        prof["extra_subnets"] = [s.strip() for s in args.extra_subnets.split(",") if s.strip()]
    if args.subnets is not None or args.extra_subnets is not None:
        rebuild_subnets_from_lists(prof)
    if args.enabled is not None:
        prof["enabled"] = args.enabled == "on"
    if args.default_connect is not None:
        prof["default_connect"] = args.default_connect == "on"
    if prof["protocol"] == "l2tp":
        if args.ipsec is not None:
            prof.setdefault("options", {})["ipsec_enabled"] = args.ipsec == "on"
        if args.l2tp_random_sport is not None:
            prof.setdefault("options", {})["randomize_source_port"] = args.l2tp_random_sport == "on"

    sec_patch: dict[str, str] = {}
    if args.wg_conf:
        parsed = wireguard.parse_wg_conf(Path(args.wg_conf).read_text(encoding="utf-8"))
        prof["protocol"] = "wireguard"
        prof["server"] = parsed["server"] or prof["server"]
        if parsed["primary_subnets"] and not prof["primary_subnets"]:
            prof["primary_subnets"] = parsed["primary_subnets"]
            rebuild_subnets_from_lists(prof)
        prof["options"] = parsed["options"]
        sec_patch.update(parsed["secrets"])
    if args.ovpn_file:
        raw_ovpn = Path(args.ovpn_file).read_text(encoding="utf-8")
        parsed = openvpn.parse_and_sanitize_ovpn(raw_ovpn)
        prof["protocol"] = "openvpn"
        prof["server"] = parsed["server"] or prof["server"]
        prof["options"] = parsed["options"]
        sec_patch["ovpn_config"] = raw_ovpn

    _apply_nat_flags(prof, args)
    cfg = validate_config(cfg)
    payload: dict[str, Any] = {"config": cfg}
    for attr, key in (("user", "username"), ("password", "password"), ("psk", "psk")):
        if getattr(args, attr) is not None:
            sec_patch[key] = getattr(args, attr)
    if sec_patch:
        payload["secrets"] = {name: sec_patch}
    return _apply_payload(payload, is_root)
