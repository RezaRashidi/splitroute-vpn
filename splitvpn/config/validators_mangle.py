"""Mangle & custom netfilter rule validation."""

from __future__ import annotations

from typing import Any

from .constants import L4_PROTOCOLS, MANGLE_ACTIONS, MANGLE_CHAINS, NAT_ACTIONS, NAT_CHAINS_BY_ACTION, PROFILE_NAME_RE
from .validators_mangle_action import validate_mangle_action_value
from .validators_net import _validate_cidr, _validate_ports, _validate_table_id


def _validate_mangle_rule(
    raw_rule: dict[str, Any],
    idx: int,
    valid_profiles: set[str],
    default_profile: str = "global",
) -> dict[str, Any]:
    if not isinstance(raw_rule, dict):
        raise ValueError(f"mangle_rules[{idx}] must be an object")
    profile = str(raw_rule.get("profile") or default_profile).strip().lower()
    if profile != "global" and profile not in valid_profiles:
        raise ValueError(f"mangle_rules[{idx}].profile unknown: {profile!r}")

    action = str(raw_rule.get("action") or "MARK").strip().upper()
    if action in MANGLE_ACTIONS:
        table, allowed_chains = "mangle", MANGLE_CHAINS
    elif action in NAT_ACTIONS:
        table, allowed_chains = "nat", NAT_CHAINS_BY_ACTION[action]
    else:
        raise ValueError(f"mangle_rules[{idx}].action unsupported: {action!r}")

    req_table = str(raw_rule.get("table") or table).strip().lower()
    if req_table != table:
        raise ValueError(f"mangle_rules[{idx}] action {action} requires table {table}, got {req_table}")
    chain = str(raw_rule.get("chain") or ("POSTROUTING" if action in ("MASQUERADE", "SNAT") else "OUTPUT")).strip().upper()
    if chain not in allowed_chains:
        raise ValueError(f"mangle_rules[{idx}].chain {chain!r} invalid for action {action}")

    protocol = str(raw_rule.get("protocol") or "all").strip().lower()
    if protocol not in L4_PROTOCOLS:
        raise ValueError(f"mangle_rules[{idx}].protocol unsupported: {protocol!r}")
    src_raw, dst_raw = str(raw_rule.get("src_cidr") or "").strip(), str(raw_rule.get("dst_cidr") or "").strip()
    src_cidr = _validate_cidr(src_raw, f"mangle_rules[{idx}].src_cidr") if src_raw else ""
    dst_cidr = _validate_cidr(dst_raw, f"mangle_rules[{idx}].dst_cidr") if dst_raw else ""
    dport = _validate_ports(str(raw_rule.get("dport") or ""), f"mangle_rules[{idx}].dport")
    if dport and protocol not in ("tcp", "udp"):
        raise ValueError(f"mangle_rules[{idx}] dport requires protocol tcp or udp")

    value = validate_mangle_action_value(action, str(raw_rule.get("value") or "").strip(), idx)
    rt_raw = raw_rule.get("route_table_id")
    route_table_id: int | None = None
    route_cidr = str(raw_rule.get("route_cidr") or "").strip()
    if rt_raw not in (None, "", 0, "0"):
        route_table_id = _validate_table_id(rt_raw, f"mangle_rules[{idx}].route_table_id")
        if action != "MARK":
            raise ValueError(f"mangle_rules[{idx}].route_table_id is only supported for MARK rules")
    if route_cidr:
        route_cidr = _validate_cidr(route_cidr, f"mangle_rules[{idx}].route_cidr")
        if route_table_id is None:
            raise ValueError(f"mangle_rules[{idx}].route_cidr requires route_table_id")
        if profile == "global":
            raise ValueError(f"mangle_rules[{idx}].route_cidr requires a specific profile (not global)")

    comment = str(raw_rule.get("comment") or "").strip()
    if any(ch in comment for ch in ("\n", "\r", "\x00")):
        raise ValueError("Invalid control character in mangle comment")
    rule_id = str(raw_rule.get("id") or f"rule-{idx + 1}").strip().lower()
    if not PROFILE_NAME_RE.match(rule_id):
        rule_id = f"rule-{idx + 1}"

    return {
        "id": rule_id, "enabled": bool(raw_rule.get("enabled", True)), "profile": profile,
        "table": table, "chain": chain, "protocol": protocol, "src_cidr": src_cidr,
        "dst_cidr": dst_cidr, "dport": dport, "action": action, "value": value,
        "route_table_id": route_table_id, "route_cidr": route_cidr, "comment": comment,
    }
