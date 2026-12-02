"""Action target value validation for mangle & netfilter rules."""

from __future__ import annotations

from .validators_net import _validate_cidr, _validate_fwmark, _validate_ipv4


def validate_mangle_action_value(action: str, val_raw: str, idx: int) -> str:
    if action == "MARK":
        return _validate_fwmark(val_raw or "0x110")
    if action == "NETMAP":
        return _validate_cidr(val_raw, f"mangle_rules[{idx}].value")
    if action == "MASQUERADE":
        return ""
    if action == "SNAT":
        return _validate_ipv4(val_raw, f"mangle_rules[{idx}].value")
    if action == "TCPMSS":
        if val_raw.lower() in ("", "clamp", "pmtu"):
            return "clamp"
        mss = int(val_raw)
        if not (536 <= mss <= 1460):
            raise ValueError(f"mangle_rules[{idx}] TCPMSS out of range: {mss}")
        return str(mss)
    if action == "TTL":
        ttl = int(val_raw)
        if not (1 <= ttl <= 255):
            raise ValueError(f"mangle_rules[{idx}] TTL out of range: {ttl}")
        return str(ttl)
    if action == "DSCP":
        dscp = int(val_raw)
        if not (0 <= dscp <= 63):
            raise ValueError(f"mangle_rules[{idx}] DSCP out of range: {dscp}")
        return str(dscp)
    return val_raw
