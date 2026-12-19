"""Per-profile schema validation."""

from __future__ import annotations

import ipaddress
from typing import Any

from .constants import PROFILE_NAME_RE, PROTOCOLS_SUPPORTED, iface_for_profile
from .validators_mangle import _validate_mangle_rule
from .validators_net import _validate_cidr, _validate_fwmark, _validate_host_or_ip, _validate_table_id
from .validators_proto import _validate_protocol_options
from .validators_routes import _validate_cross_route, _validate_custom_route
from .validators_subnets import _validate_subnet_entries


def _validate_nat_map(nat_raw: Any, name: str, unit: int, used_tables: set[int]) -> dict[str, Any] | None:
    if not nat_raw:
        return None
    if not isinstance(nat_raw, dict):
        raise ValueError(f"{name}.nat_map must be an object or null")
    from_net = ipaddress.IPv4Network(_validate_cidr(nat_raw.get("from_cidr", ""), f"{name}.nat_map.from_cidr"), strict=False)
    to_net = ipaddress.IPv4Network(_validate_cidr(nat_raw.get("to_cidr", ""), f"{name}.nat_map.to_cidr"), strict=False)
    if from_net.prefixlen != to_net.prefixlen:
        raise ValueError(f"{name}.nat_map prefix lengths must match ({from_net} vs {to_net})")
    table_id = _validate_table_id(nat_raw.get("table_id", 1100 + unit), f"{name}.nat_map.table_id")
    if table_id in used_tables:
        raise ValueError(f"Duplicate NAT table_id: {table_id}")
    used_tables.add(table_id)
    return {
        "enabled": bool(nat_raw.get("enabled", True)),
        "from_cidr": str(from_net),
        "to_cidr": str(to_net),
        "fwmark": _validate_fwmark(nat_raw.get("fwmark", "0x110")),
        "table_id": table_id,
        "masquerade": bool(nat_raw.get("masquerade", True)),
    }


def _collect_cross_routes(raw_prof: dict[str, Any], name: str, valid_profiles: set[str], cross_metric: int) -> list[dict[str, Any]]:
    raw_cr = raw_prof.get("cross_routes")
    if raw_cr is not None:
        return [_validate_cross_route(item, name, idx, valid_profiles, cross_metric) for idx, item in enumerate(raw_cr)]
    out: list[dict[str, Any]] = []
    for idx, peer in enumerate(raw_prof.get("cross_profiles") or []):
        p = str(peer).strip().lower()
        if p in valid_profiles and p != name:
            cr = {"id": f"x-{p}", "enabled": True, "label": f"Route to {p}", "target_profile": p, "subnets": [], "metric": cross_metric, "quick_toggle": True}
            out.append(_validate_cross_route(cr, name, idx, valid_profiles, cross_metric))
    return out


def validate_profile(
    raw_name: Any,
    raw_prof: Any,
    profile_names_set: set[str],
    cross_metric: int,
    used_ifaces: set[str],
    used_tables: set[int],
) -> tuple[str, dict[str, Any]]:
    name = str(raw_name).strip().lower()
    if not PROFILE_NAME_RE.match(name) or name == "global":
        raise ValueError(f"Invalid profile name: {raw_name!r}")
    if not isinstance(raw_prof, dict):
        raise ValueError(f"Profile {name} must be an object")
    proto = str(raw_prof.get("protocol") or "l2tp").strip().lower()
    if proto not in PROTOCOLS_SUPPORTED:
        raise ValueError(f"Unsupported protocol for {name}: {proto!r}")
    unit = int(raw_prof.get("unit", 10))
    if not (0 <= unit <= 999):
        raise ValueError(f"Profile {name} unit must be between 0 and 999")
    iface = iface_for_profile({"protocol": proto, "unit": unit})
    if iface in used_ifaces:
        raise ValueError(f"Duplicate interface {iface} on profile {name}")
    used_ifaces.add(iface)
    server = _validate_host_or_ip(raw_prof.get("server") or raw_prof.get("server_ip") or "", f"{name}.server")
    username = str(raw_prof.get("username") or "").strip()
    if any(ch in username for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Invalid control character in {name}.username")
    subnets, primary_subnets, extra_subnets = _validate_subnet_entries(raw_prof, name)
    raw_opts = dict(raw_prof.get("options") or {})
    if proto == "l2tp":
        for k in ("ipsec_enabled", "ike", "esp"):
            if k in raw_prof and k not in raw_opts:
                raw_opts[k] = raw_prof[k]
    return name, {
        "label": str(raw_prof.get("label") or name.title()).strip(),
        "description": " ".join(str(raw_prof.get("description") or "").replace("\x00", "").split())[:500],
        "protocol": proto, "enabled": bool(raw_prof.get("enabled", True)),
        "default_connect": bool(raw_prof.get("default_connect", True)),
        "server": server, "username": username, "unit": unit,
        "subnets": subnets, "primary_subnets": primary_subnets, "extra_subnets": extra_subnets,
        "cross_routes": _collect_cross_routes(raw_prof, name, profile_names_set, cross_metric),
        "custom_routes": [_validate_custom_route(r, name, idx) for idx, r in enumerate(raw_prof.get("custom_routes") or [])],
        "nat_map": _validate_nat_map(raw_prof.get("nat_map"), name, unit, used_tables),
        "mangle_rules": [{**_validate_mangle_rule(r, i, profile_names_set, default_profile=name), "profile": name} for i, r in enumerate(raw_prof.get("mangle_rules") or [])],
        "options": _validate_protocol_options(proto, raw_opts, name),
        "credentials_configured": bool(raw_prof.get("credentials_configured", False)),
    }
