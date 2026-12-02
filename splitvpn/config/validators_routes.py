"""Custom route, cross-route validators & collection helpers."""

from __future__ import annotations

from typing import Any

from .constants import PROFILE_NAME_RE
from .validators_net import _validate_cidr, _validate_ipv4, _validate_table_id


def _validate_custom_route(raw_route: dict[str, Any], prof_name: str, idx: int) -> dict[str, Any]:
    if not isinstance(raw_route, dict):
        raise ValueError(f"{prof_name}.custom_routes[{idx}] must be an object")
    cidr = _validate_cidr(raw_route.get("cidr", ""), f"{prof_name}.custom_routes[{idx}].cidr")
    metric = int(raw_route.get("metric", 100))
    if not (1 <= metric <= 65535):
        raise ValueError(f"Metric out of range in {prof_name}.custom_routes[{idx}]: {metric}")
    table_raw = raw_route.get("table", "main")
    table: str | int = "main" if str(table_raw).strip().lower() in ("", "main") else _validate_table_id(
        table_raw, f"{prof_name}.custom_routes[{idx}].table"
    )
    via_raw = str(raw_route.get("via") or "").strip()
    via = _validate_ipv4(via_raw, f"{prof_name}.custom_routes[{idx}].via") if via_raw else None
    return {
        "enabled": bool(raw_route.get("enabled", True)),
        "cidr": cidr,
        "metric": metric,
        "table": table,
        "via": via,
    }


def _validate_cross_route(
    raw_cr: dict[str, Any],
    prof_name: str,
    idx: int,
    valid_profiles: set[str],
    default_cross_metric: int,
) -> dict[str, Any]:
    if not isinstance(raw_cr, dict):
        raise ValueError(f"{prof_name}.cross_routes[{idx}] must be an object")
    target = str(raw_cr.get("target_profile") or "").strip().lower()
    if target and (target == prof_name or target not in valid_profiles):
        raise ValueError(f"{prof_name}.cross_routes[{idx}].target_profile invalid: {target!r}")
    subnets = [
        _validate_cidr(item, f"{prof_name}.cross_routes[{idx}].subnets")
        for item in (raw_cr.get("subnets") or [])
        if str(item).strip()
    ]
    if not target and not subnets:
        raise ValueError(f"{prof_name}.cross_routes[{idx}] requires a source profile or at least one custom subnet")
    metric = int(raw_cr.get("metric", default_cross_metric))
    if not (1 <= metric <= 65535):
        raise ValueError(f"{prof_name}.cross_routes[{idx}].metric out of range: {metric}")
    rid = str(raw_cr.get("id") or (f"x-{target}" if target else f"x-custom-{idx + 1}")).strip().lower()
    if not PROFILE_NAME_RE.match(rid):
        rid = f"x-{idx + 1}"
    label = str(raw_cr.get("label") or (f"Route to {target}" if target else f"Custom route ({subnets[0]})")).strip()
    return {
        "id": rid,
        "enabled": bool(raw_cr.get("enabled", False)),
        "label": label,
        "target_profile": target,
        "subnets": subnets,
        "metric": metric,
        "quick_toggle": bool(raw_cr.get("quick_toggle", True)),
    }


def collect_all_mangle_rules(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect profile-scoped and global mangle/NAT rules into a flat ordered list."""
    rules: list[dict[str, Any]] = []
    for name, prof in cfg.get("profiles", {}).items():
        for mr in prof.get("mangle_rules", []):
            rules.append({**mr, "profile": name})
    for mr in cfg.get("mangle_rules", []):
        rules.append({**mr, "profile": "global"})
    return rules


def collect_quick_cross_routes(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Return all quick-toggleable cross-routes across all enabled profiles."""
    out: list[dict[str, Any]] = []
    for name, prof in cfg.get("profiles", {}).items():
        if not prof.get("enabled", True):
            continue
        for cr in prof.get("cross_routes", []):
            if cr.get("quick_toggle", True):
                out.append({
                    "profile": name,
                    "profile_label": prof["label"],
                    "id": cr["id"],
                    "label": cr["label"],
                    "target_profile": cr["target_profile"],
                    "subnets": cr["subnets"],
                    "metric": cr["metric"],
                    "enabled": cr["enabled"],
                })
    return out
