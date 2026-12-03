"""Pure profile route, cross-route & custom route planners with Subnet Guard."""

from __future__ import annotations

import ipaddress
from typing import Any

from ..proxy_detect import LocalLanSubnet, check_subnet_conflicts


def compute_profile_routes(
    cfg: dict[str, Any],
    profile_name: str,
    local_lans: list[LocalLanSubnet] | None = None,
) -> tuple[list[tuple[str, int]], list[dict[str, str]]]:
    """Compute table-main (cidr, metric) routes for a profile and flag/guard LAN overlaps."""
    profiles = cfg["profiles"]
    if profile_name not in profiles:
        raise ValueError(f"Unknown profile: {profile_name}")

    prof, routing = profiles[profile_name], cfg["routing"]
    primary_metric = int(routing["primary_metric"])
    best_by_cidr: dict[str, int] = {}

    def _add(cidr: str, metric: int) -> None:
        norm = str(ipaddress.IPv4Network(cidr, strict=False))
        prev = best_by_cidr.get(norm)
        if prev is None or metric < prev:
            best_by_cidr[norm] = metric

    if "subnets" in prof:
        for item in prof["subnets"]:
            if item.get("enabled", True):
                metric = primary_metric if item.get("metric") is None else int(item["metric"])
                _add(item["cidr"], metric)
    else:
        for cidr in prof.get("primary_subnets", []):
            _add(cidr, primary_metric)
        for cidr in prof.get("extra_subnets", []):
            _add(cidr, primary_metric)
    for route in prof.get("custom_routes", []):
        if route.get("enabled", True) and str(route.get("table", "main")) == "main" and not route.get("via"):
            _add(route["cidr"], int(route["metric"]))

    for cr in prof.get("cross_routes", []):
        if not cr.get("enabled", False):
            continue
        target_name = cr.get("target_profile") or ""
        if target_name:
            target_prof = profiles.get(target_name)
            if not target_prof or not target_prof.get("enabled", True):
                continue
            if cr.get("subnets"):
                cidrs = cr["subnets"]
            elif "subnets" in target_prof:
                cidrs = [s["cidr"] for s in target_prof["subnets"] if s.get("enabled", True) and s.get("role", "primary") == "primary"]
            else:
                cidrs = target_prof.get("primary_subnets", [])
        else:
            cidrs = cr.get("subnets") or []
        metric = int(cr.get("metric", routing["cross_metric"]))
        for cidr in cidrs:
            _add(cidr, metric)

    ordered = sorted(best_by_cidr.items(), key=lambda pair: (pair[1], pair[0]))
    conflicts: list[dict[str, str]] = []
    if local_lans and routing.get("subnet_guard_enabled", True):
        conflicts = check_subnet_conflicts([c for c, _m in ordered], local_lans)
        if conflicts and routing.get("subnet_guard_block_overlap", True):
            blocked = {c["vpn_cidr"] for c in conflicts}
            ordered = [(c, m) for c, m in ordered if c not in blocked]
    return ordered, conflicts


def compute_custom_route_specs(cfg: dict[str, Any], profile_name: str) -> list[dict[str, Any]]:
    """Return enabled custom routes requiring explicit policy table or gateway."""
    return [
        route for route in cfg["profiles"][profile_name].get("custom_routes", [])
        if route.get("enabled", True) and (str(route.get("table", "main")) != "main" or route.get("via"))
    ]
