"""Pure routing, customizable cross-routes, Subnet Guard, bypass & iptables planner."""

from __future__ import annotations

from .iptables import build_mangle_rule_iptables_cmd
from .routes import compute_custom_route_specs, compute_profile_routes
from .rules import parse_managed_rules, plan_bypass_rules_and_routes
from .types import (
    MANGLE_CHAINS,
    MANGLE_OUT_CHAIN,
    MANGLE_POST_CHAIN,
    NAT_CHAINS,
    NAT_OUT_CHAIN,
    NAT_POST_CHAIN,
    UplinkRoute,
    parse_default_route,
    parse_iface_ipv4,
)

__all__ = [
    "MANGLE_CHAINS",
    "MANGLE_OUT_CHAIN",
    "MANGLE_POST_CHAIN",
    "NAT_CHAINS",
    "NAT_OUT_CHAIN",
    "NAT_POST_CHAIN",
    "UplinkRoute",
    "build_mangle_rule_iptables_cmd",
    "compute_custom_route_specs",
    "compute_profile_routes",
    "parse_default_route",
    "parse_iface_ipv4",
    "parse_managed_rules",
    "plan_bypass_rules_and_routes",
]
