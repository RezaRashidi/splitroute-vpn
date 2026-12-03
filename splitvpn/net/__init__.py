"""Pure routing, customizable cross-routes, Subnet Guard, bypass & iptables planner."""

from __future__ import annotations

from .iface_io import read_iface_ipv4, read_proc_comms
from .iptables import build_mangle_rule_iptables_cmd
from .l2tp_nat import build_l2tp_sport_nat_cmd, is_plain_l2tp_random_sport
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
    "build_l2tp_sport_nat_cmd",
    "build_mangle_rule_iptables_cmd",
    "compute_custom_route_specs",
    "compute_profile_routes",
    "is_plain_l2tp_random_sport",
    "parse_default_route",
    "parse_iface_ipv4",
    "parse_managed_rules",
    "plan_bypass_rules_and_routes",
    "read_iface_ipv4",
    "read_proc_comms",
]
