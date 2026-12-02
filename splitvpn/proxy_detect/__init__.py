"""Auto-detection for proxy TUN overlays & local LAN subnets."""

from __future__ import annotations

from .lans import check_subnet_conflicts, compute_safe_rule_priorities, detect_local_lan_subnets
from .models import (
    PROXY_FAKEIP_NETS,
    PROXY_IFACE_PATTERNS,
    PROXY_PROC_PATTERNS,
    VPN_OR_VIRTUAL_IFACE_RE,
    DetectedProxyOverlay,
    LocalLanSubnet,
    is_managed_vpn_iface,
)
from .overlays import detect_proxy_overlays

__all__ = [
    "DetectedProxyOverlay",
    "LocalLanSubnet",
    "PROXY_FAKEIP_NETS",
    "PROXY_IFACE_PATTERNS",
    "PROXY_PROC_PATTERNS",
    "VPN_OR_VIRTUAL_IFACE_RE",
    "check_subnet_conflicts",
    "compute_safe_rule_priorities",
    "detect_local_lan_subnets",
    "detect_proxy_overlays",
    "is_managed_vpn_iface",
]
