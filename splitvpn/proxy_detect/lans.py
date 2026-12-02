"""Safe rule priority computation, LAN subnet detection & conflict Guard."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .models import VPN_OR_VIRTUAL_IFACE_RE, LocalLanSubnet, is_managed_vpn_iface

_DEV_RE = re.compile(r"\bdev\s+(\S+)")
_SRC_RE = re.compile(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)")


def compute_safe_rule_priorities(
    proxy_info: dict[str, Any],
    *,
    auto_priority: bool = True,
    configured_bypass: int = 8890,
    configured_nat: int = 8900,
    configured_subnet: int = 8910,
) -> tuple[int, int, int]:
    """Choose (bypass_pref, nat_pref, subnet_pref) strictly above any active proxy TUN rule."""
    if not auto_priority:
        return configured_bypass, configured_nat, configured_subnet
    min_proxy = proxy_info.get("min_rule_pref")
    if min_proxy is None or (220 < configured_bypass < configured_nat < configured_subnet < min_proxy):
        return configured_bypass, configured_nat, configured_subnet
    top = max(250, min_proxy - 10)
    subnet_pref, nat_pref, bypass_pref = top, max(240, top - 10), max(230, top - 20)
    if not (bypass_pref < nat_pref < subnet_pref):
        return 230, 240, 250
    return bypass_pref, nat_pref, subnet_pref


def detect_local_lan_subnets(
    ip_route_main_output: str,
    proxy_ifaces: set[str] | None = None,
    managed_vpn_ifaces: set[str] | None = None,
) -> list[LocalLanSubnet]:
    """Detect connected physical LAN subnets on table main (excluding proxy/VPN/Docker)."""
    p_ifaces, m_ifaces = proxy_ifaces or set(), managed_vpn_ifaces or set()
    subnets: list[LocalLanSubnet] = []
    seen: set[tuple[str, str]] = set()
    for raw_line in ip_route_main_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("default") or "proto kernel" not in line:
            continue
        dest = line.split()[0]
        dev_m = _DEV_RE.search(line)
        if "/" not in dest or not dev_m:
            continue
        dev = dev_m.group(1)
        if dev in p_ifaces or is_managed_vpn_iface(dev, m_ifaces) or VPN_OR_VIRTUAL_IFACE_RE.match(dev):
            continue
        try:
            net = ipaddress.IPv4Network(dest, strict=False)
        except ValueError:
            continue
        if net.is_loopback or net.is_link_local or (str(net), dev) in seen:
            continue
        src_m = _SRC_RE.search(line)
        seen.add((str(net), dev))
        subnets.append(LocalLanSubnet(cidr=str(net), dev=dev, src=src_m.group(1) if src_m else None))
    return subnets


def check_subnet_conflicts(candidate_cidrs: list[str], local_lans: list[LocalLanSubnet]) -> list[dict[str, str]]:
    """Return any candidate CIDRs that overlap with a currently connected physical LAN subnet."""
    conflicts: list[dict[str, str]] = []
    lan_nets = [(ipaddress.IPv4Network(lan.cidr, strict=False), lan) for lan in local_lans]
    for raw_cidr in candidate_cidrs:
        try:
            cand = ipaddress.IPv4Network(raw_cidr, strict=False)
        except ValueError:
            continue
        for lan_net, lan in lan_nets:
            if cand.overlaps(lan_net):
                conflicts.append({"vpn_cidr": str(cand), "local_cidr": lan.cidr, "local_dev": lan.dev})
    return conflicts
