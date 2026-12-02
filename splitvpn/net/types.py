"""Netfilter chain maps, UplinkRoute type & default route / addr parsers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ..proxy_detect import VPN_OR_VIRTUAL_IFACE_RE, is_managed_vpn_iface

MANGLE_CHAINS = {
    "OUTPUT": "SPLITVPN_MANGLE_OUT",
    "PREROUTING": "SPLITVPN_MANGLE_PRE",
    "POSTROUTING": "SPLITVPN_MANGLE_POST",
    "FORWARD": "SPLITVPN_MANGLE_FWD",
}
NAT_CHAINS = {
    "OUTPUT": "SPLITVPN_NAT_OUT",
    "PREROUTING": "SPLITVPN_NAT_PRE",
    "POSTROUTING": "SPLITVPN_NAT_POST",
}

MANGLE_OUT_CHAIN = MANGLE_CHAINS["OUTPUT"]
MANGLE_POST_CHAIN = MANGLE_CHAINS["POSTROUTING"]
NAT_OUT_CHAIN = NAT_CHAINS["OUTPUT"]
NAT_POST_CHAIN = NAT_CHAINS["POSTROUTING"]

_GW_RE = re.compile(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)")
_DEV_RE = re.compile(r"\bdev\s+(\S+)")
_SRC_RE = re.compile(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)")
_METRIC_RE = re.compile(r"\bmetric\s+(\d+)")
_IFACE_IPV4_RE = re.compile(r"\binet\s+(\d+\.\d+\.\d+\.\d+)(?:/\d+)?(?:\s+peer\s+(\d+\.\d+\.\d+\.\d+))?")


@dataclass(frozen=True)
class UplinkRoute:
    gateway: str
    dev: str
    src: str | None = None
    metric: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"gateway": self.gateway, "dev": self.dev, "src": self.src, "metric": self.metric}


def parse_default_route(
    ip_route_output: str,
    proxy_ifaces: set[str] | None = None,
    managed_vpn_ifaces: set[str] | None = None,
) -> UplinkRoute | None:
    """Select highest-priority physical IPv4 default gateway, skipping ALL proxy TUNs & VPNs."""
    p_ifaces, m_ifaces = proxy_ifaces or set(), managed_vpn_ifaces or set()
    candidates: list[UplinkRoute] = []
    for raw_line in ip_route_output.splitlines():
        line = raw_line.strip()
        if not line.startswith("default"):
            continue
        dev_m, gw_m = _DEV_RE.search(line), _GW_RE.search(line)
        if not dev_m or not gw_m:
            continue
        dev = dev_m.group(1)
        if dev in p_ifaces or is_managed_vpn_iface(dev, m_ifaces) or VPN_OR_VIRTUAL_IFACE_RE.match(dev):
            continue
        src_m, metric_m = _SRC_RE.search(line), _METRIC_RE.search(line)
        candidates.append(
            UplinkRoute(
                gateway=gw_m.group(1),
                dev=dev,
                src=src_m.group(1) if src_m else None,
                metric=int(metric_m.group(1)) if metric_m else 0,
            )
        )
    if not candidates:
        return None
    candidates.sort(key=lambda item: item.metric)
    return candidates[0]


def parse_iface_ipv4(ip_addr_output: str) -> tuple[str | None, str | None]:
    """Extract (local_ip, peer_ip) from `ip -4 -o addr show dev <iface>` output."""
    match = _IFACE_IPV4_RE.search(ip_addr_output)
    return (match.group(1), match.group(2)) if match else (None, None)
