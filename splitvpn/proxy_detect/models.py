"""Regex signatures and dataclasses for proxy overlay & LAN Subnet Guard."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

PROXY_PROC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Clash / Mihomo", re.compile(r"\b(mihomo|clash|clash-meta|clash-verge|clash-party)\b", re.IGNORECASE)),
    ("sing-box", re.compile(r"\b(sing-box|hiddify|nekobox|nekoray|sfa|sfm)\b", re.IGNORECASE)),
    ("v2ray / xray", re.compile(r"\b(xray|v2ray|v2raya|v2rayn|qv2ray)\b", re.IGNORECASE)),
    ("tun2socks", re.compile(r"\b(tun2socks|hev-socks5-tunnel|badvpn-tun2socks)\b", re.IGNORECASE)),
]

PROXY_IFACE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Clash / Mihomo", re.compile(r"^(Mihomo|Meta|clash\w*|utun\d*)$", re.IGNORECASE)),
    ("sing-box", re.compile(r"^(sing-?box\w*|sb-?\w+|tun-?sb\w*|hiddify\w*|nekoray-?tun\w*)$", re.IGNORECASE)),
    ("v2ray / xray", re.compile(r"^(v2ray\w*|xray\w*|tun2socks\w*)$", re.IGNORECASE)),
    ("Generic TUN proxy", re.compile(r"^(tun\d+|utun\d+)$", re.IGNORECASE)),
]

VPN_OR_VIRTUAL_IFACE_RE = re.compile(
    r"^(lo|ppp\d+|wg\d+|ovpn\d+|docker\d*|br-[0-9a-f]+|veth\w*|virbr\d*|cni\d*|flannel\.\d+|tailscale\d*|Mihomo|Meta|tun\d*|utun\d*|sing-?box\w*|sb-?\w+|nekoray\w*|hiddify\w*|v2ray\w*|xray\w*)$",
    re.IGNORECASE,
)

PROXY_FAKEIP_NETS = [ipaddress.IPv4Network("198.18.0.0/15"), ipaddress.IPv4Network("172.19.0.0/16")]


@dataclass(frozen=True)
class DetectedProxyOverlay:
    name: str
    interfaces: tuple[str, ...]
    tables: tuple[str, ...]
    rule_prefs: tuple[int, ...]
    processes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "interfaces": list(self.interfaces),
            "tables": list(self.tables),
            "rule_prefs": list(self.rule_prefs),
            "processes": list(self.processes),
        }


@dataclass(frozen=True)
class LocalLanSubnet:
    cidr: str
    dev: str
    src: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"cidr": self.cidr, "dev": self.dev, "src": self.src}


def is_managed_vpn_iface(iface: str, managed_ifaces: set[str] | None = None) -> bool:
    if managed_ifaces and iface in managed_ifaces:
        return True
    return bool(re.match(r"^(ppp\d+|wg\d+|ovpn\d+)$", iface))
