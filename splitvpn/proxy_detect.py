"""Auto-detection for proxy TUN overlays (Clash/Mihomo, sing-box, v2ray/xray) & local LAN subnets."""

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

PROXY_FAKEIP_NETS = [
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("172.19.0.0/16"),
]

_RULE_PREF_RE = re.compile(r"^(\d+):\s*(.+)$")
_LOOKUP_RE = re.compile(r"\blookup\s+(\S+)")
_DEV_RE = re.compile(r"\bdev\s+(\S+)")
_SRC_RE = re.compile(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)")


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


def detect_proxy_overlays(
    ip_addr_brief: str,
    ip_rule_output: str,
    ps_output: str = "",
    managed_vpn_ifaces: set[str] | None = None,
) -> dict[str, Any]:
    """Identify active Clash/Mihomo, sing-box, v2ray/xray, or generic TUN proxy overlays."""
    managed = managed_vpn_ifaces or set()
    by_name: dict[str, dict[str, set[Any]]] = {}

    def _bucket(label: str) -> dict[str, set[Any]]:
        return by_name.setdefault(
            label,
            {"interfaces": set(), "tables": set(), "rule_prefs": set(), "processes": set()},
        )

    # 1. Scan running processes
    for raw_line in ps_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        for label, pat in PROXY_PROC_PATTERNS:
            m = pat.search(line)
            if m:
                _bucket(label)["processes"].add(m.group(1))

    # 2. Scan network interfaces (`ip -4 -br addr`)
    proxy_ifaces: set[str] = set()
    for raw_line in ip_addr_brief.splitlines():
        parts = raw_line.strip().split()
        if len(parts) < 2:
            continue
        iface = parts[0].split("@")[0]
        if iface == "lo" or is_managed_vpn_iface(iface, managed):
            continue
        if re.match(r"^(docker\d*|br-|veth|virbr|cni|flannel)", iface):
            continue

        matched_label = None
        for label, pat in PROXY_IFACE_PATTERNS:
            if pat.match(iface):
                matched_label = label
                break

        # Also catch unnamed TUNs carrying 198.18.0.0/15 or 172.19.x.x fake-ip ranges
        if not matched_label:
            for token in parts[2:]:
                if "/" in token and ":" not in token:
                    try:
                        addr = ipaddress.IPv4Interface(token).ip
                        if any(addr in net for net in PROXY_FAKEIP_NETS):
                            matched_label = "Proxy TUN"
                            break
                    except ValueError:
                        continue

        if matched_label:
            proxy_ifaces.add(iface)
            _bucket(matched_label)["interfaces"].add(iface)

    # 3. Scan `ip -4 rule show` for non-standard policy routing rules (ignoring local/main/default/strongSwan 220 & our own band)
    all_proxy_tables: set[str] = set()
    all_proxy_prefs: list[int] = []
    for raw_line in ip_rule_output.splitlines():
        m = _RULE_PREF_RE.match(raw_line.strip())
        if not m:
            continue
        pref = int(m.group(1))
        rest = m.group(2)
        if pref in (0, 220, 32766, 32767):
            continue

        # Identify whether this rule belongs to a proxy TUN or custom non-main routing table
        lookup_m = _LOOKUP_RE.search(rest)
        table = lookup_m.group(1) if lookup_m else ""
        references_proxy_iface = any(f"iif {ifc}" in rest or f"oif {ifc}" in rest for ifc in proxy_ifaces)
        references_fakeip = "198.18." in rest or "172.19." in rest
        is_mihomo_table = table == "2022" or "dport 53 lookup main suppress_prefixlength 0" in rest
        is_custom_table = bool(table) and table not in ("local", "main", "default", "220") and not (1100 <= int(table) <= 1999 if table.isdigit() else False)

        # Skip our own SplitRoute VPN priority rules if already installed (recorded via to/fwmark -> main/11xx)
        is_our_table = table.isdigit() and 1100 <= int(table) <= 1999
        if is_our_table:
            continue

        if references_proxy_iface or references_fakeip or is_mihomo_table or is_custom_table:
            # Determine owner bucket
            if is_mihomo_table or "Mihomo" in rest:
                owner = "Clash / Mihomo"
            elif any(k in by_name for k in ("sing-box", "v2ray / xray", "Clash / Mihomo")):
                owner = next(k for k in ("Clash / Mihomo", "sing-box", "v2ray / xray") if k in by_name)
            else:
                owner = "Policy Proxy"
            b = _bucket(owner)
            b["rule_prefs"].add(pref)
            if table and table not in ("local", "main", "default"):
                b["tables"].add(table)
                all_proxy_tables.add(table)
            all_proxy_prefs.append(pref)

    overlays = [
        DetectedProxyOverlay(
            name=name,
            interfaces=tuple(sorted(data["interfaces"])),
            tables=tuple(sorted(data["tables"])),
            rule_prefs=tuple(sorted(data["rule_prefs"])),
            processes=tuple(sorted(data["processes"])),
        )
        for name, data in sorted(by_name.items())
        if data["interfaces"] or data["tables"] or data["rule_prefs"]
    ]

    min_proxy_pref = min(all_proxy_prefs) if all_proxy_prefs else None
    return {
        "active": len(overlays) > 0,
        "overlays": [o.to_dict() for o in overlays],
        "interfaces": sorted(proxy_ifaces),
        "tables": sorted(all_proxy_tables),
        "min_rule_pref": min_proxy_pref,
    }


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
    if min_proxy is None:
        return configured_bypass, configured_nat, configured_subnet

    # If configured priorities are already strictly above min_proxy and above 220, keep them stable!
    if 220 < configured_bypass < configured_nat < configured_subnet < min_proxy:
        return configured_bypass, configured_nat, configured_subnet

    # Dynamically place strictly above min_proxy while remaining above strongSwan's table 220.
    top = max(250, min_proxy - 10)
    subnet_pref = top
    nat_pref = max(240, top - 10)
    bypass_pref = max(230, top - 20)
    if not (bypass_pref < nat_pref < subnet_pref):
        bypass_pref, nat_pref, subnet_pref = 230, 240, 250
    return bypass_pref, nat_pref, subnet_pref


def detect_local_lan_subnets(
    ip_route_main_output: str,
    proxy_ifaces: set[str] | None = None,
    managed_vpn_ifaces: set[str] | None = None,
) -> list[LocalLanSubnet]:
    """Detect connected physical LAN subnets on table main (excluding proxy/VPN/Docker)."""
    p_ifaces = proxy_ifaces or set()
    m_ifaces = managed_vpn_ifaces or set()
    subnets: list[LocalLanSubnet] = []
    seen: set[tuple[str, str]] = set()

    for raw_line in ip_route_main_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("default") or "proto kernel" not in line:
            continue
        parts = line.split()
        dest = parts[0]
        if "/" not in dest:
            continue
        dev_m = _DEV_RE.search(line)
        if not dev_m:
            continue
        dev = dev_m.group(1)
        if dev in p_ifaces or is_managed_vpn_iface(dev, m_ifaces) or VPN_OR_VIRTUAL_IFACE_RE.match(dev):
            continue
        try:
            net = ipaddress.IPv4Network(dest, strict=False)
        except ValueError:
            continue
        if net.is_loopback or net.is_link_local:
            continue
        src_m = _SRC_RE.search(line)
        key = (str(net), dev)
        if key not in seen:
            seen.add(key)
            subnets.append(LocalLanSubnet(cidr=str(net), dev=dev, src=src_m.group(1) if src_m else None))
    return subnets


def check_subnet_conflicts(
    candidate_cidrs: list[str],
    local_lans: list[LocalLanSubnet],
) -> list[dict[str, str]]:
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
                conflicts.append({
                    "vpn_cidr": str(cand),
                    "local_cidr": lan.cidr,
                    "local_dev": lan.dev,
                })
    return conflicts
