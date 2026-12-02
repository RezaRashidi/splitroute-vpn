"""Scan running processes, TUN interfaces, and policy rules for proxy overlays."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .models import (
    PROXY_FAKEIP_NETS, PROXY_IFACE_PATTERNS, PROXY_PROC_PATTERNS,
    DetectedProxyOverlay, is_managed_vpn_iface,
)

_RULE_PREF_RE = re.compile(r"^(\d+):\s*(.+)$")
_LOOKUP_RE = re.compile(r"\blookup\s+(\S+)")


def _bucket(by_name: dict[str, dict[str, set[Any]]], label: str) -> dict[str, set[Any]]:
    return by_name.setdefault(label, {"interfaces": set(), "tables": set(), "rule_prefs": set(), "processes": set()})


def _scan_proxy_ifaces(ip_addr_brief: str, managed: set[str], by_name: dict[str, dict[str, set[Any]]]) -> set[str]:
    proxy_ifaces: set[str] = set()
    for raw_line in ip_addr_brief.splitlines():
        parts = raw_line.strip().split()
        if len(parts) < 2:
            continue
        iface = parts[0].split("@")[0]
        if iface == "lo" or is_managed_vpn_iface(iface, managed) or re.match(r"^(docker\d*|br-|veth|virbr|cni|flannel)", iface):
            continue
        matched = next((lbl for lbl, pat in PROXY_IFACE_PATTERNS if pat.match(iface)), None)
        if not matched:
            for tok in parts[2:]:
                if "/" in tok and ":" not in tok:
                    try:
                        if any(ipaddress.IPv4Interface(tok).ip in net for net in PROXY_FAKEIP_NETS):
                            matched = "Proxy TUN"
                            break
                    except ValueError:
                        continue
        if matched:
            proxy_ifaces.add(iface)
            _bucket(by_name, matched)["interfaces"].add(iface)
    return proxy_ifaces


def detect_proxy_overlays(
    ip_addr_brief: str,
    ip_rule_output: str,
    ps_output: str = "",
    managed_vpn_ifaces: set[str] | None = None,
) -> dict[str, Any]:
    """Identify active Clash/Mihomo, sing-box, v2ray/xray, or generic TUN proxy overlays."""
    by_name: dict[str, dict[str, set[Any]]] = {}
    for line in ps_output.splitlines():
        for label, pat in PROXY_PROC_PATTERNS:
            m = pat.search(line.strip())
            if m:
                _bucket(by_name, label)["processes"].add(m.group(1))

    proxy_ifaces = _scan_proxy_ifaces(ip_addr_brief, managed_vpn_ifaces or set(), by_name)
    all_tables: set[str] = set()
    all_prefs: list[int] = []
    for raw_line in ip_rule_output.splitlines():
        m = _RULE_PREF_RE.match(raw_line.strip())
        if not m or int(m.group(1)) in (0, 220, 32766, 32767):
            continue
        pref, rest = int(m.group(1)), m.group(2)
        lm = _LOOKUP_RE.search(rest)
        table = lm.group(1) if lm else ""
        if table.isdigit() and 1100 <= int(table) <= 1999:
            continue
        refs_iface = any(f"iif {ifc}" in rest or f"oif {ifc}" in rest for ifc in proxy_ifaces)
        is_mihomo = table == "2022" or "dport 53 lookup main suppress_prefixlength 0" in rest
        is_custom = bool(table) and table not in ("local", "main", "default", "220")
        if refs_iface or "198.18." in rest or "172.19." in rest or is_mihomo or is_custom:
            if is_mihomo or "Mihomo" in rest:
                owner = "Clash / Mihomo"
            elif any(k in by_name for k in ("Clash / Mihomo", "sing-box", "v2ray / xray")):
                owner = next(k for k in ("Clash / Mihomo", "sing-box", "v2ray / xray") if k in by_name)
            else:
                owner = "Policy Proxy"
            b = _bucket(by_name, owner)
            b["rule_prefs"].add(pref)
            if table and table not in ("local", "main", "default"):
                b["tables"].add(table)
                all_tables.add(table)
            all_prefs.append(pref)

    overlays = [
        DetectedProxyOverlay(name, tuple(sorted(d["interfaces"])), tuple(sorted(d["tables"])), tuple(sorted(d["rule_prefs"])), tuple(sorted(d["processes"])))
        for name, d in sorted(by_name.items()) if d["interfaces"] or d["tables"] or d["rule_prefs"]
    ]
    return {
        "active": bool(overlays),
        "overlays": [o.to_dict() for o in overlays],
        "interfaces": sorted(proxy_ifaces),
        "tables": sorted(all_tables),
        "min_rule_pref": min(all_prefs) if all_prefs else None,
    }
