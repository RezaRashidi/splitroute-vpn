"""Pure routing, customizable cross-routes, Subnet Guard, proxy bypass & mangle/NAT command planner."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from .proxy_detect import (
    VPN_OR_VIRTUAL_IFACE_RE,
    LocalLanSubnet,
    check_subnet_conflicts,
    is_managed_vpn_iface,
)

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
        return {
            "gateway": self.gateway,
            "dev": self.dev,
            "src": self.src,
            "metric": self.metric,
        }


def parse_default_route(
    ip_route_output: str,
    proxy_ifaces: set[str] | None = None,
    managed_vpn_ifaces: set[str] | None = None,
) -> UplinkRoute | None:
    """Select highest-priority physical IPv4 default gateway, skipping ALL proxy TUNs & VPNs."""
    p_ifaces = proxy_ifaces or set()
    m_ifaces = managed_vpn_ifaces or set()
    candidates: list[UplinkRoute] = []

    for raw_line in ip_route_output.splitlines():
        line = raw_line.strip()
        if not line.startswith("default"):
            continue
        dev_m = _DEV_RE.search(line)
        gw_m = _GW_RE.search(line)
        if not dev_m or not gw_m:
            continue
        dev = dev_m.group(1)
        if dev in p_ifaces or is_managed_vpn_iface(dev, m_ifaces) or VPN_OR_VIRTUAL_IFACE_RE.match(dev):
            continue
        src_m = _SRC_RE.search(line)
        metric_m = _METRIC_RE.search(line)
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
    if not match:
        return None, None
    return match.group(1), match.group(2)


def compute_profile_routes(
    cfg: dict[str, Any],
    profile_name: str,
    local_lans: list[LocalLanSubnet] | None = None,
) -> tuple[list[tuple[str, int]], list[dict[str, str]]]:
    """Compute table-main (cidr, metric) routes for a profile and flag/guard LAN overlaps."""
    profiles = cfg["profiles"]
    if profile_name not in profiles:
        raise ValueError(f"Unknown profile: {profile_name}")

    prof = profiles[profile_name]
    routing = cfg["routing"]
    primary_metric = int(routing["primary_metric"])

    best_by_cidr: dict[str, int] = {}

    def _add(cidr: str, metric: int) -> None:
        normalized = str(ipaddress.IPv4Network(cidr, strict=False))
        prev = best_by_cidr.get(normalized)
        if prev is None or metric < prev:
            best_by_cidr[normalized] = metric

    for cidr in prof.get("primary_subnets", []):
        _add(cidr, primary_metric)
    for cidr in prof.get("extra_subnets", []):
        _add(cidr, primary_metric)
    for route in prof.get("custom_routes", []):
        if route.get("enabled", True) and str(route.get("table", "main")) == "main" and not route.get("via"):
            _add(route["cidr"], int(route["metric"]))

    # Customizable cross-routes: each item chooses source/peer profile (optional), custom subnets & metric.
    for cr in prof.get("cross_routes", []):
        if not cr.get("enabled", False):
            continue
        target_name = cr.get("target_profile") or ""
        if target_name:
            target_prof = profiles.get(target_name)
            if not target_prof or not target_prof.get("enabled", True):
                continue
            cidrs = cr.get("subnets") or target_prof.get("primary_subnets", [])
        else:
            cidrs = cr.get("subnets") or []
        metric = int(cr.get("metric", routing["cross_metric"]))
        for cidr in cidrs:
            _add(cidr, metric)

    ordered = sorted(best_by_cidr.items(), key=lambda pair: (pair[1], pair[0]))

    # Subnet Guard: protect currently connected physical LAN subnets from accidental overlap.
    conflicts: list[dict[str, str]] = []
    if local_lans and routing.get("subnet_guard_enabled", True):
        conflicts = check_subnet_conflicts([c for c, _m in ordered], local_lans)
        if conflicts and routing.get("subnet_guard_block_overlap", True):
            blocked = {c["vpn_cidr"] for c in conflicts}
            ordered = [(c, m) for c, m in ordered if c not in blocked]

    return ordered, conflicts


def compute_custom_route_specs(cfg: dict[str, Any], profile_name: str) -> list[dict[str, Any]]:
    """Return enabled custom routes requiring explicit policy table or gateway."""
    prof = cfg["profiles"][profile_name]
    out: list[dict[str, Any]] = []
    for route in prof.get("custom_routes", []):
        if not route.get("enabled", True):
            continue
        if str(route.get("table", "main")) != "main" or route.get("via"):
            out.append(route)
    return out


def plan_bypass_rules_and_routes(
    server_prefixes: list[str],
    uplink: UplinkRoute,
    bypass_pref: int,
) -> tuple[list[list[str]], list[list[str]]]:
    """Build `ip route` and `ip rule` commands keeping VPN endpoints outside proxy TUNs."""
    route_cmds: list[list[str]] = []
    rule_specs: list[list[str]] = []
    for entry in sorted(set(server_prefixes)):
        prefix = entry if "/" in entry else f"{entry}/32"
        cmd = ["ip", "-4", "route", "replace", prefix, "via", uplink.gateway, "dev", uplink.dev]
        if uplink.src:
            cmd.extend(["src", uplink.src])
        route_cmds.append(cmd)
        rule_specs.append(["pref", str(bypass_pref), "to", prefix, "lookup", "main"])
    return route_cmds, rule_specs


def build_mangle_rule_iptables_cmd(
    rule: dict[str, Any],
    iface: str | None = None,
) -> list[str]:
    """Compile one validated mangle/NAT rule dict into an `iptables` argument list."""
    table = rule["table"]
    chain = MANGLE_CHAINS[rule["chain"]] if table == "mangle" else NAT_CHAINS[rule["chain"]]
    cmd = ["iptables", "-t", table, "-A", chain]

    if iface and rule["chain"] in ("POSTROUTING", "FORWARD") and rule["action"] in ("MASQUERADE", "SNAT", "TCPMSS"):
        cmd.extend(["-o", iface])
    elif iface and rule["chain"] == "PREROUTING":
        cmd.extend(["-i", iface])

    if rule["protocol"] != "all":
        cmd.extend(["-p", rule["protocol"]])
    if rule["src_cidr"]:
        cmd.extend(["-s", rule["src_cidr"]])
    if rule["dst_cidr"]:
        cmd.extend(["-d", rule["dst_cidr"]])
    if rule["dport"]:
        if "," in rule["dport"]:
            cmd.extend(["-m", "multiport", "--dports", rule["dport"]])
        else:
            cmd.extend(["--dport", rule["dport"]])

    action = rule["action"]
    value = rule["value"]
    if action == "MARK":
        cmd.extend(["-j", "MARK", "--set-mark", value])
    elif action == "NETMAP":
        cmd.extend(["-j", "NETMAP", "--to", value])
    elif action == "MASQUERADE":
        cmd.extend(["-j", "MASQUERADE"])
    elif action == "SNAT":
        cmd.extend(["-j", "SNAT", "--to-source", value])
    elif action == "TCPMSS":
        cmd.extend(["-p", "tcp", "--tcp-flags", "SYN,RST", "SYN"] if rule["protocol"] != "tcp" else ["--tcp-flags", "SYN,RST", "SYN"])
        if value == "clamp":
            cmd.extend(["-j", "TCPMSS", "--clamp-mss-to-pmtu"])
        else:
            cmd.extend(["-j", "TCPMSS", "--set-mss", value])
    elif action == "TTL":
        cmd.extend(["-j", "TTL", "--ttl-set", value])
    elif action == "DSCP":
        cmd.extend(["-j", "DSCP", "--set-dscp", value])
    else:
        raise ValueError(f"Unsupported rule action: {action}")
    return cmd


def parse_managed_rules(
    ip_rule_output: str,
    tracked_prefs: set[int],
) -> list[list[str]]:
    """Extract existing policy-routing rule arguments managed at our tracked priorities."""
    managed: list[list[str]] = []
    for raw_line in ip_rule_output.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        pref_str, rest = line.split(":", 1)
        try:
            pref = int(pref_str.strip())
        except ValueError:
            continue
        if pref not in tracked_prefs:
            continue
        managed.append(["pref", str(pref), *rest.strip().split()])
    return managed
