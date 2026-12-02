"""Per-profile route reconciliation, custom routes, MSS clamping, and 1:1 NAT."""

from __future__ import annotations

import ipaddress
from typing import Any

from ..logger import emit_event, log_entry, run_logged
from ..net import (
    MANGLE_OUT_CHAIN,
    MANGLE_POST_CHAIN,
    NAT_OUT_CHAIN,
    NAT_POST_CHAIN,
    compute_custom_route_specs,
    compute_profile_routes,
)
from ..proxy_detect import LocalLanSubnet


def _prune_stale_iface_routes(iface: str, name: str, desired_by_cidr: dict[str, int]) -> None:
    cur_res = run_logged(["ip", "-4", "route", "show", "table", "main", "dev", iface], check=False, log_success=False)
    if cur_res.returncode != 0:
        return
    for line in cur_res.stdout.splitlines():
        parts = line.strip().split()
        if not parts or ("proto" in parts and "kernel" in parts):
            continue
        try:
            norm_dest = str(ipaddress.IPv4Network(parts[0], strict=False))
        except ValueError:
            continue
        cur_metric = int(parts[parts.index("metric") + 1]) if "metric" in parts and parts.index("metric") + 1 < len(parts) else 0
        if desired_by_cidr.get(norm_dest) != cur_metric:
            del_cmd = ["ip", "-4", "route", "del", parts[0], "dev", iface]
            if cur_metric:
                del_cmd.extend(["metric", str(cur_metric)])
            run_logged(del_cmd, check=False, profile=name, category="route")


def apply_active_profile_routes(
    cfg: dict[str, Any],
    name: str,
    iface: str,
    local_ip: str,
    local_lans: list[LocalLanSubnet],
    nat_pref: int,
    clamp_mss: bool,
    active_subnet_rules: set[str],
    desired_rules: set[tuple[int, str, str, str]],
) -> list[dict[str, str]]:
    """Sync primary/cross/custom routes, MSS clamp, masquerade & 1:1 NAT for one active profile."""
    prof = cfg["profiles"][name]
    desired, conflicts = compute_profile_routes(cfg, name, local_lans=local_lans)
    if conflicts:
        c_txt = ", ".join(f"{c['vpn_cidr']} overlaps {c['local_dev']} ({c['local_cidr']})" for c in conflicts)
        log_entry("WARN", "subnet_guard", f"Blocked overlapping route(s): {c_txt}. Use 1:1 NAT Map.", profile=name)
        emit_event("subnet_conflict", f"LAN Subnet Conflict Protected ({prof['label']})", f"{c_txt}. Configure 1:1 NAT Map.", urgency="critical", profile=name)

    _prune_stale_iface_routes(iface, name, {cidr: metric for cidr, metric in desired})
    for cidr, metric in desired:
        run_logged(["ip", "-4", "route", "replace", cidr, "dev", iface, "src", local_ip, "proto", "static", "metric", str(metric)], check=True, profile=name, category="route")
        active_subnet_rules.add(cidr)

    for cr in compute_custom_route_specs(cfg, name):
        cr_cmd = ["ip", "-4", "route", "replace", cr["cidr"], *(["via", cr["via"]] if cr.get("via") else []), "dev", iface, "src", local_ip, "proto", "static", "metric", str(cr["metric"])]
        if str(cr.get("table", "main")) != "main":
            cr_cmd.extend(["table", str(cr["table"])])
        else:
            active_subnet_rules.add(cr["cidr"])
        run_logged(cr_cmd, check=True, profile=name, category="route")

    if clamp_mss:
        run_logged(["iptables", "-t", "mangle", "-A", MANGLE_POST_CHAIN, "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"], check=True, profile=name, category="iptables")
    nat_map = prof.get("nat_map")
    if True if not nat_map else bool(nat_map.get("masquerade", True)):
        run_logged(["iptables", "-t", "nat", "-A", NAT_POST_CHAIN, "-o", iface, "-j", "MASQUERADE"], check=True, profile=name, category="iptables")
    if nat_map and nat_map.get("enabled", True):
        from_cidr, to_cidr, fwmark, table_id = nat_map["from_cidr"], nat_map["to_cidr"], nat_map["fwmark"], int(nat_map["table_id"])
        run_logged(["ip", "-4", "route", "replace", to_cidr, "dev", iface, "src", local_ip, "table", str(table_id)], check=True, profile=name, category="route")
        desired_rules.add((nat_pref, "fwmark", fwmark.lower(), str(table_id)))
        run_logged(["iptables", "-t", "mangle", "-A", MANGLE_OUT_CHAIN, "-d", from_cidr, "-j", "MARK", "--set-mark", fwmark], check=True, profile=name, category="iptables")
        run_logged(["iptables", "-t", "nat", "-A", NAT_OUT_CHAIN, "-d", from_cidr, "-j", "NETMAP", "--to", to_cidr], check=True, profile=name, category="iptables")
    return conflicts
