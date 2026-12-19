"""Shared CLI subprocess, payload, and human-readable status helpers."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from ..engine import apply_full_config

CTL_BIN = "/usr/local/bin/splitvpn-ctl"
ADMIN_BIN = "/usr/local/bin/splitvpn-admin"


def _cli_pkg() -> Any:
    return sys.modules.get("splitvpn.cli")


def _exec_privileged(binary: str, args: list[str], stdin_data: str | None = None) -> int:
    sp = getattr(_cli_pkg(), "subprocess", subprocess)
    res = sp.run(["pkexec", binary, *args], input=stdin_data, text=True, check=False)
    return res.returncode


def _apply_payload(payload: dict[str, Any], is_root: bool) -> int:
    raw = json.dumps(payload)
    if is_root:
        getattr(_cli_pkg(), "apply_full_config", apply_full_config)(payload)
        return 0
    return _exec_privileged(ADMIN_BIN, ["import-json", "-"], stdin_data=raw)


def _print_status_human(status: dict[str, Any]) -> None:
    uplink = status.get("uplink")
    uplink_txt = f"{uplink['dev']} via {uplink['gateway']}" if uplink else "none"
    proxy = status.get("proxy", {})
    if proxy.get("active"):
        names = ", ".join(o["name"] for o in proxy.get("overlays", [])) or "TUN"
        proxy_txt = f"{names} (ifaces={','.join(proxy.get('interfaces', []))}, min_pref={proxy.get('min_rule_pref')})"
    else:
        proxy_txt = "none"
    lans = ", ".join(f"{l['cidr']}@{l['dev']}" for l in status.get("local_lans", [])) or "none"
    pri = status.get("priorities", {})
    print(f"Uplink: {uplink_txt} | Local LANs: {lans}")
    print(f"Proxy Overlays: {proxy_txt} | Rule Priorities: {pri.get('bypass')}/{pri.get('nat')}/{pri.get('subnet')}")
    print("-" * 78)

    for name, p in status["profiles"].items():
        state = "UP" if p["connected"] else "DOWN"
        ip_txt = f"ip={p['local_ip']}" if p["local_ip"] else "no-ip"
        print(f"[{state:4s}] {name:12s} ({p['protocol']:9s} / {p['iface']:6s}) server={p['server']} {ip_txt}")
        if p.get("description"):
            print(f"       desc: {p['description']}")
        if p["active_routes"]:
            for rt in p["active_routes"]:
                print(f"       route: {rt}")
        else:
            subs = [*p["primary_subnets"], *p.get("extra_subnets", [])]
            print(f"       subnets: {', '.join(subs)}")
        for cr in p.get("cross_routes", []):
            en = "ON" if cr.get("enabled") else "OFF"
            subs = ", ".join(cr.get("subnets") or ["<source primary>"])
            print(f"       cross-route [{en}]: {cr['id']} <- {cr.get('target_profile') or 'custom-subnets'} ({subs}, metric={cr['metric']})")
        if p.get("nat_map"):
            nm = p["nat_map"]
            en = "ON" if nm.get("enabled", True) else "OFF"
            print(f"       nat-map [{en}]: {nm['from_cidr']} -> {nm['to_cidr']} (mark={nm['fwmark']}, table={nm['table_id']}, masq={nm.get('masquerade', True)}, active={p['nat_active']})")
        for c in p.get("subnet_conflicts", []):
            print(f"       WARN LAN overlap: {c['vpn_cidr']} overlaps {c['local_dev']} ({c['local_cidr']})")
        if p.get("last_error"):
            print(f"       last_error: {p['last_error']}")
