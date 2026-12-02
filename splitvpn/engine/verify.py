"""Non-destructive routing isolation, proxy bypass & NAT verification."""

from __future__ import annotations

from typing import Any

from ..config import load_config
from ..logger import run_logged
from ..net import compute_profile_routes
from .bypass import _resolve_profile_server_ip
from .env import detect_environment
from .state import _eng
from .status import _sample_ip_from_cidr, get_status


def verify_routing() -> dict[str, Any]:
    """Run non-destructive `ip route get` verification for endpoints, subnets, NAT & proxy TUNs."""
    status = get_status()
    cfg = getattr(_eng(), "load_config", load_config)()
    env = detect_environment(cfg)
    checks: list[dict[str, Any]] = []
    proxy_ifaces = set(status["proxy"]["interfaces"])

    def _probe(label: str, cmd: list[str], expect_devs: set[str] | None, forbid_proxy: bool = True) -> None:
        res = run_logged(cmd, check=False, log_success=False)
        line = res.stdout.replace("\n", " ").strip()
        dev_ok = True if not expect_devs else any(f"dev {d}" in line for d in expect_devs)
        proxy_ok = (not forbid_proxy) or not any(f"dev {p}" in line for p in proxy_ifaces)
        checks.append({"label": label, "command": " ".join(cmd), "output": line, "ok": res.returncode == 0 and dev_ok and proxy_ok})

    uplink_dev = status["uplink"]["dev"] if status["uplink"] else None
    active_devs = {p["iface"] for p in status["profiles"].values() if p["connected"]}
    for name, prof in cfg["profiles"].items():
        pstat = status["profiles"][name]
        if not pstat["connected"]:
            continue
        try:
            srv_ip = _resolve_profile_server_ip(prof)
            if uplink_dev:
                _probe(f"Server bypass ({name})", ["ip", "-4", "route", "get", srv_ip], {uplink_dev})
        except Exception:
            pass
        desired, conflicts = compute_profile_routes(cfg, name, local_lans=env["local_lans"])
        for cidr, _m in desired:
            _probe(f"Route {cidr} ({name})", ["ip", "-4", "route", "get", _sample_ip_from_cidr(cidr)], active_devs)
        for c in conflicts:
            checks.append({"label": f"Subnet Guard ({name})", "command": "LAN overlap check", "output": f"Blocked {c['vpn_cidr']} (overlaps {c['local_dev']} {c['local_cidr']}); use 1:1 NAT Map", "ok": True})
        nat_map = prof.get("nat_map")
        if nat_map and nat_map.get("enabled", True):
            mapped = _sample_ip_from_cidr(nat_map["to_cidr"])
            _probe(f"NAT reroute ({name} {nat_map['to_cidr']} fwmark {nat_map['fwmark']})", ["ip", "-4", "route", "get", mapped, "mark", nat_map["fwmark"]], {pstat["iface"]})
            if uplink_dev:
                _probe(f"Local LAN preserved ({nat_map['to_cidr']} no mark)", ["ip", "-4", "route", "get", mapped], {uplink_dev})

    if status["proxy"]["active"] and proxy_ifaces:
        _probe(f"Public traffic stays inside proxy ({', '.join(sorted(proxy_ifaces))})", ["ip", "-4", "route", "get", "1.1.1.1"], proxy_ifaces, forbid_proxy=False)
    return {"ok": all(c["ok"] for c in checks), "checks": checks, "status": status}
