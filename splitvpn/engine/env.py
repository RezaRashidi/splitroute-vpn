"""Environment detection and profile tunnel liveness checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import iface_for_profile, load_config
from ..logger import run_logged
from ..net import parse_default_route
from ..providers import openvpn, pptp
from ..proxy_detect import compute_safe_rule_priorities, detect_local_lan_subnets, detect_proxy_overlays
from .state import _eng, _get_iface_addr, _pid_running, _rt_dir


def is_profile_alive(name: str, prof: dict[str, Any]) -> tuple[bool, str | None, str | None]:
    """Verify tunnel has a live interface IP AND no dead-daemon zombie state."""
    iface = iface_for_profile(prof)
    local_ip, peer_ip = _get_iface_addr(iface)
    if not local_ip:
        return False, None, None

    proto, rt = prof.get("protocol", "l2tp"), _rt_dir()
    if proto == "openvpn":
        pid_file = rt / f"ovpn-{name}.pid"
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text(encoding="utf-8").strip())
                if not _pid_running(pid) and not openvpn._find_orphan_ovpn_pids(name, iface):
                    pid_file.unlink(missing_ok=True)
                    return False, None, None
            except (ValueError, OSError):
                pass
    elif proto == "pptp":
        pid_file = Path(f"/var/run/{iface}.pid")
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text(encoding="utf-8").strip())
                if not _pid_running(pid) and not pptp._find_orphan_pptp_pids(name):
                    return False, None, None
            except (ValueError, OSError):
                pass
    return True, local_ip, peer_ip


def detect_environment(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Inspect active proxy TUN overlays, physical uplink gateway, local LANs & safe rule prefs."""
    cfg = cfg or getattr(_eng(), "load_config", load_config)()
    managed_ifaces = {iface_for_profile(p) for p in cfg["profiles"].values()}
    addr_res = run_logged(["ip", "-4", "-br", "addr"], check=False, log_success=False)
    rule_res = run_logged(["ip", "-4", "rule", "show"], check=False, log_success=False)
    route_res = run_logged(["ip", "-4", "route", "show", "table", "main"], check=False, log_success=False)
    ps_res = run_logged(["ps", "-eo", "comm="], check=False, log_success=False)

    proxy_info = detect_proxy_overlays(
        addr_res.stdout if addr_res.returncode == 0 else "",
        rule_res.stdout if rule_res.returncode == 0 else "",
        ps_res.stdout if ps_res.returncode == 0 else "",
        managed_vpn_ifaces=managed_ifaces,
    )
    proxy_ifaces = set(proxy_info["interfaces"])
    local_lans = detect_local_lan_subnets(route_res.stdout if route_res.returncode == 0 else "", proxy_ifaces=proxy_ifaces, managed_vpn_ifaces=managed_ifaces)
    uplink = parse_default_route(route_res.stdout if route_res.returncode == 0 else "", proxy_ifaces=proxy_ifaces, managed_vpn_ifaces=managed_ifaces)
    r = cfg["routing"]
    bp, np, sp = compute_safe_rule_priorities(
        proxy_info, auto_priority=bool(r.get("auto_proxy_priority", True)),
        configured_bypass=int(r.get("bypass_rule_pref", 8890)),
        configured_nat=int(r.get("nat_rule_pref", 8900)),
        configured_subnet=int(r.get("subnet_rule_pref", 8910)),
    )
    return {
        "proxy": proxy_info, "local_lans": local_lans, "uplink": uplink,
        "priorities": {"bypass": bp, "nat": np, "subnet": sp},
        "rules_text": rule_res.stdout if rule_res.returncode == 0 else "",
    }
