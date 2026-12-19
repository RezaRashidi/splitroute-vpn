"""Unprivileged live status inspection and CIDR test IP helper."""

from __future__ import annotations

import ipaddress
from typing import Any

from ..config import collect_all_mangle_rules, collect_quick_cross_routes, iface_for_profile, load_config
from ..deps import check_all_deps
from ..logger import run_logged
from ..net import compute_profile_routes
from .env import detect_environment, is_profile_alive
from .power_state import get_power_state
from .runtime_state import get_desired_profiles
from .state import RUNTIME_STATE_FILE, _eng, _load_json_dict, _rt_dir


def get_status(*, light: bool = False) -> dict[str, Any]:
    """Gather unprivileged live status across all protocols, proxies, LAN subnets, and conflicts."""
    eng = _eng()
    cfg = getattr(eng, "load_config", load_config)()
    env = getattr(eng, "detect_environment", detect_environment)(cfg)
    rstate = _load_json_dict(_rt_dir() / RUNTIME_STATE_FILE.name)
    r_errors, r_conflicts, r_traces = rstate.get("errors", {}), rstate.get("conflicts", {}), rstate.get("traces", {})
    rules_text, desired_set = env["rules_text"], set(get_desired_profiles())

    profiles_status: dict[str, Any] = {}
    active_count = 0
    alive_fn = getattr(eng, "is_profile_alive", is_profile_alive)
    for name, prof in cfg["profiles"].items():
        iface = iface_for_profile(prof)
        connected, local_ip, peer_ip = alive_fn(name, prof)
        if connected:
            active_count += 1
        active_routes: list[str] = []
        if connected and not light:
            res = run_logged(["ip", "-4", "route", "show", "table", "main", "dev", iface], check=False, log_success=False)
            active_routes = [ln.strip() for ln in (res.stdout.splitlines() if res.returncode == 0 else []) if ln.strip() and "proto kernel" not in ln]
        nat_map, nat_active = prof.get("nat_map"), False
        if nat_map and nat_map.get("enabled", True) and connected and not light:
            t_res = run_logged(["ip", "-4", "route", "show", "table", str(nat_map["table_id"]), "dev", iface], check=False, log_success=False)
            nat_active = bool(t_res.stdout.strip()) and (f"fwmark {nat_map['fwmark']}" in rules_text)
        live_conflicts = [] if light else compute_profile_routes(cfg, name, local_lans=env["local_lans"])[1]
        profiles_status[name] = {
            "label": prof["label"], "description": prof.get("description", ""), "protocol": prof["protocol"], "enabled": prof["enabled"],
            "default_connect": prof.get("default_connect", True), "desired_up": name in desired_set,
            "server": prof["server"], "iface": iface, "connected": connected,
            "local_ip": local_ip, "peer_ip": peer_ip, "subnets": prof.get("subnets", []),
            "primary_subnets": prof["primary_subnets"], "extra_subnets": prof["extra_subnets"], "cross_routes": prof.get("cross_routes", []),
            "custom_routes": prof.get("custom_routes", []), "active_routes": active_routes,
            "nat_map": nat_map, "nat_active": nat_active, "mangle_rules": prof.get("mangle_rules", []),
            "options": prof["options"], "subnet_conflicts": r_conflicts.get(name) or live_conflicts,
            "last_error": r_errors.get(name), "trace": r_traces.get(name),
        }

    return {
        "active_count": active_count, "total_profiles": len(cfg["profiles"]), "proxy": env["proxy"],
        "local_lans": [lan.to_dict() for lan in env["local_lans"]], "priorities": env["priorities"],
        "uplink": env["uplink"].to_dict() if env["uplink"] else None, "routing": cfg["routing"],
        "watchdog": cfg["watchdog"], "tray": cfg["tray"], "deps": {} if light else check_all_deps(),
        "quick_cross_routes": collect_quick_cross_routes(cfg), "profiles": profiles_status,
        "sleep": get_power_state(), "mangle_rules": [] if light else collect_all_mangle_rules(cfg),
    }


def _sample_ip_from_cidr(cidr: str) -> str:
    net = ipaddress.IPv4Network(cidr, strict=False)
    if net.num_addresses > 2:
        return str(net.network_address + (10 if net.num_addresses > 12 else 1))
    return str(net.network_address)
