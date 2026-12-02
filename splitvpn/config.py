"""Generalized multi-protocol configuration, validation, secrets & legacy migration."""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONFIG_DIR = Path(os.environ.get("SPLITVPN_CONFIG_DIR", "/etc/splitvpn"))
CONFIG_FILE = CONFIG_DIR / "config.json"
SECRETS_FILE = CONFIG_DIR / "secrets.json"
OVPN_DIR = CONFIG_DIR / "ovpn"
RUNTIME_DIR = Path(os.environ.get("SPLITVPN_RUNTIME_DIR", "/run/splitvpn"))
STATE_STAMP_FILE = RUNTIME_DIR / "state-stamp"
DESIRED_STATE_FILE = RUNTIME_DIR / "desired.json"

PROTOCOLS_SUPPORTED = ("l2tp", "wireguard", "openvpn", "pptp")
PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")
SAFE_CIPHER_RE = re.compile(r"^[a-zA-Z0-9_.,!:-]+$")
SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")
PORT_SPEC_RE = re.compile(r"^\d{1,5}(:\d{1,5})?(,\d{1,5}(:\d{1,5})?)*$")
WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42,44}={0,2}$")

RESERVED_TABLES = {220, 253, 254, 255, 2022}
MANGLE_CHAINS = {"OUTPUT", "PREROUTING", "POSTROUTING", "FORWARD"}
NAT_CHAINS_BY_ACTION = {
    "NETMAP": {"OUTPUT", "PREROUTING", "POSTROUTING"},
    "MASQUERADE": {"POSTROUTING"},
    "SNAT": {"POSTROUTING"},
}
MANGLE_ACTIONS = {"MARK", "TCPMSS", "TTL", "DSCP"}
NAT_ACTIONS = {"NETMAP", "MASQUERADE", "SNAT"}
L4_PROTOCOLS = {"all", "tcp", "udp", "icmp"}
TRAY_CLICK_ACTIONS = {"toggle_all", "open_gui", "toggle_profile", "open_menu", "verify"}

DEFAULT_IKE = "aes256-sha1-modp1024,aes128-sha1-modp1024,aes256-sha256-modp2048,3des-sha1-modp1024"
DEFAULT_ESP = "aes256-sha1,aes128-sha1,aes256-sha256,3des-sha1"


def iface_for_profile(prof: dict[str, Any]) -> str:
    """Return deterministic kernel interface name for any supported protocol."""
    proto = str(prof.get("protocol", "l2tp")).lower()
    unit = int(prof["unit"])
    if proto == "wireguard":
        return f"wg{unit}"
    if proto == "openvpn":
        return f"ovpn{unit}"
    return f"ppp{unit}"


def default_config() -> dict[str, Any]:
    """Return clean public example configuration using RFC 5737 documentation IPs."""
    return {
        "version": 2,
        "routing": {
            "primary_metric": 100,
            "cross_metric": 200,
            "mtu": 1400,
            "mru": 1400,
            "clamp_mss": True,
            "bypass_proxy_servers": True,
            "auto_proxy_priority": True,
            "bypass_rule_pref": 8890,
            "nat_rule_pref": 8900,
            "subnet_rule_pref": 8910,
            "bypass_extra_cidrs": [],
            "subnet_guard_enabled": True,
            "subnet_guard_block_overlap": True,
        },
        "watchdog": {
            "enabled": True,
            "autoconnect_on_boot": False,
            "reconnect_on_switch": True,
            "reconnect_on_drop": True,
            "check_interval_sec": 10,
            "max_retries": 5,
            "notify_events": True,
        },
        "tray": {
            "enabled": True,
            "autostart": True,
            "left_click_action": "open_gui",
            "left_click_profile": "",
            "middle_click_action": "toggle_all",
            "show_notifications": True,
        },
        "profiles": {
            "dc-primary": {
                "label": "DC Primary",
                "protocol": "l2tp",
                "enabled": True,
                "default_connect": True,
                "server": "198.51.100.10",
                "username": "",
                "unit": 10,
                "primary_subnets": ["10.10.0.0/24"],
                "extra_subnets": [],
                "cross_routes": [
                    {
                        "id": "x-dc-dr",
                        "enabled": False,
                        "label": "DC DR via Primary",
                        "target_profile": "dc-dr",
                        "subnets": [],
                        "metric": 200,
                        "quick_toggle": True,
                    }
                ],
                "custom_routes": [],
                "nat_map": None,
                "mangle_rules": [],
                "options": {
                    "ipsec_enabled": True,
                    "ike": DEFAULT_IKE,
                    "esp": DEFAULT_ESP,
                },
                "credentials_configured": False,
            },
            "dc-dr": {
                "label": "DC DR",
                "protocol": "wireguard",
                "enabled": True,
                "default_connect": False,
                "server": "198.51.100.20",
                "username": "",
                "unit": 11,
                "primary_subnets": ["10.20.0.0/24"],
                "extra_subnets": [],
                "cross_routes": [],
                "custom_routes": [],
                "nat_map": None,
                "mangle_rules": [],
                "options": {
                    "endpoint_port": 51820,
                    "address_cidr": "10.66.66.2/32",
                    "peer_public_key": "",
                    "persistent_keepalive": 25,
                    "mtu": 1420,
                },
                "credentials_configured": False,
            },
            "office-nat": {
                "label": "Office LAN (1:1 NAT)",
                "protocol": "l2tp",
                "enabled": True,
                "default_connect": False,
                "server": "198.51.100.30",
                "username": "",
                "unit": 12,
                "primary_subnets": ["172.30.1.0/24"],
                "extra_subnets": [],
                "cross_routes": [],
                "custom_routes": [],
                "nat_map": {
                    "enabled": True,
                    "from_cidr": "172.30.1.0/24",
                    "to_cidr": "192.168.1.0/24",
                    "fwmark": "0x110",
                    "table_id": 1110,
                    "masquerade": True,
                },
                "mangle_rules": [],
                "options": {
                    "ipsec_enabled": False,
                    "ike": DEFAULT_IKE,
                    "esp": DEFAULT_ESP,
                },
                "credentials_configured": False,
            },
        },
        "mangle_rules": [],
    }


def _validate_ipv4(value: str, field: str) -> str:
    try:
        return str(ipaddress.IPv4Address(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address for {field}: {value!r}") from exc


def _validate_host_or_ip(value: str, field: str) -> str:
    text = str(value).strip()
    if not text:
        raise ValueError(f"Missing server host/IP for {field}")
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        if SAFE_HOST_RE.match(text):
            return text
        raise ValueError(f"Invalid host/IP for {field}: {value!r}")


def _validate_cidr(value: str, field: str) -> str:
    try:
        return str(ipaddress.IPv4Network(str(value).strip(), strict=False))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 CIDR for {field}: {value!r}") from exc


def _validate_interface_cidr(value: str, field: str) -> str:
    try:
        return str(ipaddress.IPv4Interface(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 interface CIDR for {field}: {value!r}") from exc


def _validate_fwmark(value: str) -> str:
    text = str(value).strip().lower()
    parsed = int(text, 16) if text.startswith("0x") else int(text, 10)
    if parsed <= 0 or parsed > 0xFFFFFFFF:
        raise ValueError(f"fwmark out of range: {value!r}")
    return hex(parsed)


def _validate_table_id(value: Any, field: str) -> int:
    table_id = int(value)
    if not (1 <= table_id <= 32765) or table_id in RESERVED_TABLES:
        raise ValueError(f"Invalid or reserved routing table_id for {field}: {table_id}")
    return table_id


def _validate_ports(value: str, field: str) -> str:
    text = str(value).strip()
    if not text:
        return ""
    if not PORT_SPEC_RE.match(text):
        raise ValueError(f"Invalid port spec for {field}: {value!r}")
    for token in text.split(","):
        for part in token.split(":"):
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"Port out of range in {field}: {p}")
    return text


def _validate_custom_route(raw_route: dict[str, Any], prof_name: str, idx: int) -> dict[str, Any]:
    if not isinstance(raw_route, dict):
        raise ValueError(f"{prof_name}.custom_routes[{idx}] must be an object")
    cidr = _validate_cidr(raw_route.get("cidr", ""), f"{prof_name}.custom_routes[{idx}].cidr")
    metric = int(raw_route.get("metric", 100))
    if not (1 <= metric <= 65535):
        raise ValueError(f"Metric out of range in {prof_name}.custom_routes[{idx}]: {metric}")
    table_raw = raw_route.get("table", "main")
    table: str | int = "main" if str(table_raw).strip().lower() in ("", "main") else _validate_table_id(
        table_raw, f"{prof_name}.custom_routes[{idx}].table"
    )
    via_raw = str(raw_route.get("via") or "").strip()
    via = _validate_ipv4(via_raw, f"{prof_name}.custom_routes[{idx}].via") if via_raw else None
    return {
        "enabled": bool(raw_route.get("enabled", True)),
        "cidr": cidr,
        "metric": metric,
        "table": table,
        "via": via,
    }


def _validate_cross_route(
    raw_cr: dict[str, Any],
    prof_name: str,
    idx: int,
    valid_profiles: set[str],
    default_cross_metric: int,
) -> dict[str, Any]:
    if not isinstance(raw_cr, dict):
        raise ValueError(f"{prof_name}.cross_routes[{idx}] must be an object")
    target = str(raw_cr.get("target_profile") or "").strip().lower()
    if target and (target == prof_name or target not in valid_profiles):
        raise ValueError(f"{prof_name}.cross_routes[{idx}].target_profile invalid: {target!r}")
    subnets = [
        _validate_cidr(item, f"{prof_name}.cross_routes[{idx}].subnets")
        for item in (raw_cr.get("subnets") or [])
        if str(item).strip()
    ]
    if not target and not subnets:
        raise ValueError(f"{prof_name}.cross_routes[{idx}] requires a source profile or at least one custom subnet")
    metric = int(raw_cr.get("metric", default_cross_metric))
    if not (1 <= metric <= 65535):
        raise ValueError(f"{prof_name}.cross_routes[{idx}].metric out of range: {metric}")
    rid = str(raw_cr.get("id") or (f"x-{target}" if target else f"x-custom-{idx + 1}")).strip().lower()
    if not PROFILE_NAME_RE.match(rid):
        rid = f"x-{idx + 1}"
    label = str(raw_cr.get("label") or (f"Route to {target}" if target else f"Custom route ({subnets[0]})")).strip()
    return {
        "id": rid,
        "enabled": bool(raw_cr.get("enabled", False)),
        "label": label,
        "target_profile": target,
        "subnets": subnets,
        "metric": metric,
        "quick_toggle": bool(raw_cr.get("quick_toggle", True)),
    }


def _validate_mangle_rule(
    raw_rule: dict[str, Any],
    idx: int,
    valid_profiles: set[str],
    default_profile: str = "global",
) -> dict[str, Any]:
    if not isinstance(raw_rule, dict):
        raise ValueError(f"mangle_rules[{idx}] must be an object")
    profile = str(raw_rule.get("profile") or default_profile).strip().lower()
    if profile != "global" and profile not in valid_profiles:
        raise ValueError(f"mangle_rules[{idx}].profile unknown: {profile!r}")

    action = str(raw_rule.get("action") or "MARK").strip().upper()
    if action in MANGLE_ACTIONS:
        table = "mangle"
        allowed_chains = MANGLE_CHAINS
    elif action in NAT_ACTIONS:
        table = "nat"
        allowed_chains = NAT_CHAINS_BY_ACTION[action]
    else:
        raise ValueError(f"mangle_rules[{idx}].action unsupported: {action!r}")

    req_table = str(raw_rule.get("table") or table).strip().lower()
    if req_table != table:
        raise ValueError(f"mangle_rules[{idx}] action {action} requires table {table}, got {req_table}")

    chain = str(raw_rule.get("chain") or ("POSTROUTING" if action in ("MASQUERADE", "SNAT") else "OUTPUT")).strip().upper()
    if chain not in allowed_chains:
        raise ValueError(f"mangle_rules[{idx}].chain {chain!r} invalid for action {action}")

    protocol = str(raw_rule.get("protocol") or "all").strip().lower()
    if protocol not in L4_PROTOCOLS:
        raise ValueError(f"mangle_rules[{idx}].protocol unsupported: {protocol!r}")

    src_raw = str(raw_rule.get("src_cidr") or "").strip()
    dst_raw = str(raw_rule.get("dst_cidr") or "").strip()
    src_cidr = _validate_cidr(src_raw, f"mangle_rules[{idx}].src_cidr") if src_raw else ""
    dst_cidr = _validate_cidr(dst_raw, f"mangle_rules[{idx}].dst_cidr") if dst_raw else ""

    dport = _validate_ports(str(raw_rule.get("dport") or ""), f"mangle_rules[{idx}].dport")
    if dport and protocol not in ("tcp", "udp"):
        raise ValueError(f"mangle_rules[{idx}] dport requires protocol tcp or udp")

    val_raw = str(raw_rule.get("value") or "").strip()
    if action == "MARK":
        value = _validate_fwmark(val_raw or "0x110")
    elif action == "NETMAP":
        value = _validate_cidr(val_raw, f"mangle_rules[{idx}].value")
    elif action == "MASQUERADE":
        value = ""
    elif action == "SNAT":
        value = _validate_ipv4(val_raw, f"mangle_rules[{idx}].value")
    elif action == "TCPMSS":
        if val_raw.lower() in ("", "clamp", "pmtu"):
            value = "clamp"
        else:
            mss = int(val_raw)
            if not (536 <= mss <= 1460):
                raise ValueError(f"mangle_rules[{idx}] TCPMSS out of range: {mss}")
            value = str(mss)
    elif action == "TTL":
        ttl = int(val_raw)
        if not (1 <= ttl <= 255):
            raise ValueError(f"mangle_rules[{idx}] TTL out of range: {ttl}")
        value = str(ttl)
    elif action == "DSCP":
        dscp = int(val_raw)
        if not (0 <= dscp <= 63):
            raise ValueError(f"mangle_rules[{idx}] DSCP out of range: {dscp}")
        value = str(dscp)
    else:
        value = val_raw

    rt_raw = raw_rule.get("route_table_id")
    route_table_id: int | None = None
    route_cidr = str(raw_rule.get("route_cidr") or "").strip()
    if rt_raw not in (None, "", 0, "0"):
        route_table_id = _validate_table_id(rt_raw, f"mangle_rules[{idx}].route_table_id")
        if action != "MARK":
            raise ValueError(f"mangle_rules[{idx}].route_table_id is only supported for MARK rules")
    if route_cidr:
        route_cidr = _validate_cidr(route_cidr, f"mangle_rules[{idx}].route_cidr")
        if route_table_id is None:
            raise ValueError(f"mangle_rules[{idx}].route_cidr requires route_table_id")
        if profile == "global":
            raise ValueError(f"mangle_rules[{idx}].route_cidr requires a specific profile (not global)")

    comment = str(raw_rule.get("comment") or "").strip()
    if any(ch in comment for ch in ("\n", "\r", "\x00")):
        raise ValueError("Invalid control character in mangle comment")

    rule_id = str(raw_rule.get("id") or f"rule-{idx + 1}").strip().lower()
    if not PROFILE_NAME_RE.match(rule_id):
        rule_id = f"rule-{idx + 1}"

    return {
        "id": rule_id,
        "enabled": bool(raw_rule.get("enabled", True)),
        "profile": profile,
        "table": table,
        "chain": chain,
        "protocol": protocol,
        "src_cidr": src_cidr,
        "dst_cidr": dst_cidr,
        "dport": dport,
        "action": action,
        "value": value,
        "route_table_id": route_table_id,
        "route_cidr": route_cidr,
        "comment": comment,
    }


def _validate_protocol_options(proto: str, raw_opts: dict[str, Any], name: str) -> dict[str, Any]:
    opts = raw_opts if isinstance(raw_opts, dict) else {}
    if proto == "l2tp":
        ike = str(opts.get("ike") or DEFAULT_IKE).strip()
        esp = str(opts.get("esp") or DEFAULT_ESP).strip()
        if not SAFE_CIPHER_RE.match(ike) or not SAFE_CIPHER_RE.match(esp):
            raise ValueError(f"Invalid IKE/ESP characters for {name}")
        return {
            "ipsec_enabled": bool(opts.get("ipsec_enabled", True)),
            "ike": ike,
            "esp": esp,
        }
    if proto == "wireguard":
        port = int(opts.get("endpoint_port", 51820))
        if not (1 <= port <= 65535):
            raise ValueError(f"WireGuard endpoint_port out of range for {name}: {port}")
        addr_raw = str(opts.get("address_cidr") or "").strip()
        addr = _validate_interface_cidr(addr_raw, f"{name}.options.address_cidr") if addr_raw else ""
        pub = str(opts.get("peer_public_key") or "").strip()
        if pub and not WG_KEY_RE.match(pub):
            raise ValueError(f"Invalid WireGuard peer_public_key format for {name}")
        keepalive = int(opts.get("persistent_keepalive", 25))
        if not (0 <= keepalive <= 3600):
            raise ValueError(f"WireGuard persistent_keepalive out of range for {name}")
        mtu = int(opts.get("mtu", 1420))
        if not (576 <= mtu <= 1500):
            raise ValueError(f"WireGuard mtu out of range for {name}")
        return {
            "endpoint_port": port,
            "address_cidr": addr,
            "peer_public_key": pub,
            "persistent_keepalive": keepalive,
            "mtu": mtu,
        }
    if proto == "openvpn":
        port = int(opts.get("port", 1194))
        if not (1 <= port <= 65535):
            raise ValueError(f"OpenVPN port out of range for {name}: {port}")
        transport = str(opts.get("proto") or "udp").strip().lower()
        if transport not in ("udp", "tcp", "tcp-client"):
            raise ValueError(f"OpenVPN proto unsupported for {name}: {transport!r}")
        return {
            "port": port,
            "proto": transport,
            "use_user_pass": bool(opts.get("use_user_pass", True)),
            "has_inline_config": bool(opts.get("has_inline_config", False)),
        }
    if proto == "pptp":
        return {
            "require_mppe": bool(opts.get("require_mppe", True)),
            "refuse_eap": bool(opts.get("refuse_eap", True)),
        }
    raise ValueError(f"Unsupported protocol {proto!r} for {name}")


def collect_all_mangle_rules(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Return flattened list of profile-scoped and global mangle/NAT rules."""
    rules: list[dict[str, Any]] = []
    for name, prof in cfg.get("profiles", {}).items():
        for mr in prof.get("mangle_rules", []):
            item = dict(mr)
            item["profile"] = name
            rules.append(item)
    for mr in cfg.get("mangle_rules", []):
        item = dict(mr)
        item["profile"] = "global"
        rules.append(item)
    return rules


def collect_quick_cross_routes(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Return all quick-toggleable cross-routes across all enabled profiles."""
    out: list[dict[str, Any]] = []
    for name, prof in cfg.get("profiles", {}).items():
        if not prof.get("enabled", True):
            continue
        for cr in prof.get("cross_routes", []):
            if cr.get("quick_toggle", True):
                out.append({
                    "profile": name,
                    "profile_label": prof["label"],
                    "id": cr["id"],
                    "label": cr["label"],
                    "target_profile": cr["target_profile"],
                    "subnets": cr["subnets"],
                    "metric": cr["metric"],
                    "enabled": cr["enabled"],
                })
    return out


def validate_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize full v2 configuration."""
    if not isinstance(cfg, dict):
        raise ValueError("Configuration must be a JSON object")

    out = copy.deepcopy(cfg)
    out["version"] = 2

    routing = out.get("routing") or {}
    if not isinstance(routing, dict):
        raise ValueError("routing must be an object")

    primary_metric = int(routing.get("primary_metric", 100))
    cross_metric = int(routing.get("cross_metric", 200))
    mtu = int(routing.get("mtu", 1400))
    mru = int(routing.get("mru", 1400))
    bypass_pref = int(routing.get("bypass_rule_pref", 8890))
    nat_pref = int(routing.get("nat_rule_pref", 8900))
    subnet_pref = int(routing.get("subnet_rule_pref", 8910))
    if not (1 <= primary_metric < cross_metric <= 65535):
        raise ValueError("Metrics must satisfy 1 <= primary_metric < cross_metric <= 65535")
    if not (576 <= mtu <= 1500 and 576 <= mru <= 1500):
        raise ValueError("MTU and MRU must be between 576 and 1500")
    for p_name, p_val in (
        ("bypass_rule_pref", bypass_pref),
        ("nat_rule_pref", nat_pref),
        ("subnet_rule_pref", subnet_pref),
    ):
        if not (221 <= p_val <= 32700):
            raise ValueError(f"{p_name} must be between 221 and 32700")
    if len({bypass_pref, nat_pref, subnet_pref}) != 3:
        raise ValueError("bypass_rule_pref, nat_rule_pref, and subnet_rule_pref must be distinct")

    bypass_extra_cidrs = [
        _validate_cidr(item, "routing.bypass_extra_cidrs")
        for item in (routing.get("bypass_extra_cidrs") or [])
        if str(item).strip()
    ]

    out["routing"] = {
        "primary_metric": primary_metric,
        "cross_metric": cross_metric,
        "mtu": mtu,
        "mru": mru,
        "clamp_mss": bool(routing.get("clamp_mss", True)),
        "bypass_proxy_servers": bool(
            routing.get("bypass_proxy_servers", routing.get("bypass_clash_servers", True))
        ),
        "auto_proxy_priority": bool(routing.get("auto_proxy_priority", True)),
        "bypass_rule_pref": bypass_pref,
        "nat_rule_pref": nat_pref,
        "subnet_rule_pref": subnet_pref,
        "bypass_extra_cidrs": bypass_extra_cidrs,
        "subnet_guard_enabled": bool(routing.get("subnet_guard_enabled", True)),
        "subnet_guard_block_overlap": bool(routing.get("subnet_guard_block_overlap", True)),
    }

    wd = out.get("watchdog") or {}
    if not isinstance(wd, dict):
        raise ValueError("watchdog must be an object")
    check_interval = int(wd.get("check_interval_sec", 10))
    max_retries = int(wd.get("max_retries", 5))
    if not (3 <= check_interval <= 300):
        raise ValueError("watchdog.check_interval_sec must be between 3 and 300")
    if not (1 <= max_retries <= 50):
        raise ValueError("watchdog.max_retries must be between 1 and 50")
    out["watchdog"] = {
        "enabled": bool(wd.get("enabled", True)),
        "autoconnect_on_boot": bool(wd.get("autoconnect_on_boot", False)),
        "reconnect_on_switch": bool(wd.get("reconnect_on_switch", True)),
        "reconnect_on_drop": bool(wd.get("reconnect_on_drop", True)),
        "check_interval_sec": check_interval,
        "max_retries": max_retries,
        "notify_events": bool(wd.get("notify_events", True)),
    }

    profiles = out.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError("profiles must be a non-empty object")
    profile_names_set = {str(k).strip().lower() for k in profiles.keys()}

    tray = out.get("tray") or {}
    if not isinstance(tray, dict):
        raise ValueError("tray must be an object")
    left_act = str(tray.get("left_click_action") or "open_gui").strip().lower()
    mid_act = str(tray.get("middle_click_action") or "toggle_all").strip().lower()
    if left_act not in TRAY_CLICK_ACTIONS:
        raise ValueError(f"Invalid tray.left_click_action: {left_act!r}")
    if mid_act not in TRAY_CLICK_ACTIONS:
        raise ValueError(f"Invalid tray.middle_click_action: {mid_act!r}")
    left_prof = str(tray.get("left_click_profile") or "").strip().lower()
    if left_prof and left_prof not in profile_names_set:
        left_prof = ""
    out["tray"] = {
        "enabled": bool(tray.get("enabled", True)),
        "autostart": bool(tray.get("autostart", True)),
        "left_click_action": left_act,
        "left_click_profile": left_prof,
        "middle_click_action": mid_act,
        "show_notifications": bool(tray.get("show_notifications", True)),
    }

    used_ifaces: set[str] = set()
    used_tables: set[int] = set()
    normalized_profiles: dict[str, Any] = {}

    for raw_name, raw_prof in profiles.items():
        name = str(raw_name).strip().lower()
        if not PROFILE_NAME_RE.match(name) or name == "global":
            raise ValueError(f"Invalid profile name: {raw_name!r}")
        if not isinstance(raw_prof, dict):
            raise ValueError(f"Profile {name} must be an object")

        proto = str(raw_prof.get("protocol") or "l2tp").strip().lower()
        if proto not in PROTOCOLS_SUPPORTED:
            raise ValueError(f"Unsupported protocol for {name}: {proto!r}")

        unit = int(raw_prof.get("unit", 10))
        if not (0 <= unit <= 999):
            raise ValueError(f"Profile {name} unit must be between 0 and 999")
        iface = iface_for_profile({"protocol": proto, "unit": unit})
        if iface in used_ifaces:
            raise ValueError(f"Duplicate interface {iface} on profile {name}")
        used_ifaces.add(iface)

        server_raw = raw_prof.get("server") or raw_prof.get("server_ip") or ""
        server = _validate_host_or_ip(server_raw, f"{name}.server")
        if proto in ("l2tp", "pptp"):
            # L2TP/PPTP endpoints can be IPv4 or hostname (validated cleanly)
            pass

        username = str(raw_prof.get("username") or "").strip()
        if any(ch in username for ch in ("\n", "\r", "\x00")):
            raise ValueError(f"Invalid control character in {name}.username")

        primary_subnets = [
            _validate_cidr(item, f"{name}.primary_subnets")
            for item in (raw_prof.get("primary_subnets") or [])
            if str(item).strip()
        ]
        extra_subnets = [
            _validate_cidr(item, f"{name}.extra_subnets")
            for item in (raw_prof.get("extra_subnets") or [])
            if str(item).strip()
        ]

        # Build protocol options cleanly (also absorbing legacy flat L2TP fields if present)
        raw_opts = dict(raw_prof.get("options") or {})
        if proto == "l2tp":
            if "ipsec_enabled" in raw_prof and "ipsec_enabled" not in raw_opts:
                raw_opts["ipsec_enabled"] = raw_prof["ipsec_enabled"]
            if "ike" in raw_prof and "ike" not in raw_opts:
                raw_opts["ike"] = raw_prof["ike"]
            if "esp" in raw_prof and "esp" not in raw_opts:
                raw_opts["esp"] = raw_prof["esp"]
        options = _validate_protocol_options(proto, raw_opts, name)

        # Cross-routes (migrating legacy cross_profiles if cross_routes not set)
        raw_cross_routes = raw_prof.get("cross_routes")
        cross_routes: list[dict[str, Any]] = []
        if raw_cross_routes is not None:
            for idx, item in enumerate(raw_cross_routes):
                cross_routes.append(
                    _validate_cross_route(item, name, idx, profile_names_set, cross_metric)
                )
        elif raw_prof.get("cross_profiles"):
            for idx, peer in enumerate(raw_prof["cross_profiles"]):
                peer_name = str(peer).strip().lower()
                if peer_name in profile_names_set and peer_name != name:
                    cross_routes.append(
                        _validate_cross_route(
                            {
                                "id": f"x-{peer_name}",
                                "enabled": True,
                                "label": f"Route to {peer_name}",
                                "target_profile": peer_name,
                                "subnets": [],
                                "metric": cross_metric,
                                "quick_toggle": True,
                            },
                            name,
                            idx,
                            profile_names_set,
                            cross_metric,
                        )
                    )

        custom_routes = [
            _validate_custom_route(r, name, idx)
            for idx, r in enumerate(raw_prof.get("custom_routes") or [])
        ]

        nat_map_raw = raw_prof.get("nat_map")
        nat_map = None
        if nat_map_raw:
            if not isinstance(nat_map_raw, dict):
                raise ValueError(f"{name}.nat_map must be an object or null")
            from_net = ipaddress.IPv4Network(
                _validate_cidr(nat_map_raw.get("from_cidr", ""), f"{name}.nat_map.from_cidr"),
                strict=False,
            )
            to_net = ipaddress.IPv4Network(
                _validate_cidr(nat_map_raw.get("to_cidr", ""), f"{name}.nat_map.to_cidr"),
                strict=False,
            )
            if from_net.prefixlen != to_net.prefixlen:
                raise ValueError(f"{name}.nat_map prefix lengths must match ({from_net} vs {to_net})")
            table_id = _validate_table_id(nat_map_raw.get("table_id", 1100 + unit), f"{name}.nat_map.table_id")
            if table_id in used_tables:
                raise ValueError(f"Duplicate NAT table_id: {table_id}")
            used_tables.add(table_id)
            nat_map = {
                "enabled": bool(nat_map_raw.get("enabled", True)),
                "from_cidr": str(from_net),
                "to_cidr": str(to_net),
                "fwmark": _validate_fwmark(nat_map_raw.get("fwmark", "0x110")),
                "table_id": table_id,
                "masquerade": bool(nat_map_raw.get("masquerade", True)),
            }

        prof_mangles = [
            _validate_mangle_rule(rule, idx, profile_names_set, default_profile=name)
            for idx, rule in enumerate(raw_prof.get("mangle_rules") or [])
        ]
        for pm in prof_mangles:
            pm["profile"] = name

        normalized_profiles[name] = {
            "label": str(raw_prof.get("label") or name.title()).strip(),
            "protocol": proto,
            "enabled": bool(raw_prof.get("enabled", True)),
            "default_connect": bool(raw_prof.get("default_connect", True)),
            "server": server,
            "username": username,
            "unit": unit,
            "primary_subnets": primary_subnets,
            "extra_subnets": extra_subnets,
            "cross_routes": cross_routes,
            "custom_routes": custom_routes,
            "nat_map": nat_map,
            "mangle_rules": prof_mangles,
            "options": options,
            "credentials_configured": bool(raw_prof.get("credentials_configured", False)),
        }

    raw_mangles = out.get("mangle_rules") or []
    if not isinstance(raw_mangles, list):
        raise ValueError("mangle_rules must be a list")
    global_mangles: list[dict[str, Any]] = []
    for idx, rule in enumerate(raw_mangles):
        validated_rule = _validate_mangle_rule(rule, idx, set(normalized_profiles.keys()), default_profile="global")
        owner = validated_rule["profile"]
        if owner != "global" and owner in normalized_profiles:
            normalized_profiles[owner]["mangle_rules"].append(validated_rule)
        else:
            validated_rule["profile"] = "global"
            global_mangles.append(validated_rule)

    out["profiles"] = normalized_profiles
    out["mangle_rules"] = global_mangles
    return out


def validate_secrets(secrets: dict[str, Any], profile_names: list[str]) -> dict[str, dict[str, str]]:
    """Validate multi-protocol secret entries."""
    if not isinstance(secrets, dict):
        raise ValueError("Secrets must be a JSON object")
    out: dict[str, dict[str, str]] = {}
    for name in profile_names:
        entry = secrets.get(name) or {}
        if not isinstance(entry, dict):
            raise ValueError(f"Secrets entry for {name} must be an object")
        rec: dict[str, str] = {}
        for key in ("username", "password", "psk", "wg_private_key", "wg_preshared_key"):
            val = str(entry.get(key, ""))
            if any(ch in val for ch in ("\n", "\r", "\x00")):
                raise ValueError(f"Invalid control character in {name}.{key}")
            rec[key] = val.strip() if key in ("username", "wg_private_key", "wg_preshared_key") else val
        ovpn_raw = str(entry.get("ovpn_config", ""))
        if "\x00" in ovpn_raw:
            raise ValueError(f"Invalid NUL byte in {name}.ovpn_config")
        rec["ovpn_config"] = ovpn_raw
        out[name] = rec
    return out


def migrate_legacy_l2tp_config(
    legacy_cfg: dict[str, Any],
    legacy_secrets: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    """Migrate a v1 /etc/l2tp-split-vpn configuration cleanly to v2 SplitRoute VPN schema."""
    migrated = copy.deepcopy(legacy_cfg)
    migrated["version"] = 2
    profiles = migrated.get("profiles") or {}
    routing = migrated.get("routing") or {}
    cross_metric = int(routing.get("cross_metric", 200))

    for name, prof in profiles.items():
        prof.setdefault("protocol", "l2tp")
        if "server_ip" in prof and "server" not in prof:
            prof["server"] = prof.pop("server_ip")
        opts = prof.setdefault("options", {})
        for key in ("ipsec_enabled", "ike", "esp"):
            if key in prof:
                opts.setdefault(key, prof.pop(key))

        # Preserve cross-route quick toggles dynamically if peers exist
        if "cross_routes" not in prof:
            c_list: list[dict[str, Any]] = []
            existing_peers = list(prof.get("cross_profiles") or [])
            # Also create disabled quick toggles for any legacy cross_target pointer
            legacy_target = prof.get("cross_target")
            if legacy_target and legacy_target in profiles and legacy_target not in existing_peers:
                c_list.append({
                    "id": f"x-{legacy_target}",
                    "enabled": False,
                    "label": f"Route to {legacy_target}",
                    "target_profile": legacy_target,
                    "subnets": [],
                    "metric": cross_metric,
                    "quick_toggle": True,
                })
            for peer in existing_peers:
                if peer in profiles and peer != name:
                    c_list.append({
                        "id": f"x-{peer}",
                        "enabled": True,
                        "label": f"Route to {peer}",
                        "target_profile": peer,
                        "subnets": [],
                        "metric": cross_metric,
                        "quick_toggle": True,
                    })
            prof["cross_routes"] = c_list

    validated_cfg = validate_config(migrated)
    validated_sec = validate_secrets(legacy_secrets, list(validated_cfg["profiles"].keys()))
    return validated_cfg, validated_sec


def atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    """Atomically write file contents with explicit permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def load_config(config_path: Path = CONFIG_FILE) -> dict[str, Any]:
    if not config_path.exists():
        return default_config()
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    return validate_config(raw)


def load_secrets(
    secrets_path: Path = SECRETS_FILE,
    profile_names: list[str] | None = None,
) -> dict[str, dict[str, str]]:
    names = profile_names or list(load_config().get("profiles", {}).keys())
    if not secrets_path.exists():
        return validate_secrets({}, names)
    raw = json.loads(secrets_path.read_text(encoding="utf-8"))
    return validate_secrets(raw, names)


def save_config(cfg: dict[str, Any], config_path: Path = CONFIG_FILE) -> dict[str, Any]:
    validated = validate_config(cfg)
    atomic_write_text(config_path, json.dumps(validated, indent=2) + "\n", mode=0o644)
    return validated


def save_secrets(
    secrets: dict[str, Any],
    profile_names: list[str],
    secrets_path: Path = SECRETS_FILE,
) -> dict[str, dict[str, str]]:
    validated = validate_secrets(secrets, profile_names)
    atomic_write_text(secrets_path, json.dumps(validated, indent=2) + "\n", mode=0o600)
    return validated


def build_export_bundle(
    cfg: dict[str, Any],
    secrets: dict[str, Any] | None = None,
    include_secrets: bool = False,
) -> dict[str, Any]:
    """Build a portable versioned JSON bundle from validated config and optional secrets."""
    validated_cfg = validate_config(cfg)
    exported_cfg = copy.deepcopy(validated_cfg)
    bundle: dict[str, Any] = {
        "format": "splitvpn-bundle",
        "version": 1,
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "includes_secrets": bool(include_secrets),
        "config": exported_cfg,
    }
    if include_secrets:
        names = list(exported_cfg["profiles"].keys())
        bundle["secrets"] = validate_secrets(secrets or {}, names)
    else:
        for prof in exported_cfg["profiles"].values():
            prof["credentials_configured"] = False
    return bundle


def parse_import_bundle(
    raw: Any,
) -> tuple[dict[str, Any], dict[str, dict[str, str]] | None, dict[str, Any]]:
    """Parse splitvpn-bundle, payload dict, or raw config.json into validated structures."""
    if not isinstance(raw, dict):
        raise ValueError("Import file must contain a JSON object")

    fmt = raw.get("format")
    if fmt == "splitvpn-bundle":
        ver = int(raw.get("version", 1))
        if ver != 1:
            raise ValueError(f"Unsupported splitvpn-bundle version: {ver}")
        raw_cfg = raw.get("config")
        raw_sec = raw.get("secrets") if isinstance(raw.get("secrets"), dict) else None
        source_fmt = "splitvpn-bundle"
    elif fmt is not None:
        raise ValueError(f"Unsupported bundle format: {fmt!r}")
    elif isinstance(raw.get("config"), dict):
        raw_cfg = raw["config"]
        raw_sec = raw.get("secrets") if isinstance(raw.get("secrets"), dict) else None
        source_fmt = "payload"
    elif isinstance(raw.get("profiles"), dict):
        raw_cfg = raw
        raw_sec = None
        source_fmt = "raw-config"
    else:
        raise ValueError("Invalid configuration JSON: missing 'config' or 'profiles'")

    validated_cfg = validate_config(raw_cfg)
    profile_names = list(validated_cfg["profiles"].keys())
    validated_sec = validate_secrets(raw_sec, profile_names) if raw_sec is not None else None
    meta = {
        "format": source_fmt,
        "includes_secrets": validated_sec is not None,
        "profiles": profile_names,
        "exported_at": str(raw.get("exported_at") or ""),
    }
    return validated_cfg, validated_sec, meta


def merge_configs_for_import(
    current_cfg: dict[str, Any],
    imported_cfg: dict[str, Any],
    current_secrets: dict[str, dict[str, str]] | None = None,
    imported_secrets: dict[str, dict[str, str]] | None = None,
    mode: str = "replace",
) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    """Combine current & imported config/secrets according to replace or merge mode."""
    norm_mode = (mode or "replace").strip().lower()
    if norm_mode not in ("replace", "merge"):
        raise ValueError(f"Invalid import mode: {mode!r} (expected 'replace' or 'merge')")

    imp_cfg = validate_config(copy.deepcopy(imported_cfg))
    if norm_mode == "replace":
        return imp_cfg, copy.deepcopy(imported_secrets or {})

    merged = copy.deepcopy(validate_config(current_cfg))
    existing_profiles = merged["profiles"]
    kept_names = [k for k in existing_profiles if k not in imp_cfg["profiles"]]

    used_ifaces: set[str] = {iface_for_profile(existing_profiles[k]) for k in kept_names}
    used_tables: set[int] = set()
    for r in merged.get("mangle_rules", []):
        if r.get("route_table_id") is not None:
            used_tables.add(int(r["route_table_id"]))
    for k in kept_names:
        p = existing_profiles[k]
        if p.get("nat_map"):
            used_tables.add(int(p["nat_map"]["table_id"]))
        for r in p.get("mangle_rules", []):
            if r.get("route_table_id") is not None:
                used_tables.add(int(r["route_table_id"]))

    next_unit = max((int(p["unit"]) for p in existing_profiles.values()), default=9) + 1
    for pname, raw_prof in imp_cfg["profiles"].items():
        cand = copy.deepcopy(raw_prof)
        if pname not in existing_profiles:
            while iface_for_profile(cand) in used_ifaces:
                cand["unit"] = next_unit
                next_unit += 1
            if cand.get("nat_map") and int(cand["nat_map"]["table_id"]) in (used_tables | RESERVED_TABLES):
                tid = int(cand["nat_map"]["table_id"])
                while tid in used_tables or tid in RESERVED_TABLES:
                    tid += 1
                cand["nat_map"]["table_id"] = tid
        used_ifaces.add(iface_for_profile(cand))
        if cand.get("nat_map"):
            used_tables.add(int(cand["nat_map"]["table_id"]))
        for r in cand.get("mangle_rules", []):
            if r.get("route_table_id") is not None:
                used_tables.add(int(r["route_table_id"]))
        existing_profiles[pname] = cand

    g_rules = {r["id"]: r for r in merged.get("mangle_rules", [])}
    for r in imp_cfg.get("mangle_rules", []):
        g_rules[r["id"]] = copy.deepcopy(r)
    merged["mangle_rules"] = list(g_rules.values())

    merged_cfg = validate_config(merged)
    merged_sec: dict[str, dict[str, str]] = copy.deepcopy(current_secrets or {})
    if imported_secrets:
        for pname, sec in imported_secrets.items():
            cur = merged_sec.setdefault(pname, {})
            for sk, sv in sec.items():
                if sv:
                    cur[sk] = sv
    return merged_cfg, merged_sec
