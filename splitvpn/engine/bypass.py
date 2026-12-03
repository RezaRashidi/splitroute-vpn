"""Physical uplink server endpoint bypass route tracking & DNS resolution."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from ..config import atomic_write_text
from ..logger import run_logged
from ..net import UplinkRoute, plan_bypass_rules_and_routes
from ..providers import resolve_endpoint_ipv4
from .state import BYPASS_STATE_FILE, _load_json_dict, _rt_dir


def _bypass_file() -> Any:
    return _rt_dir() / BYPASS_STATE_FILE.name


def _save_bypass_state(data: dict[str, dict[str, Any]]) -> None:
    bf = _bypass_file()
    if not data:
        bf.unlink(missing_ok=True)
        return
    atomic_write_text(bf, json.dumps(data, indent=2) + "\n", mode=0o644)


def _ensure_bypass_for_prefixes(prefixes: list[str], uplink: UplinkRoute, bypass_pref: int) -> None:
    if not prefixes:
        return
    route_cmds, _ = plan_bypass_rules_and_routes(prefixes, uplink, bypass_pref)
    bypass = _load_json_dict(_bypass_file())
    for entry, cmd in zip(sorted(set(prefixes)), route_cmds):
        run_logged(cmd, check=True, category="route")
        bypass[entry] = {"gateway": uplink.gateway, "dev": uplink.dev, "src": uplink.src}
    _save_bypass_state(bypass)


def _cleanup_unused_bypass(keep_prefixes: set[str], uplink: UplinkRoute | None = None) -> None:
    bypass = _load_json_dict(_bypass_file())
    remaining: dict[str, dict[str, Any]] = {}
    for entry, meta in bypass.items():
        same_link = uplink is None or (meta.get("gateway"), meta.get("dev"), meta.get("src")) == (uplink.gateway, uplink.dev, uplink.src)
        if entry in keep_prefixes and same_link:
            remaining[entry] = meta
            continue
        prefix = entry if "/" in entry else f"{entry}/32"
        cmd = ["ip", "-4", "route", "del", prefix]
        if meta.get("gateway"):
            cmd.extend(["via", meta["gateway"]])
        if meta.get("dev"):
            cmd.extend(["dev", meta["dev"]])
        run_logged(cmd, check=False, category="route", log_success=False)
    _save_bypass_state(remaining)


def _resolve_profile_server_ip(prof: dict[str, Any], cached: dict[str, str] | None = None) -> str:
    srv = prof["server"]
    try:
        return str(ipaddress.IPv4Address(srv))
    except ValueError:
        if cached and srv in cached:
            return cached[srv]
        return resolve_endpoint_ipv4(srv)
