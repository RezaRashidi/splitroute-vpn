"""Global routing, watchdog, and tray configuration section validators."""

from __future__ import annotations

from typing import Any

from .constants import TRAY_CLICK_ACTIONS
from .validators_net import _validate_cidr


def validate_routing_section(routing: Any) -> dict[str, Any]:
    if not isinstance(routing, dict):
        raise ValueError("routing must be an object")
    primary_metric = int(routing.get("primary_metric", 100))
    cross_metric = int(routing.get("cross_metric", 200))
    mtu, mru = int(routing.get("mtu", 1400)), int(routing.get("mru", 1400))
    bypass_pref = int(routing.get("bypass_rule_pref", 8890))
    nat_pref = int(routing.get("nat_rule_pref", 8900))
    subnet_pref = int(routing.get("subnet_rule_pref", 8910))
    if not (1 <= primary_metric < cross_metric <= 65535):
        raise ValueError("Metrics must satisfy 1 <= primary_metric < cross_metric <= 65535")
    if not (576 <= mtu <= 1500 and 576 <= mru <= 1500):
        raise ValueError("MTU and MRU must be between 576 and 1500")
    for p_name, p_val in (("bypass_rule_pref", bypass_pref), ("nat_rule_pref", nat_pref), ("subnet_rule_pref", subnet_pref)):
        if not (221 <= p_val <= 32700):
            raise ValueError(f"{p_name} must be between 221 and 32700")
    if len({bypass_pref, nat_pref, subnet_pref}) != 3:
        raise ValueError("bypass_rule_pref, nat_rule_pref, and subnet_rule_pref must be distinct")
    extra_cidrs = [_validate_cidr(item, "routing.bypass_extra_cidrs") for item in (routing.get("bypass_extra_cidrs") or []) if str(item).strip()]
    return {
        "primary_metric": primary_metric, "cross_metric": cross_metric, "mtu": mtu, "mru": mru,
        "clamp_mss": bool(routing.get("clamp_mss", True)),
        "bypass_proxy_servers": bool(routing.get("bypass_proxy_servers", routing.get("bypass_clash_servers", True))),
        "auto_proxy_priority": bool(routing.get("auto_proxy_priority", True)),
        "bypass_rule_pref": bypass_pref, "nat_rule_pref": nat_pref, "subnet_rule_pref": subnet_pref,
        "bypass_extra_cidrs": extra_cidrs,
        "subnet_guard_enabled": bool(routing.get("subnet_guard_enabled", True)),
        "subnet_guard_block_overlap": bool(routing.get("subnet_guard_block_overlap", True)),
    }


def validate_watchdog_section(wd: Any) -> dict[str, Any]:
    if not isinstance(wd, dict):
        raise ValueError("watchdog must be an object")
    interval, retries = int(wd.get("check_interval_sec", 10)), int(wd.get("max_retries", 5))
    if not (3 <= interval <= 300):
        raise ValueError("watchdog.check_interval_sec must be between 3 and 300")
    if not (1 <= retries <= 50):
        raise ValueError("watchdog.max_retries must be between 1 and 50")
    return {
        "enabled": bool(wd.get("enabled", True)),
        "autoconnect_on_boot": bool(wd.get("autoconnect_on_boot", False)),
        "reconnect_on_switch": bool(wd.get("reconnect_on_switch", True)),
        "reconnect_on_drop": bool(wd.get("reconnect_on_drop", True)),
        "sleep_monitor": bool(wd.get("sleep_monitor", True)),
        "disconnect_on_sleep": bool(wd.get("disconnect_on_sleep", True)),
        "reconnect_on_wake": bool(wd.get("reconnect_on_wake", True)),
        "check_interval_sec": interval,
        "max_retries": retries,
        "notify_events": bool(wd.get("notify_events", True)),
    }


def validate_tray_section(tray: Any, profile_names_set: set[str]) -> dict[str, Any]:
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
    return {
        "enabled": bool(tray.get("enabled", True)),
        "autostart": bool(tray.get("autostart", True)),
        "left_click_action": left_act,
        "left_click_profile": left_prof,
        "middle_click_action": mid_act,
        "show_notifications": bool(tray.get("show_notifications", True)),
    }
