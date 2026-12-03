"""Default global routing, watchdog, tray, and example config builders."""

from __future__ import annotations

from typing import Any

from .default_profiles import default_profiles


def default_config() -> dict[str, Any]:
    """Return clean public example configuration using RFC 5737 documentation IPs."""
    return {
        "version": 2,
        "routing": {
            "primary_metric": 100, "cross_metric": 200, "mtu": 1400, "mru": 1400,
            "clamp_mss": True, "bypass_proxy_servers": True, "auto_proxy_priority": True,
            "bypass_rule_pref": 8890, "nat_rule_pref": 8900, "subnet_rule_pref": 8910,
            "bypass_extra_cidrs": [], "subnet_guard_enabled": True, "subnet_guard_block_overlap": True,
        },
        "watchdog": {
            "enabled": True, "autoconnect_on_boot": False, "reconnect_on_switch": True,
            "reconnect_on_drop": True, "sleep_monitor": True, "disconnect_on_sleep": True,
            "reconnect_on_wake": True, "check_interval_sec": 10, "max_retries": 5, "notify_events": True,
        },
        "tray": {
            "enabled": True, "autostart": True, "left_click_action": "open_gui",
            "left_click_profile": "", "middle_click_action": "toggle_all", "show_notifications": True,
        },
        "profiles": default_profiles(),
        "mangle_rules": [],
    }
