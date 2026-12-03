"""Event-driven network switch & unstable-connection watchdog facade."""

from __future__ import annotations

from ..config import load_config
from ..engine import (
    connect_target,
    detect_environment,
    disconnect_target,
    get_desired_profiles,
    is_profile_alive,
    reconcile_startup_state,
    sync_routes_locked,
    update_power_state,
)
from ..logger import emit_event
from .cycle import run_watchdog_once
from .daemon import _handle_sig, main
from .signatures import _proxy_signature, _uplink_signature
from .sleep_handlers import complete_wake_recovery, handle_sleep_event, handle_wake_event

__all__ = [
    "_handle_sig", "_proxy_signature", "_uplink_signature",
    "complete_wake_recovery", "connect_target", "detect_environment", "disconnect_target",
    "emit_event", "get_desired_profiles", "handle_sleep_event", "handle_wake_event",
    "is_profile_alive", "load_config", "main", "reconcile_startup_state",
    "run_watchdog_once", "sync_routes_locked", "update_power_state",
]
