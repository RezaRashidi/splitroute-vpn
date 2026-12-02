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
)
from ..logger import emit_event
from .cycle import run_watchdog_once
from .daemon import _handle_sig, main
from .signatures import _proxy_signature, _uplink_signature

__all__ = [
    "_handle_sig", "_proxy_signature", "_uplink_signature",
    "connect_target", "detect_environment", "disconnect_target",
    "emit_event", "get_desired_profiles", "is_profile_alive",
    "load_config", "main", "reconcile_startup_state",
    "run_watchdog_once", "sync_routes_locked",
]
