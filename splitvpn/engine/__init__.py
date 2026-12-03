"""Core orchestration engine public facade."""

from __future__ import annotations

from ..config import CONFIG_DIR, CONFIG_FILE, RUNTIME_DIR, SECRETS_FILE, load_config, load_secrets, save_config, save_secrets
from ..providers import l2tp, openvpn, pptp
from .bundles import export_config_bundle, import_config_bundle
from .config_apply import apply_full_config
from .cross import set_cross_route_enabled
from .disconnect import disconnect_target, toggle_target
from .env import detect_environment, is_profile_alive
from .lifecycle import connect_target
from .power_state import get_power_state, update_power_state
from .reconcile import reconcile_startup_state
from .routes_sync import sync_routes_locked
from .runtime_state import _update_desired_profiles, get_desired_profiles
from .state import CTRL_LOCK_FILE, ROUTES_LOCK_FILE
from .status import get_status
from .verify import verify_routing

__all__ = [
    "CONFIG_DIR", "CONFIG_FILE", "CTRL_LOCK_FILE", "ROUTES_LOCK_FILE",
    "RUNTIME_DIR", "SECRETS_FILE", "_update_desired_profiles",
    "apply_full_config", "connect_target", "detect_environment", "disconnect_target",
    "export_config_bundle", "get_desired_profiles", "get_power_state", "get_status",
    "import_config_bundle", "is_profile_alive", "l2tp", "load_config", "load_secrets",
    "openvpn", "pptp", "reconcile_startup_state", "save_config", "save_secrets",
    "set_cross_route_enabled", "sync_routes_locked", "toggle_target", "update_power_state", "verify_routing",
]
