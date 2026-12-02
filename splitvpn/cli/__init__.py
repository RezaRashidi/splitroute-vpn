"""Command-line interface (`splitvpn`) public package facade."""

from __future__ import annotations

import subprocess

from ..engine import (
    apply_full_config,
    connect_target,
    disconnect_target,
    export_config_bundle,
    get_status,
    import_config_bundle,
    set_cross_route_enabled,
    toggle_target,
    verify_routing,
)
from .dispatch import main
from .helpers import ADMIN_BIN, CTL_BIN, _print_status_human

__all__ = [
    "ADMIN_BIN", "CTL_BIN", "_print_status_human", "apply_full_config",
    "connect_target", "disconnect_target", "export_config_bundle",
    "get_status", "import_config_bundle", "main",
    "set_cross_route_enabled", "subprocess", "toggle_target", "verify_routing",
]
