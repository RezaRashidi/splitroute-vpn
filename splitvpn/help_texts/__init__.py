"""Plain-language field help popovers and scenario guides facade."""

from __future__ import annotations

from .guide import SETTINGS_GUIDE_SECTIONS
from .mangle_io import MANGLE_IO_HELP
from .profiles_core import PROFILES_CORE_HELP
from .proto_l2tp_wg import PROTO_L2TP_WG_HELP
from .proto_ovpn_pptp import PROTO_OVPN_PPTP_HELP
from .routes_nat import ROUTES_NAT_HELP
from .routing import ROUTING_HELP
from .watchdog_tray import WATCHDOG_TRAY_HELP

FIELD_HELP: dict[str, tuple[str, str, str]] = {
    **ROUTING_HELP,
    **WATCHDOG_TRAY_HELP,
    **PROFILES_CORE_HELP,
    **PROTO_L2TP_WG_HELP,
    **PROTO_OVPN_PPTP_HELP,
    **ROUTES_NAT_HELP,
    **MANGLE_IO_HELP,
}

__all__ = ["FIELD_HELP", "SETTINGS_GUIDE_SECTIONS"]
