"""Isolated OpenVPN provider facade."""

from __future__ import annotations

from .ovpn_ctrl import OVPN_HOOK_SCRIPT, _find_orphan_ovpn_pids, connect, disconnect
from .ovpn_parser import credentials_ready, parse_and_sanitize_ovpn, sync_system_configs

__all__ = [
    "OVPN_HOOK_SCRIPT",
    "_find_orphan_ovpn_pids",
    "connect",
    "credentials_ready",
    "disconnect",
    "parse_and_sanitize_ovpn",
    "sync_system_configs",
]
