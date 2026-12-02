"""Debian/Ubuntu protocol dependency detection and on-demand apt installer."""

from __future__ import annotations

from .catalog import PROTOCOL_DEPS, check_all_deps, check_protocol_deps, detect_os_family
from .installer import install_protocol_deps

__all__ = [
    "PROTOCOL_DEPS",
    "check_all_deps",
    "check_protocol_deps",
    "detect_os_family",
    "install_protocol_deps",
]
