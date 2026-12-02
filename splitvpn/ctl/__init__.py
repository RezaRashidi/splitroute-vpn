"""Polkit-authorized control and admin helper facade."""

from __future__ import annotations

from .admin_ctl import main_admin
from .runtime_ctl import _valid_target, main_ctl

__all__ = ["_valid_target", "main_admin", "main_ctl"]
