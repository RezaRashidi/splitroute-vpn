"""Live cross-route toggle helper."""

from __future__ import annotations

from typing import Any

from ..config import load_config, save_config
from ..logger import log_entry
from .cross_sync import sync_cross_muted_on_manual
from .env import is_profile_alive
from .routes_sync import sync_routes_locked
from .state import CTRL_LOCK_FILE, _eng, _lock, _rt_dir


def set_cross_route_enabled(profile_name: str, cross_id: str, enabled: bool) -> dict[str, Any]:
    """Toggle one customizable cross-route item inside a profile and sync live routes."""
    with _lock(_rt_dir() / CTRL_LOCK_FILE.name):
        cfg = getattr(_eng(), "load_config", load_config)()
        pname = profile_name.strip().lower()
        if pname not in cfg["profiles"]:
            raise ValueError(f"Unknown profile: {profile_name}")
        found = False
        alive_fn = getattr(_eng(), "is_profile_alive", is_profile_alive)
        for cr in cfg["profiles"][pname].get("cross_routes", []):
            if cr["id"] == cross_id:
                target = str(cr.get("target_profile") or "").strip().lower()
                target_alive = bool(target and target in cfg["profiles"] and alive_fn(target, cfg["profiles"][target])[0])
                sync_cross_muted_on_manual(pname, cross_id, bool(enabled), target_alive)
                cr["enabled"] = bool(enabled)
                found = True
                break
        if not found:
            raise ValueError(f"Cross-route {cross_id!r} not found in profile {pname!r}")
        saved = getattr(_eng(), "save_config", save_config)(cfg)
        sync_routes_locked(saved)
        log_entry("INFO", "cross", f"Set cross-route {cross_id}={enabled}", profile=pname)
        return saved["profiles"][pname]
