"""Automatic target-profile lifecycle synchronization for cross-routes."""

from __future__ import annotations

import os
from typing import Any

from ..config import save_config
from ..logger import log_entry
from .runtime_state import _record_runtime_state, get_muted_cross_routes


def _persist_cross_cfg(cfg: dict[str, Any], eng: Any) -> None:
    save_fn = getattr(eng, "save_config", save_config)
    try:
        save_fn(cfg)
    except PermissionError as exc:
        if os.geteuid() == 0:
            raise
        log_entry("WARN", "cross", f"Skipped persisting auto cross-route change: {exc}")


def sync_cross_muted_on_manual(profile_name: str, cross_id: str, enabled: bool, target_alive: bool) -> None:
    """Remember manual OFF overrides for offline targets until the target reconnects."""
    muted = get_muted_cross_routes()
    key = f"{profile_name}:{cross_id}"
    if not enabled and not target_alive:
        if key not in muted:
            muted.add(key)
            _record_runtime_state(muted_cross=sorted(muted))
    elif key in muted:
        muted.discard(key)
        _record_runtime_state(muted_cross=sorted(muted))


def sync_cross_muted_from_config_diff(old_cfg: dict[str, Any], new_cfg: dict[str, Any], active_names: set[str]) -> None:
    """Update muted_cross when an explicit config save toggles an offline target's cross-route."""
    muted = get_muted_cross_routes()
    changed = False
    for pname, prof in new_cfg.get("profiles", {}).items():
        old_crs = {c["id"]: c for c in old_cfg.get("profiles", {}).get(pname, {}).get("cross_routes", []) if "id" in c}
        for cr in prof.get("cross_routes", []):
            target = str(cr.get("target_profile") or "").strip().lower()
            if not target or target in active_names or target not in new_cfg["profiles"]:
                continue
            key = f"{pname}:{cr['id']}"
            old_cr = old_crs.get(cr["id"])
            if not cr.get("enabled", False) and old_cr and old_cr.get("enabled", False):
                if key not in muted:
                    muted.add(key)
                    changed = True
            elif cr.get("enabled", False) and key in muted:
                muted.discard(key)
                changed = True
    if changed:
        _record_runtime_state(muted_cross=sorted(muted))


def reconcile_target_cross_routes(cfg: dict[str, Any], active_ifaces: dict[str, tuple[str, str]], eng: Any) -> bool:
    """Auto-disable cross-routes whose target VPN is active and auto-enable when offline."""
    muted = get_muted_cross_routes()
    muted_changed, cfg_changed = False, False
    for pname, prof in cfg.get("profiles", {}).items():
        if not prof.get("enabled", True):
            continue
        for cr in prof.get("cross_routes", []):
            target = str(cr.get("target_profile") or "").strip().lower()
            if not target or target not in cfg["profiles"] or not cfg["profiles"][target].get("enabled", True):
                continue
            key = f"{pname}:{cr['id']}"
            if target in active_ifaces:
                if key in muted:
                    muted.discard(key)
                    muted_changed = True
                if cr.get("enabled", False):
                    cr["enabled"] = False
                    cfg_changed = True
                    log_entry("INFO", "cross", f"Auto-disabled cross-route {cr['id']} ({target} active)", profile=pname)
            elif key not in muted and not cr.get("enabled", False):
                cr["enabled"] = True
                cfg_changed = True
                log_entry("INFO", "cross", f"Auto-enabled cross-route {cr['id']} ({target} down)", profile=pname)
    if muted_changed:
        _record_runtime_state(muted_cross=sorted(muted))
    if cfg_changed:
        _persist_cross_cfg(cfg, eng)
    return cfg_changed
