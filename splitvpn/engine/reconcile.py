"""Crash-safe startup tunnel adoption and stale PID cleanup."""

from __future__ import annotations

import os
from typing import Any

from ..config import load_config
from ..logger import log_entry
from .env import is_profile_alive
from .runtime_state import _update_desired_profiles, get_desired_profiles
from .state import _eng, _pid_running, _rt_dir


def _cleanup_stale_pids() -> None:
    rt = _rt_dir()
    if os.geteuid() != 0 or not rt.exists():
        return
    for pid_path in rt.glob("ovpn-*.pid"):
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
        except (ValueError, OSError):
            pid = -1
        if not _pid_running(pid):
            pid_path.unlink(missing_ok=True)


def reconcile_startup_state(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Adopt already-running tunnels into desired state, clean zombie PIDs, and sync routes."""
    eng = _eng()
    cfg = cfg or getattr(eng, "load_config", load_config)()
    alive_fn = getattr(eng, "is_profile_alive", is_profile_alive)
    get_des_fn = getattr(eng, "get_desired_profiles", get_desired_profiles)
    upd_des_fn = getattr(eng, "_update_desired_profiles", _update_desired_profiles)
    sync_fn = getattr(eng, "sync_routes_locked")

    _cleanup_stale_pids()
    live_up = [n for n, p in cfg["profiles"].items() if p.get("enabled", True) and alive_fn(n, p)[0]]
    if live_up:
        newly_adopted = [n for n in live_up if n not in set(get_des_fn())]
        if newly_adopted:
            upd_des_fn(add=newly_adopted)
            log_entry("INFO", "engine", f"Adopted already-active tunnel(s): {', '.join(newly_adopted)}")
    return {"adopted": live_up, "sync": sync_fn(cfg)}
