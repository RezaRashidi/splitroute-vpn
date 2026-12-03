"""Low-power zero-fork idle health checks and mtime-cached config loading for watchdog."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import CONFIG_FILE, DESIRED_STATE_FILE, load_config
from ..engine import get_desired_profiles, is_profile_alive
from ..engine.state import _rt_dir
from .signatures import _clock_offset

_CFG_CACHE: tuple[tuple[int, int] | None, dict[str, Any] | None] = (None, None)


def _file_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def cached_load_config() -> dict[str, Any]:
    global _CFG_CACHE
    sig = _file_sig(CONFIG_FILE)
    if sig is not None and _CFG_CACHE[0] == sig and _CFG_CACHE[1] is not None:
        return _CFG_CACHE[1]
    cfg = load_config()
    _CFG_CACHE = (sig, cfg)
    return cfg


def _state_files_sig() -> tuple[tuple[int, int] | None, tuple[int, int] | None]:
    return (_file_sig(CONFIG_FILE), _file_sig(_rt_dir() / DESIRED_STATE_FILE.name))


def mark_full_cycle(state: dict[str, Any], now: float) -> None:
    state["last_full_sweep"] = now
    state["last_files_sig"] = _state_files_sig()


def can_skip_idle_cycle(state: dict[str, Any], now: float, *, sweep_sec: float = 60.0) -> bool:
    """Return True when no kernel/file/clock/tunnel state changed so we skip spawning `ip` subprocesses."""
    if state.get("uplink_sig") is None or state.get("pending_wake") or state.get("sleeping"):
        return False
    if any(v > 0 for v in (state.get("retries") or {}).values()):
        return False
    if (now - float(state.get("last_full_sweep", 0.0))) >= sweep_sec:
        return False
    cur_off, prev_off = _clock_offset(), state.get("last_clock_offset")
    if prev_off is not None and cur_off is not None and (cur_off - prev_off) >= 5.0:
        return False
    if _state_files_sig() != state.get("last_files_sig"):
        return False
    cfg = cached_load_config()
    if not cfg.get("watchdog", {}).get("enabled", True):
        return True
    for name in get_desired_profiles():
        prof = cfg["profiles"].get(name)
        if prof and prof.get("enabled", True):
            alive, lip, _ = is_profile_alive(name, prof)
            if not alive or lip is None:
                return False
    return True
