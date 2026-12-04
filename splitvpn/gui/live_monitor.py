"""Background file monitor syncing live GUI status & cross-route switches."""

from __future__ import annotations

from typing import Any
from gi.repository import Gio, GLib

from ..config import CONFIG_FILE, STATE_STAMP_FILE
from ..engine import get_status
from .constants import _gui_pkg


def _core_snapshot(st: dict[str, Any]) -> tuple[Any, ...]:
    profs = tuple(
        (k, p.get("connected"), p.get("local_ip"), p.get("last_error"), p.get("enabled"), p.get("nat_active"), len(p.get("subnet_conflicts") or []))
        for k, p in st.get("profiles", {}).items()
    )
    cross = tuple((c.get("profile"), c.get("id"), c.get("enabled")) for c in st.get("quick_cross_routes", []))
    sl = st.get("sleep") or {}
    return (st.get("active_count"), profs, cross, st.get("proxy", {}).get("active"), (st.get("uplink") or {}).get("src"), sl.get("phase"), sl.get("note"))


def attach_live_status_monitor(win: Any) -> None:
    win._state_monitors, win._live_debounce_id, win._live_tick_id = [], None, None
    win._last_core_snap = _core_snapshot(getattr(win, "status", {}))

    def _has_active_trace() -> bool:
        return any((pst.get("trace") or {}).get("state") in ("running", "retry") for pst in getattr(win, "status", {}).get("profiles", {}).values())

    def _refresh_now() -> None:
        if getattr(win, "_pipeline_popover_open", False):
            win._pipeline_refresh_deferred = True
            return
        win.status = getattr(_gui_pkg(), "get_status", get_status)()
        snap = _core_snapshot(win.status)
        if snap == getattr(win, "_last_core_snap", None) and hasattr(win, "update_pipeline_only"):
            win.update_pipeline_only()
            return
        win._last_core_snap = snap
        win.rebuild_control_tab()

    def _on_live_tick() -> bool:
        try:
            _refresh_now()
            if _has_active_trace():
                return GLib.SOURCE_CONTINUE
        except Exception:
            pass
        win._live_tick_id = None
        return GLib.SOURCE_REMOVE

    def _apply_live_refresh() -> bool:
        win._live_debounce_id = None
        try:
            _refresh_now()
            if _has_active_trace() and win._live_tick_id is None:
                win._live_tick_id = GLib.timeout_add(650, _on_live_tick)
        except Exception:
            pass
        return GLib.SOURCE_REMOVE

    def _on_fs_changed(_mon: Any, *_args: Any) -> None:
        if win._live_debounce_id is not None:
            GLib.source_remove(win._live_debounce_id)
        win._live_debounce_id = GLib.timeout_add(80, _apply_live_refresh)

    if _has_active_trace():
        win._live_tick_id = GLib.timeout_add(650, _on_live_tick)

    for path in (STATE_STAMP_FILE, CONFIG_FILE):
        try:
            mon = Gio.File.new_for_path(str(path)).monitor_file(Gio.FileMonitorFlags.NONE, None)
            mon.connect("changed", _on_fs_changed)
            win._state_monitors.append(mon)
        except Exception:
            pass


def detach_live_status_monitor(win: Any) -> None:
    for attr in ("_live_debounce_id", "_live_tick_id"):
        if (sid := getattr(win, attr, None)) is not None:
            GLib.source_remove(sid)
            setattr(win, attr, None)
    for mon in getattr(win, "_state_monitors", []):
        mon.cancel()
    win._state_monitors = []
