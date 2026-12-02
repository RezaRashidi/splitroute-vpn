"""Tray daemon event-file forwarding and process snapshot helpers."""

from __future__ import annotations

import json
from typing import Any

from ..logger import EVENTS_FILE
from .icons import _tray_pkg, send_desktop_notification


def build_status_snapshot(st: dict[str, Any]) -> str:
    return json.dumps({
        "active": st.get("active_count", 0),
        "tray": st.get("tray", {}),
        "profiles": {
            k: (p.get("connected"), p.get("local_ip"), p.get("last_error"), p.get("enabled"))
            for k, p in st.get("profiles", {}).items()
        },
        "cross": [
            (c.get("profile"), c.get("id"), c.get("enabled"), c.get("label"), c.get("metric"), tuple(c.get("subnets") or []))
            for c in st.get("quick_cross_routes", [])
        ],
        "proxy": st.get("proxy", {}).get("active"),
    }, sort_keys=True)


def poll_new_events(st: dict[str, Any], last_event_ts: float) -> float:
    if not st.get("tray", {}).get("show_notifications", True):
        return last_event_ts
    pkg = _tray_pkg()
    ev_file = getattr(pkg, "EVENTS_FILE", EVENTS_FILE)
    notify_fn = getattr(pkg, "send_desktop_notification", send_desktop_notification)
    if not ev_file.exists():
        return last_event_ts
    try:
        for line in ev_file.read_text(encoding="utf-8", errors="replace").splitlines()[-20:]:
            if not line.strip():
                continue
            ev = json.loads(line)
            ts = float(ev.get("ts", 0))
            if ts > last_event_ts:
                last_event_ts = ts
                notify_fn(ev.get("title", "SplitRoute VPN"), ev.get("body", ""))
    except Exception:
        pass
    return last_event_ts
