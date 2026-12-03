"""Persistent system sleep/wake state telemetry inside runtime-state.json."""

from __future__ import annotations

import json
import os
import time
from typing import Any

from ..config import atomic_write_text
from .state import RUNTIME_STATE_FILE, _load_json_dict, _rt_dir, _touch_state_stamp

_DEFAULT_SLEEP: dict[str, Any] = {
    "phase": "awake",
    "sleeping": False,
    "last_sleep_at": None,
    "last_wake_at": None,
    "sleep_duration_sec": None,
    "pre_sleep_uplink": None,
    "wake_uplink": None,
    "wake_network": None,
    "pre_sleep_desired": [],
    "note": "",
}


def uplink_snapshot(env: dict[str, Any]) -> dict[str, Any] | None:
    up = env.get("uplink")
    lans = sorted(lan.cidr for lan in env.get("local_lans", []))
    return {"dev": up.dev, "gateway": up.gateway, "src": up.src, "lans": lans} if up else None


def get_power_state() -> dict[str, Any]:
    raw = _load_json_dict(_rt_dir() / RUNTIME_STATE_FILE.name).get("sleep")
    merged = dict(_DEFAULT_SLEEP)
    if isinstance(raw, dict):
        merged.update(raw)
    return merged


def update_power_state(**fields: Any) -> dict[str, Any]:
    merged = get_power_state()
    merged.update(fields)
    merged["updated_at"] = time.time()
    if os.geteuid() != 0:
        return merged
    rt_file = _rt_dir() / RUNTIME_STATE_FILE.name
    state = _load_json_dict(rt_file)
    state["sleep"] = merged
    state["updated_at"] = time.time()
    atomic_write_text(rt_file, json.dumps(state, indent=2) + "\n", mode=0o644)
    _touch_state_stamp()
    return merged
