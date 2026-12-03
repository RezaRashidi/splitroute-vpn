"""Desired-profile and runtime-state persistence helpers."""

from __future__ import annotations

import json
import os
import time
from typing import Any

from ..config import DESIRED_STATE_FILE, atomic_write_text
from .state import RUNTIME_STATE_FILE, _eng, _load_json_dict, _rt_dir


def get_desired_profiles() -> list[str]:
    items = _load_json_dict(_rt_dir() / DESIRED_STATE_FILE.name).get("profiles", [])
    return [str(x) for x in items] if isinstance(items, list) else []


def _update_desired_profiles(add: list[str] | None = None, remove: list[str] | None = None) -> None:
    if os.geteuid() != 0:
        return
    rt = _rt_dir()
    cur = set(getattr(_eng(), "get_desired_profiles", get_desired_profiles)())
    if add:
        cur.update(add)
    if remove:
        cur.difference_update(remove)
    rt.mkdir(parents=True, exist_ok=True)
    atomic_write_text(rt / DESIRED_STATE_FILE.name, json.dumps({"profiles": sorted(cur), "updated_at": time.time()}) + "\n", mode=0o644)


def get_muted_cross_routes() -> set[str]:
    items = _load_json_dict(_rt_dir() / RUNTIME_STATE_FILE.name).get("muted_cross", [])
    return {str(x) for x in items} if isinstance(items, list) else set()


def _record_runtime_state(
    *,
    errors: dict[str, str | None] | None = None,
    conflicts: dict[str, list[dict[str, str]]] | None = None,
    muted_cross: list[str] | None = None,
) -> None:
    if os.geteuid() != 0:
        return
    rt_file = _rt_dir() / RUNTIME_STATE_FILE.name
    state = _load_json_dict(rt_file)
    if errors is not None:
        err_map = state.setdefault("errors", {})
        for k, v in errors.items():
            if v:
                err_map[k] = v
            else:
                err_map.pop(k, None)
    if conflicts is not None:
        state["conflicts"] = conflicts
    if muted_cross is not None:
        state["muted_cross"] = sorted(set(muted_cross))
    state["updated_at"] = time.time()
    atomic_write_text(rt_file, json.dumps(state, indent=2) + "\n", mode=0o644)
