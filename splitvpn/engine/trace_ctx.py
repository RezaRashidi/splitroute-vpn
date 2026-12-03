"""Thread-local active stage context & logger hook capturing per-step commands/logs."""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any

from ..config import atomic_write_text
from ..logger import register_log_hook
from .state import RUNTIME_STATE_FILE, _load_json_dict, _rt_dir, _touch_state_stamp

_CTX = threading.local()


def set_trace_stage(targets: list[str] | tuple[str, ...], step_id: str) -> None:
    clean = tuple(dict.fromkeys(str(t) for t in targets if t))
    _CTX.stage = (clean, step_id) if clean else None


def clear_trace_stage() -> None:
    _CTX.stage = None


def append_step_item(st: dict[str, Any], item: dict[str, Any], *, max_items: int = 10) -> None:
    logs = st.setdefault("logs", [])
    key = (item.get("level"), item.get("cmd"), item.get("msg"), item.get("out"))
    if logs and (logs[-1].get("level"), logs[-1].get("cmd"), logs[-1].get("msg"), logs[-1].get("out")) == key:
        return
    logs.append(item)
    if len(logs) > max_items:
        del logs[:-max_items]


def record_step_detail(st: dict[str, Any], status: str, detail: str) -> None:
    if detail and (status in ("retry", "failed") or (status == "ok" and not st.get("logs"))):
        lvl = "ERROR" if status == "failed" else ("WARN" if status == "retry" else "INFO")
        append_step_item(st, {"ts": time.strftime("%H:%M:%S"), "level": lvl, "msg": detail})
    if status == "failed":
        st["error"] = detail or st.get("error")


def make_log_item(rec: dict[str, Any]) -> dict[str, Any]:
    out = (rec.get("stderr") or rec.get("stdout") or "").strip()[:400]
    item: dict[str, Any] = {"ts": str(rec.get("ts", ""))[11:19] or time.strftime("%H:%M:%S"), "level": str(rec.get("level", "INFO")), "msg": str(rec.get("message", ""))}
    for src, dst in (("command", "cmd"), ("returncode", "rc"), ("duration_ms", "ms")):
        if rec.get(src) is not None:
            item[dst] = str(rec[src]) if src == "command" else rec[src]
    if out:
        item["out"] = out
    return item


def mutate_traces(fn: Any) -> None:
    if os.geteuid() != 0 or getattr(_CTX, "busy", False):
        return
    _CTX.busy = True
    try:
        rt_file = _rt_dir() / RUNTIME_STATE_FILE.name
        state = _load_json_dict(rt_file)
        if fn(state.setdefault("traces", {})) is False:
            return
        state["updated_at"] = time.time()
        atomic_write_text(rt_file, json.dumps(state, indent=2) + "\n", mode=0o644)
        _touch_state_stamp()
    finally:
        _CTX.busy = False


def push_step_logs(targets: tuple[str, ...], step_id: str, item: dict[str, Any]) -> None:
    if not targets:
        return
    def _apply(traces: dict[str, Any]) -> bool:
        changed = False
        for name in targets:
            for st in (traces.get(name) or {}).get("steps", []):
                if st["id"] == step_id:
                    append_step_item(st, item)
                    if item.get("level") == "ERROR" and not st.get("error"):
                        st["error"] = item.get("out") or item.get("msg")
                    changed = True
                    break
        return changed
    mutate_traces(_apply)


def on_log_record(rec: dict[str, Any]) -> None:
    stage = getattr(_CTX, "stage", None)
    if not stage or rec.get("category") == "event":
        return
    targets, step_id = stage
    r_prof = rec.get("profile", "system")
    matched = (r_prof,) if r_prof in targets else (targets if r_prof == "system" else ())
    if matched:
        push_step_logs(matched, step_id, make_log_item(rec))


register_log_hook(on_log_record)
