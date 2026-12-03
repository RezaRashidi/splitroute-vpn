"""Structured JSONL log and runtime event writers."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from typing import Any

from .paths import LOG_FILE, RUNTIME_DIR, EVENTS_FILE, _append_jsonl, _pkg, redact_text

_LOG_HOOKS: list[Any] = []


def register_log_hook(fn: Any) -> None:
    if fn not in _LOG_HOOKS:
        _LOG_HOOKS.append(fn)


def log_entry(
    level: str, category: str, message: str, *, profile: str | None = None,
    command: list[str] | None = None, returncode: int | None = None, duration_ms: int | None = None,
    stdout: str | None = None, stderr: str | None = None, extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append a structured log record to the rotating JSONL log file."""
    pkg = _pkg()
    log_file = getattr(pkg, "LOG_FILE", LOG_FILE)
    record: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "level": level.upper(),
        "category": category,
        "profile": profile or "system",
        "message": redact_text(message),
    }
    if command is not None:
        record["command"] = redact_text(" ".join(command))
    if returncode is not None:
        record["returncode"] = returncode
    if duration_ms is not None:
        record["duration_ms"] = duration_ms
    if stdout:
        record["stdout"] = redact_text(stdout.strip()[:2000])
    if stderr:
        record["stderr"] = redact_text(stderr.strip()[:2000])
    if extra:
        record["extra"] = extra

    _append_jsonl(log_file, record)
    for hook in list(_LOG_HOOKS):
        try:
            hook(record)
        except Exception:
            pass
    return record


def emit_event(event_type: str, title: str, body: str, *, urgency: str = "normal", profile: str | None = None) -> dict[str, Any]:
    """Emit a live notification event watched by the tray icon and GNOME extension."""
    pkg = _pkg()
    rt_dir = getattr(pkg, "RUNTIME_DIR", RUNTIME_DIR)
    ev_file = getattr(pkg, "EVENTS_FILE", EVENTS_FILE)
    event = {
        "ts": time.time(),
        "iso": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "type": event_type,
        "urgency": urgency,
        "profile": profile or "system",
        "title": title,
        "body": redact_text(body),
    }
    log_entry("WARN" if urgency == "critical" else "INFO", "event", f"{title}: {body}", profile=profile)
    try:
        rt_dir.mkdir(parents=True, exist_ok=True)
        if os.geteuid() == 0:
            os.chmod(rt_dir, 0o755)
        lines: list[str] = []
        if ev_file.exists():
            lines = ev_file.read_text(encoding="utf-8", errors="replace").splitlines()[-99:]
        lines.append(json.dumps(event, ensure_ascii=False))
        tmp = ev_file.with_suffix(".tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        if os.geteuid() == 0:
            os.chmod(tmp, 0o644)
        tmp.replace(ev_file)
    except OSError:
        pass
    return event
