"""Structured rotating command, error, and watchdog event logger."""

from __future__ import annotations

from .paths import (
    EVENTS_FILE,
    LOG_DIR,
    LOG_FILE,
    MAX_LOG_BACKUPS,
    MAX_LOG_BYTES,
    RUNTIME_DIR,
    _append_jsonl,
    _fallback_user_log,
    _rotate_if_needed,
    redact_text,
)
from .reader import format_log_record, read_logs
from .runner import run_logged
from .writer import emit_event, log_entry

__all__ = [
    "EVENTS_FILE",
    "LOG_DIR",
    "LOG_FILE",
    "MAX_LOG_BACKUPS",
    "MAX_LOG_BYTES",
    "RUNTIME_DIR",
    "_append_jsonl",
    "_fallback_user_log",
    "_rotate_if_needed",
    "emit_event",
    "format_log_record",
    "log_entry",
    "read_logs",
    "redact_text",
    "run_logged",
]
