"""Log reading, filtering, and human-readable formatting."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .paths import LOG_FILE, _fallback_user_log, _pkg


def read_logs(
    *,
    lines: int = 300,
    level_filter: str | None = None,
    category_filter: str | None = None,
    profile_filter: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    """Read merged system + user log records applying optional filters."""
    pkg = _pkg()
    log_file: Path = getattr(pkg, "LOG_FILE", LOG_FILE)
    fallback_fn = getattr(pkg, "_fallback_user_log", _fallback_user_log)
    user_log = fallback_fn()
    candidates = [log_file] + ([user_log] if user_log != log_file and user_log.exists() else [])

    records: list[dict[str, Any]] = []
    for path in candidates:
        if not path.exists():
            continue
        try:
            raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw in raw_lines[-(lines * 3):]:
            text = raw.strip()
            if not text:
                continue
            try:
                rec = json.loads(text)
            except json.JSONDecodeError:
                rec = {"ts": "", "level": "INFO", "category": "raw", "profile": "system", "message": text}
            records.append(rec)

    records.sort(key=lambda r: r.get("ts", ""))
    search_low = (search or "").strip().lower()
    filtered: list[dict[str, Any]] = []
    for rec in records:
        if level_filter and level_filter != "ALL":
            if level_filter == "ERRORS" and rec.get("level") not in ("ERROR", "WARN"):
                continue
            if level_filter != "ERRORS" and rec.get("level") != level_filter:
                continue
        if category_filter and category_filter != "ALL" and rec.get("category") != category_filter:
            continue
        if profile_filter and profile_filter != "ALL" and rec.get("profile") != profile_filter:
            continue
        if search_low and search_low not in json.dumps(rec, ensure_ascii=False).lower():
            continue
        filtered.append(rec)
    return filtered[-lines:]


def format_log_record(rec: dict[str, Any]) -> str:
    """Render one JSONL log record as a readable single/multi-line string."""
    ts = rec.get("ts", "")
    lvl = rec.get("level", "INFO")
    prof = rec.get("profile", "system")
    cat = rec.get("category", "app")
    msg = rec.get("message", "")
    parts = [f"{ts} [{lvl:5s}] [{prof}/{cat}] {msg}"]
    if rec.get("command"):
        rc = rec.get("returncode")
        dur = rec.get("duration_ms")
        meta = f" (rc={rc}, {dur}ms)" if rc is not None else ""
        parts.append(f"  $ {rec['command']}{meta}")
    if rec.get("stderr"):
        parts.append(f"  stderr: {rec['stderr']}")
    return "\n".join(parts)
