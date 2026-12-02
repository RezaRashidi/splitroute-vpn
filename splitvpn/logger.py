"""Structured rotating command, error, and watchdog event logger with secret redaction."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOG_DIR = Path(os.environ.get("SPLITVPN_LOG_DIR", "/var/log/splitvpn"))
LOG_FILE = LOG_DIR / "splitvpn.log"
RUNTIME_DIR = Path(os.environ.get("SPLITVPN_RUNTIME_DIR", "/run/splitvpn"))
EVENTS_FILE = RUNTIME_DIR / "events.jsonl"
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_LOG_BACKUPS = 3

_SECRET_PATTERNS = [
    (re.compile(r'(--password|--psk|--private-key|password=|psk=)\s*(\S+)', re.IGNORECASE), r'\1 ***'),
    (re.compile(r'(PSK\s+")([^"]+)(")', re.IGNORECASE), r'\1***\3'),
    (re.compile(r'(PrivateKey\s*=\s*)(\S+)', re.IGNORECASE), r'\1***'),
    (re.compile(r'(PresharedKey\s*=\s*)(\S+)', re.IGNORECASE), r'\1***'),
]


def redact_text(text: str) -> str:
    """Scrub passwords, PSKs, and private keys before logging."""
    out = text
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def _rotate_if_needed(path: Path) -> None:
    try:
        if not path.exists() or path.stat().st_size < MAX_LOG_BYTES:
            return
        for idx in range(MAX_LOG_BACKUPS - 1, 0, -1):
            src = path.with_suffix(f".log.{idx}")
            dst = path.with_suffix(f".log.{idx + 1}")
            if src.exists():
                src.replace(dst)
        path.replace(path.with_suffix(".log.1"))
    except OSError:
        pass


def _fallback_user_log() -> Path:
    base = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))) / "splitvpn"
    return base / "splitvpn.log"


def _append_jsonl(path: Path, entry: dict[str, Any], mode: int = 0o644) -> None:
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    targets = [path]
    if path == LOG_FILE and os.geteuid() != 0:
        targets = [_fallback_user_log()]
    for target in targets:
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            _rotate_if_needed(target)
            with open(target, "a", encoding="utf-8") as handle:
                handle.write(line)
            if os.geteuid() == 0:
                os.chmod(target, mode)
            return
        except OSError:
            continue


def log_entry(
    level: str,
    category: str,
    message: str,
    *,
    profile: str | None = None,
    command: list[str] | None = None,
    returncode: int | None = None,
    duration_ms: int | None = None,
    stdout: str | None = None,
    stderr: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append a structured log record to the rotating JSONL log file."""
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

    _append_jsonl(LOG_FILE, record)
    return record


def emit_event(
    event_type: str,
    title: str,
    body: str,
    *,
    urgency: str = "normal",
    profile: str | None = None,
) -> dict[str, Any]:
    """Emit a live notification event watched by the tray icon and GNOME extension."""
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
        RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        if os.geteuid() == 0:
            os.chmod(RUNTIME_DIR, 0o755)
        # Keep events file compact (last 100 events)
        lines: list[str] = []
        if EVENTS_FILE.exists():
            lines = EVENTS_FILE.read_text(encoding="utf-8", errors="replace").splitlines()[-99:]
        lines.append(json.dumps(event, ensure_ascii=False))
        tmp = EVENTS_FILE.with_suffix(".tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        if os.geteuid() == 0:
            os.chmod(tmp, 0o644)
        tmp.replace(EVENTS_FILE)
    except OSError:
        pass
    return event


def run_logged(
    cmd: list[str],
    *,
    check: bool = True,
    timeout: int = 25,
    profile: str | None = None,
    category: str = "cmd",
    log_success: bool = True,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Execute a subprocess command and log command, exit code, duration, and errors."""
    t0 = time.monotonic()
    try:
        res = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        dur = int((time.monotonic() - t0) * 1000)
        log_entry(
            "ERROR",
            category,
            f"Command timed out after {timeout}s",
            profile=profile,
            command=cmd,
            returncode=124,
            duration_ms=dur,
            stderr=str(exc.stderr or ""),
        )
        raise
    except OSError as exc:
        dur = int((time.monotonic() - t0) * 1000)
        log_entry(
            "ERROR",
            category,
            f"OS execution error: {exc}",
            profile=profile,
            command=cmd,
            returncode=127,
            duration_ms=dur,
        )
        raise

    dur = int((time.monotonic() - t0) * 1000)
    if res.returncode != 0:
        level = "ERROR" if check else "WARN"
        if check or res.stderr.strip():
            log_entry(
                level,
                category,
                f"Command exited with code {res.returncode}",
                profile=profile,
                command=cmd,
                returncode=res.returncode,
                duration_ms=dur,
                stdout=res.stdout,
                stderr=res.stderr,
            )
        if check:
            raise subprocess.CalledProcessError(
                res.returncode, cmd, output=res.stdout, stderr=res.stderr
            )
    elif log_success:
        log_entry(
            "CMD",
            category,
            "ok",
            profile=profile,
            command=cmd,
            returncode=0,
            duration_ms=dur,
            stdout=res.stdout if len(res.stdout) < 400 else None,
        )
    return res


def read_logs(
    *,
    lines: int = 300,
    level_filter: str | None = None,
    category_filter: str | None = None,
    profile_filter: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    """Read merged system + user log records applying optional filters."""
    records: list[dict[str, Any]] = []
    candidates = [LOG_FILE]
    user_log = _fallback_user_log()
    if user_log != LOG_FILE and user_log.exists():
        candidates.append(user_log)

    for path in candidates:
        if not path.exists():
            continue
        try:
            raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw in raw_lines[-(lines * 3):]:
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError:
                rec = {"ts": "", "level": "INFO", "category": "raw", "profile": "system", "message": raw}
            records.append(rec)

    records.sort(key=lambda r: r.get("ts", ""))

    filtered: list[dict[str, Any]] = []
    search_low = (search or "").strip().lower()
    for rec in records:
        if level_filter and level_filter != "ALL":
            if level_filter == "ERRORS":
                if rec.get("level") not in ("ERROR", "WARN"):
                    continue
            elif rec.get("level") != level_filter:
                continue
        if category_filter and category_filter != "ALL" and rec.get("category") != category_filter:
            continue
        if profile_filter and profile_filter != "ALL" and rec.get("profile") != profile_filter:
            continue
        if search_low:
            haystack = json.dumps(rec, ensure_ascii=False).lower()
            if search_low not in haystack:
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
