"""Log paths, rotation helpers, and secret redaction."""

from __future__ import annotations

import json
import os
import re
import sys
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


def _pkg() -> Any:
    return sys.modules.get("splitvpn.logger")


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
    pkg = _pkg()
    default_log = getattr(pkg, "LOG_FILE", LOG_FILE)
    fallback_fn = getattr(pkg, "_fallback_user_log", _fallback_user_log)
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    targets = [path]
    if path == default_log and os.geteuid() != 0:
        targets = [fallback_fn()]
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
