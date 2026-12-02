"""Atomic persistence and loading for SplitRoute VPN config & secrets."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from .constants import CONFIG_FILE, SECRETS_FILE
from .defaults import default_config
from .validator_main import validate_config
from .validators_secrets import validate_secrets


def _cfg_pkg() -> Any:
    return sys.modules.get("splitvpn.config")


def atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    """Atomically write file contents with explicit permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    path = config_path or getattr(_cfg_pkg(), "CONFIG_FILE", CONFIG_FILE)
    if not path.exists():
        return default_config()
    raw = json.loads(path.read_text(encoding="utf-8"))
    return validate_config(raw)


def load_secrets(
    secrets_path: Path | None = None,
    profile_names: list[str] | None = None,
) -> dict[str, dict[str, str]]:
    path = secrets_path or getattr(_cfg_pkg(), "SECRETS_FILE", SECRETS_FILE)
    names = profile_names or list(load_config().get("profiles", {}).keys())
    if not path.exists():
        return validate_secrets({}, names)
    raw = json.loads(path.read_text(encoding="utf-8"))
    return validate_secrets(raw, names)


def save_config(cfg: dict[str, Any], config_path: Path | None = None) -> dict[str, Any]:
    path = config_path or getattr(_cfg_pkg(), "CONFIG_FILE", CONFIG_FILE)
    validated = validate_config(cfg)
    atomic_write_text(path, json.dumps(validated, indent=2) + "\n", mode=0o644)
    return validated


def save_secrets(
    secrets: dict[str, Any],
    profile_names: list[str],
    secrets_path: Path | None = None,
) -> dict[str, dict[str, str]]:
    path = secrets_path or getattr(_cfg_pkg(), "SECRETS_FILE", SECRETS_FILE)
    validated = validate_secrets(secrets, profile_names)
    atomic_write_text(path, json.dumps(validated, indent=2) + "\n", mode=0o600)
    return validated
