"""Portable export bundle builder and multi-format import parser."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

from .validator_main import validate_config
from .validators_secrets import validate_secrets


def build_export_bundle(
    cfg: dict[str, Any],
    secrets: dict[str, Any] | None = None,
    include_secrets: bool = False,
) -> dict[str, Any]:
    """Build a portable versioned JSON bundle from validated config and optional secrets."""
    validated_cfg = validate_config(cfg)
    exported_cfg = copy.deepcopy(validated_cfg)
    bundle: dict[str, Any] = {
        "format": "splitvpn-bundle",
        "version": 1,
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "includes_secrets": bool(include_secrets),
        "config": exported_cfg,
    }
    if include_secrets:
        names = list(exported_cfg["profiles"].keys())
        bundle["secrets"] = validate_secrets(secrets or {}, names)
    else:
        for prof in exported_cfg["profiles"].values():
            prof["credentials_configured"] = False
    return bundle


def parse_import_bundle(
    raw: Any,
) -> tuple[dict[str, Any], dict[str, dict[str, str]] | None, dict[str, Any]]:
    """Parse splitvpn-bundle, payload dict, or raw config.json into validated structures."""
    if not isinstance(raw, dict):
        raise ValueError("Import file must contain a JSON object")

    fmt = raw.get("format")
    if fmt == "splitvpn-bundle":
        ver = int(raw.get("version", 1))
        if ver != 1:
            raise ValueError(f"Unsupported splitvpn-bundle version: {ver}")
        raw_cfg = raw.get("config")
        raw_sec = raw.get("secrets") if isinstance(raw.get("secrets"), dict) else None
        source_fmt = "splitvpn-bundle"
    elif fmt is not None:
        raise ValueError(f"Unsupported bundle format: {fmt!r}")
    elif isinstance(raw.get("config"), dict):
        raw_cfg = raw["config"]
        raw_sec = raw.get("secrets") if isinstance(raw.get("secrets"), dict) else None
        source_fmt = "payload"
    elif isinstance(raw.get("profiles"), dict):
        raw_cfg = raw
        raw_sec = None
        source_fmt = "raw-config"
    else:
        raise ValueError("Invalid configuration JSON: missing 'config' or 'profiles'")

    validated_cfg = validate_config(raw_cfg)
    profile_names = list(validated_cfg["profiles"].keys())
    validated_sec = validate_secrets(raw_sec, profile_names) if raw_sec is not None else None
    meta = {
        "format": source_fmt,
        "includes_secrets": validated_sec is not None,
        "profiles": profile_names,
        "exported_at": str(raw.get("exported_at") or ""),
    }
    return validated_cfg, validated_sec, meta
