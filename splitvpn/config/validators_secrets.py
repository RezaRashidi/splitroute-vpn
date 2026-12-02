"""Secrets dictionary validation for all protocols."""

from __future__ import annotations

from typing import Any


def validate_secrets(secrets: dict[str, Any], profile_names: list[str]) -> dict[str, dict[str, str]]:
    """Validate multi-protocol secret entries."""
    if not isinstance(secrets, dict):
        raise ValueError("Secrets must be a JSON object")
    out: dict[str, dict[str, str]] = {}
    for name in profile_names:
        entry = secrets.get(name) or {}
        if not isinstance(entry, dict):
            raise ValueError(f"Secrets entry for {name} must be an object")
        rec: dict[str, str] = {}
        for key in ("username", "password", "psk", "wg_private_key", "wg_preshared_key"):
            val = str(entry.get(key, ""))
            if any(ch in val for ch in ("\n", "\r", "\x00")):
                raise ValueError(f"Invalid control character in {name}.{key}")
            rec[key] = val.strip() if key in ("username", "wg_private_key", "wg_preshared_key") else val
        ovpn_raw = str(entry.get("ovpn_config", ""))
        if "\x00" in ovpn_raw:
            raise ValueError(f"Invalid NUL byte in {name}.ovpn_config")
        rec["ovpn_config"] = ovpn_raw
        out[name] = rec
    return out
