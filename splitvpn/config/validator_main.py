"""Top-level configuration validator."""

from __future__ import annotations

import copy
from typing import Any

from .validator_sections import validate_routing_section, validate_tray_section, validate_watchdog_section
from .validators_mangle import _validate_mangle_rule
from .validators_profile import validate_profile


def validate_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize full v2 configuration."""
    if not isinstance(cfg, dict):
        raise ValueError("Configuration must be a JSON object")
    out = copy.deepcopy(cfg)
    out["version"] = 2
    out["routing"] = validate_routing_section(out.get("routing") or {})
    out["watchdog"] = validate_watchdog_section(out.get("watchdog") or {})
    profiles = out.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError("profiles must be a non-empty object")
    profile_names_set = {str(k).strip().lower() for k in profiles.keys()}
    out["tray"] = validate_tray_section(out.get("tray") or {}, profile_names_set)

    used_ifaces: set[str] = set()
    used_tables: set[int] = set()
    normalized: dict[str, Any] = {}
    for raw_name, raw_prof in profiles.items():
        name, norm = validate_profile(
            raw_name, raw_prof, profile_names_set, out["routing"]["cross_metric"], used_ifaces, used_tables
        )
        normalized[name] = norm

    raw_mangles = out.get("mangle_rules") or []
    if not isinstance(raw_mangles, list):
        raise ValueError("mangle_rules must be a list")
    global_mangles: list[dict[str, Any]] = []
    for idx, rule in enumerate(raw_mangles):
        vr = _validate_mangle_rule(rule, idx, set(normalized.keys()), default_profile="global")
        if vr["profile"] != "global" and vr["profile"] in normalized:
            normalized[vr["profile"]]["mangle_rules"].append(vr)
        else:
            vr["profile"] = "global"
            global_mangles.append(vr)
    out["profiles"], out["mangle_rules"] = normalized, global_mangles
    return out
