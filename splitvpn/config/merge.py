"""Replace and merge resolvers for configuration imports."""

from __future__ import annotations

import copy
from typing import Any

from .constants import RESERVED_TABLES, iface_for_profile
from .validator_main import validate_config


def merge_configs_for_import(
    current_cfg: dict[str, Any],
    imported_cfg: dict[str, Any],
    current_secrets: dict[str, dict[str, str]] | None = None,
    imported_secrets: dict[str, dict[str, str]] | None = None,
    mode: str = "replace",
) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    """Combine current & imported config/secrets according to replace or merge mode."""
    norm_mode = (mode or "replace").strip().lower()
    if norm_mode not in ("replace", "merge"):
        raise ValueError(f"Invalid import mode: {mode!r} (expected 'replace' or 'merge')")

    imp_cfg = validate_config(copy.deepcopy(imported_cfg))
    if norm_mode == "replace":
        return imp_cfg, copy.deepcopy(imported_secrets or {})

    merged = copy.deepcopy(validate_config(current_cfg))
    existing_profiles = merged["profiles"]
    kept_names = [k for k in existing_profiles if k not in imp_cfg["profiles"]]

    used_ifaces: set[str] = {iface_for_profile(existing_profiles[k]) for k in kept_names}
    used_tables: set[int] = {
        int(r["route_table_id"]) for r in merged.get("mangle_rules", []) if r.get("route_table_id") is not None
    }
    for k in kept_names:
        p = existing_profiles[k]
        if p.get("nat_map"):
            used_tables.add(int(p["nat_map"]["table_id"]))
        for r in p.get("mangle_rules", []):
            if r.get("route_table_id") is not None:
                used_tables.add(int(r["route_table_id"]))

    next_unit = max((int(p["unit"]) for p in existing_profiles.values()), default=9) + 1
    for pname, raw_prof in imp_cfg["profiles"].items():
        cand = copy.deepcopy(raw_prof)
        if pname not in existing_profiles:
            while iface_for_profile(cand) in used_ifaces:
                cand["unit"] = next_unit
                next_unit += 1
            if cand.get("nat_map") and int(cand["nat_map"]["table_id"]) in (used_tables | RESERVED_TABLES):
                tid = int(cand["nat_map"]["table_id"])
                while tid in used_tables or tid in RESERVED_TABLES:
                    tid += 1
                cand["nat_map"]["table_id"] = tid
        used_ifaces.add(iface_for_profile(cand))
        if cand.get("nat_map"):
            used_tables.add(int(cand["nat_map"]["table_id"]))
        for r in cand.get("mangle_rules", []):
            if r.get("route_table_id") is not None:
                used_tables.add(int(r["route_table_id"]))
        existing_profiles[pname] = cand

    g_rules = {r["id"]: r for r in merged.get("mangle_rules", [])}
    for r in imp_cfg.get("mangle_rules", []):
        g_rules[r["id"]] = copy.deepcopy(r)
    merged["mangle_rules"] = list(g_rules.values())

    merged_cfg = validate_config(merged)
    merged_sec: dict[str, dict[str, str]] = copy.deepcopy(current_secrets or {})
    if imported_secrets:
        for pname, sec in imported_secrets.items():
            cur = merged_sec.setdefault(pname, {})
            for sk, sv in sec.items():
                if sv:
                    cur[sk] = sv
    return merged_cfg, merged_sec
