"""Per-profile configurable tunnel subnet list validator and legacy sync."""

from __future__ import annotations

from typing import Any

from .validators_net import _validate_cidr

SUBNET_ROLES = {"primary", "extra"}


def rebuild_subnets_from_lists(prof: dict[str, Any]) -> None:
    """Rebuild structured `subnets` list from `primary_subnets` and `extra_subnets`."""
    prof["subnets"] = [
        *({"enabled": True, "cidr": c, "role": "primary", "metric": None} for c in (prof.get("primary_subnets") or [])),
        *({"enabled": True, "cidr": c, "role": "extra", "metric": None} for c in (prof.get("extra_subnets") or [])),
    ]


def _validate_subnet_entries(
    raw_prof: dict[str, Any],
    name: str,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    raw_items = raw_prof.get("subnets")
    entries: list[dict[str, Any]] = []
    if raw_items is not None:
        if not isinstance(raw_items, list):
            raise ValueError(f"{name}.subnets must be a list")
        for idx, item in enumerate(raw_items):
            if not isinstance(item, dict):
                raise ValueError(f"{name}.subnets[{idx}] must be an object")
            cidr = _validate_cidr(item.get("cidr", ""), f"{name}.subnets[{idx}].cidr")
            role = str(item.get("role") or "primary").strip().lower()
            if role not in SUBNET_ROLES:
                raise ValueError(f"{name}.subnets[{idx}].role must be primary or extra")
            raw_m = item.get("metric")
            metric = None if raw_m in (None, "") else int(raw_m)
            if metric is not None and not (1 <= metric <= 65535):
                raise ValueError(f"{name}.subnets[{idx}].metric out of range: {metric}")
            entries.append({"enabled": bool(item.get("enabled", True)), "cidr": cidr, "role": role, "metric": metric})
    else:
        for c in raw_prof.get("primary_subnets") or []:
            if str(c).strip():
                entries.append({"enabled": True, "cidr": _validate_cidr(c, f"{name}.primary_subnets"), "role": "primary", "metric": None})
        for c in raw_prof.get("extra_subnets") or []:
            if str(c).strip():
                entries.append({"enabled": True, "cidr": _validate_cidr(c, f"{name}.extra_subnets"), "role": "extra", "metric": None})

    primary = [e["cidr"] for e in entries if e["enabled"] and e["role"] == "primary"]
    extra = [e["cidr"] for e in entries if e["enabled"] and e["role"] == "extra"]
    return entries, primary, extra
