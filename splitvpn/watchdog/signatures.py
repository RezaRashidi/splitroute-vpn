"""Network uplink and proxy overlay signature helpers."""

from __future__ import annotations

from typing import Any


def _uplink_signature(env: dict[str, Any]) -> tuple[str | None, str | None, str | None, tuple[str, ...]]:
    up = env.get("uplink")
    lans = tuple(sorted(lan.cidr for lan in env.get("local_lans", [])))
    return (up.dev, up.gateway, up.src, lans) if up else (None, None, None, lans)


def _proxy_signature(env: dict[str, Any]) -> tuple[tuple[str, ...], int | None]:
    p = env.get("proxy", {})
    return (tuple(p.get("interfaces", [])), p.get("min_rule_pref"))
