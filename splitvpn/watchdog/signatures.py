"""Network uplink and proxy overlay signature helpers."""

from __future__ import annotations

import time
from typing import Any


def _uplink_signature(env: dict[str, Any]) -> tuple[str | None, str | None, str | None, tuple[str, ...]]:
    up = env.get("uplink")
    lans = tuple(sorted(lan.cidr for lan in env.get("local_lans", [])))
    return (up.dev, up.gateway, up.src, lans) if up else (None, None, None, lans)


def _proxy_signature(env: dict[str, Any]) -> tuple[tuple[str, ...], int | None]:
    p = env.get("proxy", {})
    return (tuple(p.get("interfaces", [])), p.get("min_rule_pref"))


def _clock_offset() -> float | None:
    clk = getattr(time, "CLOCK_BOOTTIME", None)
    return (time.clock_gettime(clk) - time.monotonic()) if clk is not None else None


def format_sleep_duration(seconds: float | None) -> str:
    sec = max(0, int(round(seconds or 0)))
    if sec < 60:
        return f"{sec}s"
    mins, rem = divmod(sec, 60)
    return f"{mins}m {rem}s" if mins < 60 else f"{mins // 60}h {mins % 60}m"
