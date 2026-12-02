"""Iptables chain lifecycle and zero-gap ip rule reconciliation."""

from __future__ import annotations

import subprocess
from typing import Any

from ..logger import run_logged
from ..net import parse_managed_rules
from .state import _load_tracked_prefs, _save_tracked_prefs


def _ipt_probe(args: list[str]) -> int:
    return subprocess.run(["iptables", *args], capture_output=True, text=True, check=False).returncode


def _ensure_chain(table: str, chain: str, parent_hook: str) -> None:
    if _ipt_probe(["-t", table, "-L", chain]) != 0:
        run_logged(["iptables", "-t", table, "-N", chain], check=True, category="iptables")
    run_logged(["iptables", "-t", table, "-F", chain], check=True, category="iptables", log_success=False)
    if _ipt_probe(["-t", table, "-C", parent_hook, "-j", chain]) != 0:
        run_logged(["iptables", "-t", table, "-I", parent_hook, "1", "-j", chain], check=True, category="iptables")


def _teardown_chain(table: str, chain: str, parent_hook: str) -> None:
    for _ in range(16):
        if _ipt_probe(["-t", table, "-C", parent_hook, "-j", chain]) != 0:
            break
        if run_logged(["iptables", "-t", table, "-D", parent_hook, "-j", chain], check=False, category="iptables").returncode != 0:
            break
    if _ipt_probe(["-t", table, "-L", chain]) == 0:
        run_logged(["iptables", "-t", table, "-F", chain], check=False, log_success=False)
        run_logged(["iptables", "-t", table, "-X", chain], check=False, log_success=False)


def _normalize_existing_rule(tokens: list[str]) -> tuple[int, str, str, str] | None:
    if len(tokens) < 4 or tokens[0] != "pref":
        return None
    try:
        pref = int(tokens[1])
    except ValueError:
        return None
    rest = tokens[2:]
    if "lookup" not in rest:
        return None
    table = rest[rest.index("lookup") + 1]
    if "to" in rest:
        raw_val = rest[rest.index("to") + 1]
        return (pref, "to", f"{raw_val}/32" if "/" not in raw_val else raw_val, table)
    if "fwmark" in rest:
        return (pref, "fwmark", rest[rest.index("fwmark") + 1].lower(), table)
    return None


def _reconcile_ip_rules(desired: set[tuple[int, str, str, str]], routing: dict[str, Any]) -> None:
    """Add new policy rules before deleting stale ones (zero routing gap)."""
    tracked = _load_tracked_prefs(routing) | {r[0] for r in desired}
    _save_tracked_prefs(tracked)

    res = run_logged(["ip", "-4", "rule", "show"], check=False, log_success=False)
    existing_raw = parse_managed_rules(res.stdout, tracked) if res.returncode == 0 else []
    existing_norm = [(_normalize_existing_rule(toks), toks) for toks in existing_raw]
    present = {norm for norm, _t in existing_norm if norm is not None}

    for pref, kind, val, table in sorted(desired):
        if (pref, kind, val, table) not in present:
            run_logged(["ip", "-4", "rule", "add", "pref", str(pref), kind, val, "lookup", table], check=False, category="route")

    seen_keep: set[tuple[int, str, str, str]] = set()
    for norm, toks in existing_norm:
        if norm is not None and norm in desired and norm not in seen_keep:
            seen_keep.add(norm)
            continue
        run_logged(["ip", "-4", "rule", "del", *toks], check=False, category="route", log_success=False)
