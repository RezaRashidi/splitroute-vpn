"""Route table flush and iptables chain synchronization helpers."""

from __future__ import annotations

from typing import Any

from ..logger import run_logged
from ..net import MANGLE_CHAINS, NAT_CHAINS
from .firewall import _ensure_chain, _teardown_chain


def _flush_managed_tables(cfg: dict[str, Any], all_mangles: list[dict[str, Any]]) -> None:
    tables: set[int] = {int(p["nat_map"]["table_id"]) for p in cfg["profiles"].values() if p.get("nat_map")}
    for p in cfg["profiles"].values():
        for cr in p.get("custom_routes", []):
            if str(cr.get("table", "main")) != "main":
                tables.add(int(cr["table"]))
    for mr in all_mangles:
        if mr.get("route_table_id"):
            tables.add(int(mr["route_table_id"]))
    for tid in tables:
        run_logged(["ip", "-4", "route", "flush", "table", str(tid)], check=False, log_success=False)


def _sync_iptables_chains(cfg: dict[str, Any], active_ifaces: dict[str, tuple[str, str]], enabled_mangles: list[dict[str, Any]]) -> None:
    m_hooks, n_hooks = set(), set()
    if active_ifaces:
        m_hooks.add("POSTROUTING")
        n_hooks.add("POSTROUTING")
        if any(cfg["profiles"][n].get("nat_map") and cfg["profiles"][n]["nat_map"].get("enabled", True) for n in active_ifaces):
            m_hooks.add("OUTPUT")
            n_hooks.add("OUTPUT")
    for mr in enabled_mangles:
        (m_hooks if mr["table"] == "mangle" else n_hooks).add(mr["chain"])
    for hook, chain in MANGLE_CHAINS.items():
        _ensure_chain("mangle", chain, hook) if hook in m_hooks else _teardown_chain("mangle", chain, hook)
    for hook, chain in NAT_CHAINS.items():
        _ensure_chain("nat", chain, hook) if hook in n_hooks else _teardown_chain("nat", chain, hook)
