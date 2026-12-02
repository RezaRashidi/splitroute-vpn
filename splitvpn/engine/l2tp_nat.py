"""Plain-L2TP source-port randomization NAT lifecycle helpers."""

from __future__ import annotations

import shutil
from typing import Any

from ..logger import log_entry, run_logged
from ..net import NAT_POST_CHAIN, UplinkRoute, build_l2tp_sport_nat_cmd, is_plain_l2tp_random_sport
from .bypass import _resolve_profile_server_ip
from .firewall import _ipt_probe


def _ensure_nat_post_chain_linked() -> None:
    """Ensure SPLITVPN_NAT_POST exists and hooks POSTROUTING without flushing existing rules."""
    if _ipt_probe(["-t", "nat", "-L", NAT_POST_CHAIN]) != 0:
        run_logged(["iptables", "-t", "nat", "-N", NAT_POST_CHAIN], check=True, category="iptables")
    if _ipt_probe(["-t", "nat", "-C", "POSTROUTING", "-j", NAT_POST_CHAIN]) != 0:
        run_logged(["iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", NAT_POST_CHAIN], check=True, category="iptables")


def _ensure_rule_for_profile(name: str, server_ip: str, uplink_dev: str, *, flush_conntrack: bool = False) -> None:
    check_cmd = build_l2tp_sport_nat_cmd(name, server_ip, uplink_dev, action="-C")
    if _ipt_probe(check_cmd[1:]) != 0:
        add_cmd = build_l2tp_sport_nat_cmd(name, server_ip, uplink_dev, action="-A")
        run_logged(add_cmd, check=True, profile=name, category="iptables")
    if flush_conntrack and shutil.which("conntrack"):
        run_logged(
            ["conntrack", "-D", "-p", "udp", "--dport", "1701", "-d", server_ip],
            check=False,
            profile=name,
            category="iptables",
            log_success=False,
        )


def prepare_connect_l2tp_nat(
    cfg: dict[str, Any],
    names: list[str],
    uplink: UplinkRoute,
    resolved_map: dict[str, str],
) -> None:
    """Install L2TP source-port randomization rules before xl2tpd initiates SCCRQ."""
    targets = [n for n in names if n in cfg["profiles"] and is_plain_l2tp_random_sport(cfg["profiles"][n])]
    if not targets:
        return
    _ensure_nat_post_chain_linked()
    for name in targets:
        prof = cfg["profiles"][name]
        try:
            server_ip = _resolve_profile_server_ip(prof, resolved_map)
            resolved_map[prof["server"]] = server_ip
            _ensure_rule_for_profile(name, server_ip, uplink.dev, flush_conntrack=True)
        except Exception as exc:
            log_entry("WARN", "iptables", f"Failed L2TP source-port NAT setup: {exc}", profile=name)


def apply_active_l2tp_sport_nat(
    cfg: dict[str, Any],
    active_ifaces: dict[str, tuple[str, str]],
    uplink: UplinkRoute | None,
    resolved_endpoints: dict[str, str] | None = None,
) -> None:
    """Preserve L2TP source-port randomization rules inside rebuilt SPLITVPN_NAT_POST."""
    if not uplink:
        return
    for name in active_ifaces:
        prof = cfg["profiles"][name]
        if not is_plain_l2tp_random_sport(prof):
            continue
        try:
            server_ip = _resolve_profile_server_ip(prof, resolved_endpoints)
            _ensure_rule_for_profile(name, server_ip, uplink.dev, flush_conntrack=False)
        except Exception as exc:
            log_entry("WARN", "iptables", f"Failed L2TP source-port NAT sync: {exc}", profile=name)
