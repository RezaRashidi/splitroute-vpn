"""Plain-L2TP outbound UDP source-port randomization netfilter builder."""

from __future__ import annotations

from typing import Any

from .types import NAT_POST_CHAIN

L2TP_NAT_PORT_RANGE = "41000-60999"


def is_plain_l2tp_random_sport(prof: dict[str, Any]) -> bool:
    """Return True when profile is an enabled plain-L2TP tunnel requesting sport randomization."""
    if not prof.get("enabled", True) or prof.get("protocol") != "l2tp":
        return False
    opts = prof.get("options") or {}
    return (not bool(opts.get("ipsec_enabled", True))) and bool(opts.get("randomize_source_port", False))


def build_l2tp_sport_nat_cmd(
    profile_name: str,
    server_ip: str,
    uplink_dev: str,
    *,
    action: str = "-A",
) -> list[str]:
    """Build iptables nat POSTROUTING rule mapping UDP 1701->1701 to an ephemeral high source port."""
    return [
        "iptables",
        "-t",
        "nat",
        action,
        NAT_POST_CHAIN,
        "-o",
        uplink_dev,
        "-p",
        "udp",
        "-d",
        f"{server_ip}/32",
        "--sport",
        "1701",
        "--dport",
        "1701",
        "-m",
        "comment",
        "--comment",
        f"splitvpn:l2tp-sport:{profile_name}",
        "-j",
        "MASQUERADE",
        "--to-ports",
        L2TP_NAT_PORT_RANGE,
        "--random",
    ]
