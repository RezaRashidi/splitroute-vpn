"""Netfilter mangle/NAT rule compiler."""

from __future__ import annotations

from typing import Any

from .types import MANGLE_CHAINS, NAT_CHAINS


def build_mangle_rule_iptables_cmd(rule: dict[str, Any], iface: str | None = None) -> list[str]:
    """Compile one validated mangle/NAT rule dict into an `iptables` argument list."""
    table = rule["table"]
    chain = MANGLE_CHAINS[rule["chain"]] if table == "mangle" else NAT_CHAINS[rule["chain"]]
    cmd = ["iptables", "-t", table, "-A", chain]

    if iface and rule["chain"] in ("POSTROUTING", "FORWARD") and rule["action"] in ("MASQUERADE", "SNAT", "TCPMSS"):
        cmd.extend(["-o", iface])
    elif iface and rule["chain"] == "PREROUTING":
        cmd.extend(["-i", iface])

    if rule["protocol"] != "all":
        cmd.extend(["-p", rule["protocol"]])
    if rule["src_cidr"]:
        cmd.extend(["-s", rule["src_cidr"]])
    if rule["dst_cidr"]:
        cmd.extend(["-d", rule["dst_cidr"]])
    if rule["dport"]:
        flag = ("-m", "multiport", "--dports") if "," in rule["dport"] else ("--dport",)
        cmd.extend([*flag, rule["dport"]])

    action, value = rule["action"], rule["value"]
    if action == "MARK":
        cmd.extend(["-j", "MARK", "--set-mark", value])
    elif action == "NETMAP":
        cmd.extend(["-j", "NETMAP", "--to", value])
    elif action == "MASQUERADE":
        cmd.extend(["-j", "MASQUERADE"])
    elif action == "SNAT":
        cmd.extend(["-j", "SNAT", "--to-source", value])
    elif action == "TCPMSS":
        if rule["protocol"] != "tcp":
            cmd.extend(["-p", "tcp"])
        cmd.extend(["--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS"])
        cmd.extend(["--clamp-mss-to-pmtu"] if value == "clamp" else ["--set-mss", value])
    elif action == "TTL":
        cmd.extend(["-j", "TTL", "--ttl-set", value])
    elif action == "DSCP":
        cmd.extend(["-j", "DSCP", "--set-dscp", value])
    else:
        raise ValueError(f"Unsupported rule action: {action}")
    return cmd
