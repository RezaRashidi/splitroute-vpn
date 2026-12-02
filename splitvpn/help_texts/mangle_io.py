"""Mangle rule and configuration import/export field help definitions."""

from __future__ import annotations

MANGLE_IO_HELP: dict[str, tuple[str, str, str]] = {
    "mr_enabled": (
        "Netfilter Rule Enabled",
        "Enables or disables this custom `iptables` rule without removing it.",
        "Tip: Applied automatically on connect and cleaned up safely on disconnect.",
    ),
    "mr_action": (
        "Netfilter Target Action",
        "`MARK` tags packets for policy routing; `NETMAP` rewrites 1:1 prefixes; `TCPMSS` fixes MTU stalls; `TTL`/`DSCP` adjust header flags; `MASQUERADE`/`SNAT` change source IP.",
        "Scenario: Use `MARK` + `Policy Route Table ID` to send traffic for port `443` or a specific subnet out of a chosen VPN.",
    ),
    "mr_chain": (
        "Netfilter Hook Chain",
        "`OUTPUT` matches traffic leaving this machine; `POSTROUTING` runs just before packets exit an interface (SNAT/MASQUERADE/TCPMSS); `PREROUTING` matches incoming traffic.",
        "Rule: NAT `MASQUERADE`/`SNAT` require `POSTROUTING`; local packet tagging uses `OUTPUT`.",
    ),
    "mr_protocol": (
        "Layer-4 Protocol",
        "Limits this rule to `all`, `tcp`, `udp`, or `icmp` packets.",
        "Rule: Destination Port filtering below requires choosing `tcp` or `udp`.",
    ),
    "mr_src_cidr": (
        "Source CIDR (optional)",
        "Only match packets originating from this IPv4 address or subnet (leave blank for any source).",
        "Example: Leave blank for traffic generated locally, or enter Docker bridge CIDR to steer containers.",
    ),
    "mr_dst_cidr": (
        "Destination CIDR (optional)",
        "Only match packets heading toward this destination IPv4 CIDR.",
        "Example: `10.55.0.0/24` or `198.51.100.25/32`.",
    ),
    "mr_dport": (
        "Destination Ports (tcp/udp)",
        "Comma-separated ports or colon ranges (e.g. `443` or `8000:8100,9090`). Requires TCP or UDP protocol.",
        "Scenario: Steer only database port `5432` or HTTPS `443` without affecting other traffic to the same IP.",
    ),
    "mr_value": (
        "Action Target Value",
        "Meaning depends on Action: hex mark (`0x120`) for MARK, target CIDR for NETMAP, source IP for SNAT, `clamp` or MSS number (`1360`) for TCPMSS.",
        "Example: For `MARK`, enter `0x120`; for `TCPMSS`, enter `clamp`; for `TTL`, enter `64`.",
    ),
    "mr_route_table_id": (
        "Policy Route Table ID (for MARK)",
        "If non-zero with a `MARK` rule, automatically creates a matching `ip rule fwmark -> table` entry for this tunnel.",
        "Scenario: Set fwmark `0x120` + Table `1120` + Policy Route CIDR `10.55.0.0/24` to route specific ports/hosts cleanly through this tunnel.",
    ),
    "mr_route_cidr": (
        "Policy Route CIDR (with Table ID)",
        "CIDR installed inside the specified Policy Route Table pointing out through the profile's VPN interface.",
        "Note: Required when routing marked packets on a specific profile.",
    ),
    "mr_comment": (
        "Rule Comment",
        "Short human-readable description shown on the rule header.",
        "Example: `Route prod DB via DC Primary`.",
    ),
    "config_export": (
        "Backup / Export Configuration",
        "Saves profiles, cross-routes, NAT maps, mangle rules, settings, and (by default) passwords, PSKs & private keys into a `splitvpn-bundle` JSON file (`0600`).",
        "Turn 'Include Passwords & Private Keys' OFF only when exporting a safe template to share with teammates.",
    ),
    "config_import": (
        "Import Configuration",
        "Loads a `splitvpn-bundle` JSON file or plain `config.json` (including `config.example.json`) with full schema validation.",
        "Merge mode adds/updates imported profiles while preserving your existing tunnels and global settings. Replace mode restores the entire file. Existing `/etc/splitvpn/config.json.bak` and `secrets.json.bak` backups are saved automatically before applying.",
    ),
}
