"""Custom routes and 1:1 NAT Map field help definitions."""

from __future__ import annotations

ROUTES_NAT_HELP: dict[str, tuple[str, str, str]] = {
    "sub_enabled": (
        "Tunnel Subnet Active",
        "Controls whether this IPv4 subnet or host route is installed while the tunnel is connected.",
        "Tip: Disable temporarily to pause routing one CIDR without removing it from your profile.",
    ),
    "sub_cidr": (
        "Tunnel Subnet CIDR",
        "Remote IPv4 network prefix (`x.x.x.x/prefix`) or host (`x.x.x.x/32`) routed through this VPN.",
        "Example: `10.10.0.0/24` or single server `203.0.113.50/32`. Never enter `0.0.0.0/0`.",
    ),
    "sub_role": (
        "Tunnel Subnet Role",
        "`Primary` routes directly over this tunnel and is included when another profile's cross-route targets it. `Extra` routes only on this direct tunnel.",
        "Tip: Use `Primary` for main site LANs and `Extra` for management/jump host CIDRs.",
    ),
    "sub_metric": (
        "Subnet Metric Override",
        "Optional kernel metric (`1`–`65535`) for this specific subnet; leave blank to use Global Primary Route Metric.",
        "Tip: Lower numbers have higher routing priority when multiple tunnels carry overlapping ranges.",
    ),
    "rt_enabled": (
        "Custom Route Enabled",
        "Controls whether this static kernel route rule is applied when the tunnel connects.",
        "Tip: Disable temporarily instead of deleting if testing routing changes.",
    ),
    "rt_cidr": (
        "Custom Route CIDR",
        "Destination IPv4 network prefix (`x.x.x.x/prefix`) pushed over this tunnel.",
        "Example: `10.99.0.0/24` or single host `10.99.1.50/32`.",
    ),
    "rt_metric": (
        "Custom Route Metric",
        "Route preference weight (`1`–`65535`). Lower number wins over overlapping wider or higher-metric routes.",
        "Tip: Use `< 100` to beat Primary Metric or `> 200` for lowest-priority fallback.",
    ),
    "rt_table": (
        "Routing Table (`main` or ID)",
        "Kernel routing table where this route is installed (`main` for normal routes, or a numeric policy table ID).",
        "Scenario: Use numeric table ID only when paired with a `MARK` rule in `Mangle & Netfilter Rules`.",
    ),
    "rt_via": (
        "Next Hop IP (optional)",
        "Optional gateway IPv4 inside the tunnel (`via x.x.x.x`). Usually blank on point-to-point `ppp`/`wg`/`ovpn` devices.",
        "Tip: Only fill if a multi-access bridged remote gateway explicitly requires a next-hop IP.",
    ),
    "nat_enabled": (
        "Enable 1:1 NAT Map",
        "Remaps a safe unused local CIDR (From) onto a colliding remote CIDR (To) transparently via Netfilter `NETMAP` + policy routing.",
        "Scenario: Remote office uses `192.168.1.0/24` AND your local Wi-Fi also uses `192.168.1.0/24`. Enable NAT Map so `172.30.1.50` reaches remote `192.168.1.50` safely!",
    ),
    "nat_from": (
        "Remote Tunnel CIDR (From / Alias)",
        "The unused virtual CIDR you will type locally (e.g. `172.30.1.0/24`) to reach the remote colliding network.",
        "Rule: Pick an unused private CIDR with the exact same `/mask` size as `To CIDR`.",
    ),
    "nat_to": (
        "Local Alias CIDR (To / Actual Remote)",
        "The real remote subnet behind the VPN (e.g. `192.168.1.0/24`) that overlaps your local LAN.",
        "Rule: Must have identical prefix length (`/24` matches `/24`); last host octet stays 1:1 identical (`.45` -> `.45`).",
    ),
    "nat_fwmark": (
        "Fwmark (Hex Tag)",
        "Kernel packet mark (e.g. `0x110`) attached in mangle `OUTPUT` before rewriting destination to route ONLY mapped packets into the VPN.",
        "Rule: Must be unique per 1:1 NAT Map profile (`0x110`, `0x111`, ...).",
    ),
    "nat_table": (
        "Dedicated Routing Table ID",
        "Isolated routing table number (e.g. `1110`) containing only the NAT'd route through this tunnel, leaving `main` safe for local LAN.",
        "Rule: Never use reserved tables (`220`, `253`, `254`, `255`, `2022`).",
    ),
    "nat_masq": (
        "Masquerade SNAT on Tunnel Egress",
        "Rewrites outbound packet source IP to your VPN interface IP (`ppp`/`wg`) so remote hosts know how to reply back.",
        "Tip: Leave enabled unless the remote router specifically holds static routes back to your workstation LAN.",
    ),
}
