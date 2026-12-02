"""Routing, proxy coexistence, and Subnet Guard field help definitions."""

from __future__ import annotations

ROUTING_HELP: dict[str, tuple[str, str, str]] = {
    "primary_metric": (
        "Primary Route Metric",
        "Controls route priority for each tunnel's own subnets. Lower numbers win in Linux routing.",
        "Scenario: Keep at 100 while Cross-Route Metric is 200. Direct VPN traffic always prefers its own tunnel, and only falls back to Cross-Routes if the direct tunnel goes down.",
    ),
    "cross_metric": (
        "Cross-Route Default Metric",
        "Fallback priority used when one tunnel forwards traffic meant for another profile.",
        "Rule: Must be higher than Primary Route Metric (default 200) so backup paths never override a healthy direct tunnel.",
    ),
    "mtu": (
        "Tunnel MTU (bytes)",
        "Maximum packet size inside PPP tunnels (L2TP/PPTP). Smaller values leave room for outer VPN encryption headers.",
        "Scenario: If websites, SSH sessions, or large API payloads freeze mid-transfer over VPN, 1380–1400 prevents packet fragmentation.",
    ),
    "mru": (
        "PPP MRU (bytes)",
        "Maximum receive packet size negotiated with L2TP/PPTP servers.",
        "Tip: Usually kept equal to MTU (1400) for symmetric packet framing.",
    ),
    "clamp_mss": (
        "Clamp TCP MSS to PMTU",
        "Automatically tells TCP connections to shrink packet segments to fit inside the tunnel without fragmenting.",
        "Scenario: Essential on networks that drop ICMP fragmentation packets (very common on mobile hotspots and strict firewalls). Leave enabled.",
    ),
    "bypass_proxy_servers": (
        "Bypass Tunnel Endpoints Around Proxy",
        "Sends VPN server traffic directly over your real Wi-Fi/Ethernet card instead of going into Clash/Mihomo/sing-box TUN.",
        "Scenario: Without this, connecting to a proxy can loop your VPN packets inside the proxy tunnel and freeze all VPNs. Leave enabled.",
    ),
    "bypass_extra_cidrs": (
        "Extra Bypass CIDRs",
        "Extra IPs or subnets that must always bypass any proxy TUN and exit directly over your physical Wi-Fi/Ethernet gateway.",
        "Scenario: Enter `203.0.113.50/32` or an internal gateway IP if your proxy hijacks traffic to a jump host or auth portal.",
    ),
    "auto_proxy_priority": (
        "Auto-Position Rules Above Proxy",
        "Scans running Clash, Mihomo, sing-box, and v2ray/xray rules and automatically places SplitRoute rules right above them.",
        "Scenario: If your proxy installs `ip rule` at priority 9000 (or changes to 500 after an update), SplitRoute moves safely above it so neither tool breaks the other.",
    ),
    "bypass_rule_pref": (
        "Manual Bypass Rule Priority",
        "Linux `ip rule` priority number for directing VPN server endpoints out via physical uplink. Ignored when Auto-Position is sufficient or shifted below proxy.",
        "Order rule: Must stay strictly lower than NAT Mark Rule Priority and above 220 (strongSwan system table).",
    ),
    "nat_rule_pref": (
        "Manual NAT Mark Rule Priority",
        "Linux `ip rule` priority number that catches packets tagged with a 1:1 NAT fwmark and routes them through the mapped tunnel.",
        "Order rule: Must be distinct and sit between Bypass Priority and Subnet Priority.",
    ),
    "subnet_rule_pref": (
        "Manual Subnet Rule Priority",
        "Linux `ip rule` priority number used when forcing split-tunnel destination subnets into table `main` before proxy capture rules.",
        "Scenario: Ensures requests to internal server subnets (`10.10.0.0/24`) hit the VPN instead of entering your proxy.",
    ),
    "subnet_guard_enabled": (
        "Enable Local LAN Subnet Guard",
        "Inspects your connected Wi-Fi/Ethernet IP range and checks whether any VPN tunnel wants to route the exact same addresses.",
        "Scenario: When you connect from an office Wi-Fi that also uses `192.168.1.0/24`, Subnet Guard immediately spots the clash.",
    ),
    "subnet_guard_block_overlap": (
        "Block Overlapping VPN Routes",
        "Stops a VPN from injecting a subnet route that matches your current local LAN, keeping your router and LAN devices reachable.",
        "Scenario: You connect to a remote office that uses `192.168.1.0/24` while your home router is also `192.168.1.0/24`. Blocking prevents losing Wi-Fi; use 1:1 NAT Map (`172.30.1.0/24 -> 192.168.1.0/24`) instead.",
    ),
}
