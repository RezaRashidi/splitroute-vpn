"""Plain-language architecture and troubleshooting guide sections."""

from __future__ import annotations

SETTINGS_GUIDE_SECTIONS: list[tuple[str, str, str]] = [
    (
        "1. How SplitRoute Keeps Internet & Proxies Untouched",
        "Core architecture in plain words",
        "Normal VPN clients hijack your default gateway (0.0.0.0/0), breaking Clash/Mihomo/sing-box and cutting off other networks.\n\n"
        "SplitRoute VPN does the opposite:\n"
        "• Each tunnel ONLY installs routes for its own listed subnets (e.g. 10.10.0.0/24).\n"
        "• VPN server endpoints are forced over your physical Wi-Fi/Ethernet gateway so your proxy never loops VPN handshake packets.\n"
        "• Auto-detected proxy ip rules (like Mihomo table 2022) stay below SplitRoute's bypass & subnet priorities, so public internet continues flowing through your proxy untouched.",
    ),
    (
        "2. Scenario: Remote Network Matches Your Local Wi-Fi (1:1 NAT Map + Subnet Guard)",
        "How to reach 192.168.1.x remotely when your home/office Wi-Fi is ALSO 192.168.1.x",
        "Problem: Suppose your office Wi-Fi router uses 192.168.1.0/24 AND a remote customer network behind VPN also uses 192.168.1.0/24.\n"
        "• Subnet Guard detects your active local Wi-Fi range and blocks overlapping VPN routes automatically so you never lose local LAN/internet.\n"
        "• Solution: Enable 1:1 NAT Map inside that VPN profile:\n"
        "   - Primary Subnets: 172.30.1.0/24\n"
        "   - From CIDR (Alias): 172.30.1.0/24  ->  To CIDR (Actual Remote): 192.168.1.0/24\n"
        "   - Fwmark: 0x110   |   Table ID: 1110\n"
        "• Result: Connecting to 172.30.1.25 transparently talks to remote 192.168.1.25 through the VPN, while 192.168.1.x continues reaching your local Wi-Fi!",
    ),
    (
        "3. Scenario: Backup Routing Between Datacenters (Cross-Routes)",
        "Fail over Site B traffic through Site A with one click",
        "Problem: Your ISP temporarily drops direct packets to Datacenter B, but Datacenter A has a working private interconnect to Datacenter B.\n"
        "• Under Profile A -> Customizable Cross-Routes, add a Cross-Route pointing Target Profile = Datacenter B with Metric = 200 and Quick Toggle = ON.\n"
        "• When everything is healthy, Datacenter B uses its own tunnel (Primary Metric 100).\n"
        "• If direct access breaks, flip the Quick Cross-Route switch ON in Control, System Tray, or GNOME Quick Settings — traffic to Datacenter B immediately transits Datacenter A.",
    ),
    (
        "4. Scenario: Switching Wi-Fi / Hotspot or Unstable Links (Watchdog)",
        "Hands-free recovery on laptops",
        "When Watchdog is enabled, SplitRoute listens directly to Linux link/route kernel events (`ip monitor route link`).\n"
        "• Switch from office Ethernet to mobile hotspot -> Watchdog updates VPN server endpoint bypass routes for the new gateway, notifies you, and reconnects any tunnels that were UP.\n"
        "• Brief packet-loss drop -> Watchdog retries with exponential backoff up to Max Retries without touching tunnels you intentionally left OFF.",
    ),
    (
        "5. Adding WireGuard, OpenVPN, L2TP & PPTP Profiles Safely",
        "Protocol packages & config import rules",
        "• WireGuard & OpenVPN: Use 'Browse File...' inside Profiles to import `.conf` or `.ovpn` files. SplitRoute automatically strips `redirect-gateway`, `dhcp-option DNS`, and `0.0.0.0/0` default routes so imported configs never hijack system DNS or internet.\n"
        "• Dependencies: SplitRoute skips unused backends on initial install. Whenever you pick a protocol whose package isn't installed (e.g. `wireguard-tools`), a banner appears right inside Profiles or Settings → Protocol Packages with a 1-click Install button (or exact `apt-get` command on non-Debian OS).",
    ),
    (
        "6. Exporting, Sharing & Restoring Configurations (Import/Export)",
        "Team templates vs full backups with automatic .bak rollback",
        "• Shareable Team Config: Click Export with 'Include Passwords & Private Keys' OFF. Share the resulting JSON safely in git or chat — credentials stay excluded.\n"
        "• Full Laptop Backup: Turn 'Include Passwords & Private Keys' ON (requires admin auth; saved with mode 0600).\n"
        "• Import (Merge vs Replace): Pick 'Merge Profiles' to import new team tunnels without losing your existing profiles or global settings, or 'Replace All Config' to restore a full backup. CLI also supports `splitvpn config export` and `splitvpn config import --mode merge|replace`.",
    ),
]
