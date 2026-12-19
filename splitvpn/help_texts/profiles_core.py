"""Profile core and cross-route field help definitions."""

from __future__ import annotations

PROFILES_CORE_HELP: dict[str, tuple[str, str, str]] = {
    "prof_label": (
        "Display Label",
        "Human-friendly name shown in Control tab, System Tray menu, and GNOME Quick Settings.",
        "Example: `DC Primary` or `Office LAN NAT`. Does not change kernel interface names.",
    ),
    "prof_description": (
        "Description (AI / Notes)",
        "Optional notes explaining which networks, services, or fallback rules belong to this VPN (exposed via CLI and MCP).",
        "Example: `Connect when 198.51.100.0/24 is unreachable directly from the current network.`",
    ),
    "prof_enabled": (
        "Profile Enabled",
        "Turns this profile on or off globally. Disabled profiles stay in config but cannot connect and don't trigger services.",
        "Tip: Turn off old profiles instead of deleting them if you might need the settings later.",
    ),
    "prof_default_connect": (
        "Connect with All On",
        "Includes this tunnel when clicking `All On` or running `splitvpn up all`.",
        "Scenario: Leave unchecked on rare/backup tunnels or conflicting offices so `All On` only connects your daily tunnels.",
    ),
    "prof_protocol": (
        "VPN Protocol",
        "Selects the VPN backend (`L2TP`, `WireGuard`, `OpenVPN`, `PPTP`). All 4 run in strict split-tunnel mode.",
        "Tip: Switching protocols updates the credential and transport options section right below.",
    ),
    "prof_server": (
        "Server Host / IPv4",
        "Public IP address or domain name of the remote VPN gateway.",
        "Tip: Always bypassed automatically around active proxy TUNs so your proxy doesn't hijack the VPN handshake.",
    ),
    "prof_username": (
        "Username",
        "Login account username used for L2TP, PPTP, or OpenVPN username/password auth.",
        "Tip: Leave blank for WireGuard or certificate-only OpenVPN profiles.",
    ),
    "prof_unit": (
        "Interface Unit Number",
        "Numeric suffix assigning the Linux network device (`ppp10`, `wg11`, `ovpn12`). Must be unique across profiles.",
        "Tip: Pick distinct numbers like 10, 11, 12 so multiple tunnels never collide.",
    ),
    "prof_import": (
        "Import .conf / .ovpn File",
        "Imports a standard WireGuard `.conf` or OpenVPN `.ovpn` file while stripping dangerous default-gateway/DNS hijack rules.",
        "Scenario: Even if an IT-supplied `.ovpn` or `.conf` says `redirect-gateway` or `0.0.0.0/0`, SplitRoute keeps only your split subnets.",
    ),
    "primary_subnets": (
        "Primary Subnets",
        "Remote IP ranges that should travel exclusively through this VPN tunnel when connected.",
        "Example: `10.10.0.0/24, 172.20.0.0/16`. Never enter `0.0.0.0/0` here—leave general internet traffic untouched.",
    ),
    "extra_subnets": (
        "Extra Subnets",
        "Additional remote networks attached to this same tunnel at Primary Route Metric.",
        "Scenario: Useful for separating DMZ/management/monitoring CIDRs from the main production subnet.",
    ),
    "cr_enabled": (
        "Cross-Route Active",
        "Installs the fallback/alternate route through THIS profile right now at the chosen higher metric.",
        "Scenario: If Datacenter B's own VPN is broken from your ISP, turn ON `DC B via DC A` to hop through Datacenter A's private peering link.",
    ),
    "cr_quick": (
        "Show in Quick Toggles & Tray",
        "Places an instant on/off toggle for this cross-route inside the Control tab, System Tray menu, and GNOME Quick Settings.",
        "Tip: Great for temporary failover paths you turn on and off during incidents.",
    ),
    "cr_label": (
        "Cross-Route Label",
        "Your custom name shown on Quick Toggle switches (e.g. `Failover Site B`).",
        "Tip: Name the destination or purpose clearly; SplitRoute keeps this label exactly as typed.",
    ),
    "cr_target": (
        "Source Profile to Route (Exit = Current Profile)",
        "The CURRENT profile is your Target/Exit tunnel. Choose another profile here to route its primary subnets through the current tunnel, or select `(Custom Subnets Only)`.",
        "Scenario: Inside Profile A, selecting Profile B sends B's subnets out via Tunnel A whenever this cross-route is active.",
    ),
    "cr_subnets": (
        "Custom Subnets (or Override)",
        "Enter comma-separated CIDRs to route through the current profile, or override only part of the chosen Source Profile's subnets.",
        "Scenario: Leave blank when a Source Profile is selected to route all of its primary subnets, or enter e.g. `10.20.5.0/24`.",
    ),
    "cr_metric": (
        "Cross-Route Metric",
        "Kernel route metric for this cross-route (default 200). Higher number = lower priority than a direct tunnel (100).",
        "Rule: Keep higher than Primary Metric so whenever the direct tunnel reconnects, direct traffic resumes seamlessly.",
    ),
}
