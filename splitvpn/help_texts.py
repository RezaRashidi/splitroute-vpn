"""Plain-language field help popovers and scenario guides for SplitRoute VPN GUI."""

from __future__ import annotations

# (title, what_it_does_plain_english, scenario_or_tip)
FIELD_HELP: dict[str, tuple[str, str, str]] = {
    # ------------------------------------------------------------------
    # Global Routing, Proxy Coexistence & Subnet Guard
    # ------------------------------------------------------------------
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
    # ------------------------------------------------------------------
    # Watchdog & Unstable Network Recovery
    # ------------------------------------------------------------------
    "wd_enabled": (
        "Enable Background Watchdog",
        "Runs the `splitvpn-watchdog` background monitor to track network interface changes and keep connected tunnels healthy.",
        "Tip: Keep enabled unless you want zero automatic route healing or reconnects.",
    ),
    "wd_switch": (
        "Auto-Reconnect on Network Switch",
        "Detects Wi-Fi/Ethernet switches (new gateway or IP), refreshes endpoint bypasses, and cleanly reconnects previously active tunnels.",
        "Scenario: Moving your laptop from office Ethernet to mobile hotspot keeps your active VPNs alive without manual off/on.",
    ),
    "wd_drop": (
        "Auto-Reconnect on Tunnel Drop",
        "Monitors active profiles and automatically retries connecting if ISP packet loss drops a tunnel unexpectedly.",
        "Tip: Only profiles currently marked active (`UP`) are retried; disconnected profiles stay off.",
    ),
    "wd_notify": (
        "Notify User on Network Events",
        "Sends desktop notification bubbles when networks switch, a tunnel drops/recovers, or Subnet Guard blocks a clash.",
        "Tip: Helpful to know immediately why a tunnel restarted during a flaky Wi-Fi handoff.",
    ),
    "wd_interval": (
        "Check Interval (sec)",
        "How often Watchdog performs periodic health checks in addition to instant `ip monitor` kernel link events.",
        "Tip: 10 seconds balances fast recovery with near-zero CPU usage.",
    ),
    "wd_retries": (
        "Max Reconnect Attempts",
        "Maximum consecutive auto-reconnect tries per tunnel during an outage before backing off.",
        "Scenario: Prevents endless retry spam when the remote server itself is down for maintenance.",
    ),
    # ------------------------------------------------------------------
    # System Tray Icon
    # ------------------------------------------------------------------
    "tray_enabled": (
        "Enable System Tray Icon",
        "Controls whether the StatusNotifierItem indicator runs for quick status and toggling.",
        "While ON, the tray starts automatically at login AND whenever you open the GUI (even if you previously hid/exited the tray icon). Turn OFF to stop and keep it hidden. Note: exiting the tray or closing GUI never disconnects active VPN tunnels.",
    ),
    "tray_autostart": (
        "Autostart Tray on Desktop Login",
        "Launches the tray icon automatically whenever you sign in to your desktop session (`~/.config/autostart/splitvpn-tray.desktop`).",
        "Syncs directly with your XDG user autostart entry on GNOME, KDE, XFCE, Cinnamon, and MATE.",
    ),
    "desktop_shortcut": (
        "Desktop Application Shortcut",
        "Places or removes the clickable `SplitRoute VPN` launcher icon directly on your Desktop folder (`io.github.splitvpn.Manager.desktop`).",
        "Automatically marks the shortcut trusted on GNOME so double-clicking opens SplitRoute VPN immediately.",
    ),
    "wd_boot": (
        "Auto-Connect Default Tunnels on Boot",
        "When ON, `splitvpn-watchdog.service` automatically brings up profiles that have 'Connect with All On' enabled as soon as network uplink comes online at system startup.",
        "Keep OFF if you prefer connecting manually from Tray/GUI after logging in.",
    ),
    "tray_notify": (
        "Show Desktop Notifications",
        "Allows the tray service to forward live event alerts (subnet conflict warnings, reconnects) to your desktop.",
        "Tip: Disable if you only want status changes visible in the Logs tab.",
    ),
    "tray_left": (
        "Left-Click Action",
        "Choose what happens when you left-click (or activate) the tray icon.",
        "Scenario: Set to `Open Manager Window` to pop open the UI, or `Toggle Target Profile` to flip your main tunnel in one click.",
    ),
    "tray_prof": (
        "Left-Click Target Profile",
        "Which VPN profile gets toggled when `Left-Click Action` is set to `Toggle Target Profile`.",
        "Scenario: Pick your daily primary datacenter profile here for one-click connect/disconnect.",
    ),
    "tray_mid": (
        "Middle-Click Action",
        "Action triggered when middle-clicking the tray icon (on desktops/panels supporting SecondaryActivate).",
        "Tip: Default `Toggle All Default Tunnels` gives instant one-click bulk on/off.",
    ),
    "tray_restart": (
        "Restart Tray Process",
        "Restarts `splitvpn-tray` immediately so saved tray settings or icon updates take effect without logging out.",
        "Tip: Click Save & Apply Settings first before restarting the tray process.",
    ),
    # ------------------------------------------------------------------
    # Profile Core Settings
    # ------------------------------------------------------------------
    "prof_label": (
        "Display Label",
        "Human-friendly name shown in Control tab, System Tray menu, and GNOME Quick Settings.",
        "Example: `DC Primary` or `Office LAN NAT`. Does not change kernel interface names.",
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
    # ------------------------------------------------------------------
    # Protocol Options
    # ------------------------------------------------------------------
    "l2tp_password": (
        "L2TP PPP Password",
        "Password for PPP authentication, stored exclusively in root-only `/etc/splitvpn/secrets.json` (mode `0600`).",
        "Tip: Leave blank after initial save to keep the currently stored password unchanged.",
    ),
    "l2tp_ipsec": (
        "Enable IPsec PSK",
        "Wraps L2TP inside strongSwan IKEv1 IPsec transport encryption using a Pre-Shared Key.",
        "Scenario: Turn OFF only for legacy/internal plain L2TP servers that do not use IPsec.",
    ),
    "l2tp_psk": (
        "IPsec Pre-Shared Key (PSK)",
        "Shared IPsec secret required by the remote L2TP/IPsec server before L2TP control frames begin.",
        "Tip: Leave blank to keep existing saved PSK.",
    ),
    "l2tp_ike": (
        "IKE Phase 1 Algorithms",
        "strongSwan cipher proposal list offered during IPsec Phase 1 negotiation.",
        "Tip: Keep default unless your server logs explicitly require a specific group like `modp2048` or `aes256-sha256`.",
    ),
    "l2tp_esp": (
        "ESP Phase 2 Algorithms",
        "strongSwan cipher proposal list used to encrypt the L2TP packets inside IPsec.",
        "Tip: Default supports AES-256, AES-128, and legacy 3DES MikroTik/Cisco LNS compatibility.",
    ),
    "wg_priv": (
        "WireGuard Client PrivateKey",
        "Base64 private key generated for this workstation's `[Interface]` section.",
        "Security: Stored only in root-only `secrets.json` and automatically scrubbed from command logs.",
    ),
    "wg_psk": (
        "WireGuard PresharedKey",
        "Optional symmetric key adding post-quantum resistance between your client and peer.",
        "Tip: Leave empty if your WireGuard server config doesn't define a `PresharedKey`.",
    ),
    "wg_pub": (
        "WireGuard Peer PublicKey",
        "Base64 public key identifying the remote WireGuard server `[Peer]`.",
        "Tip: Auto-filled cleanly when using `Browse File...` to import a `.conf` file.",
    ),
    "wg_port": (
        "WireGuard Endpoint UDP Port",
        "UDP port the remote WireGuard peer listens on (standard default is `51820`).",
        "Tip: Combined with Server Host/IPv4 as `server:port`.",
    ),
    "wg_addr": (
        "WireGuard Local Address CIDR",
        "Internal tunnel IP and mask assigned to your `wg<unit>` interface (e.g. `10.66.66.2/32`).",
        "Tip: Must come from your WireGuard `[Interface] Address = ...` line.",
    ),
    "wg_keepalive": (
        "WireGuard PersistentKeepalive (sec)",
        "Sends empty authenticated UDP keepalive packets every N seconds (default 25) to hold NAT mappings open.",
        "Scenario: Recommended 20–25 behind home/office NAT routers; set 0 only on direct public peers.",
    ),
    "wg_mtu": (
        "WireGuard MTU",
        "Interface MTU in bytes for WireGuard packets (default `1420`).",
        "Tip: Lower to `1280`–`1380` on PPPoE links or unstable cellular hotspots.",
    ),
    "ovpn_port": (
        "OpenVPN Remote Port",
        "TCP or UDP port documented for reference/metadata alongside the imported `.ovpn` profile.",
        "Tip: Auto-extracted when you import an `.ovpn` file.",
    ),
    "ovpn_proto": (
        "OpenVPN Transport Protocol",
        "Shows whether the imported `.ovpn` profile connects over `UDP` or `TCP`.",
        "Tip: UDP generally avoids TCP-over-TCP congestion spikes unless blocked by strict firewalls.",
    ),
    "ovpn_user_pass": (
        "Require Username/Password",
        "Supplies `--auth-user-pass` from `secrets.json` alongside TLS certs inside your `.ovpn`.",
        "Tip: Turn OFF if your OpenVPN server uses client certificates without a username/password prompt.",
    ),
    "ovpn_password": (
        "OpenVPN Password",
        "User password paired with Username when `Require Username/Password` is enabled.",
        "Tip: Written strictly with `0600` permissions; blank keeps saved password.",
    ),
    "ovpn_inline": (
        "Inline Sanitized .ovpn Content",
        "Stores the OpenVPN client configuration after stripping `redirect-gateway`, `dhcp-option`, and pushed routes.",
        "Tip: Use `Browse File...` above to import safely, or paste raw `.ovpn` text here.",
    ),
    "pptp_password": (
        "PPTP Password",
        "PPP authentication secret for this PPTP profile.",
        "Security: Saved strictly in root-only `/etc/splitvpn/secrets.json`.",
    ),
    "pptp_mppe": (
        "Require MPPE-128 Encryption",
        "Enforces 128-bit Microsoft Point-to-Point Encryption (`require-mppe-128`).",
        "Tip: Keep enabled unless connecting to an unencrypted legacy lab appliance.",
    ),
    "pptp_refuse_eap": (
        "Refuse EAP Authentication",
        "Forces classic MSCHAPv2/CHAP negotiation expected by most MikroTik/Windows PPTP servers.",
        "Tip: Keep enabled if the remote PPTP server stalls during EAP negotiation.",
    ),
    # ------------------------------------------------------------------
    # Subnets, Cross-Routes, Custom Routes & 1:1 NAT Map
    # ------------------------------------------------------------------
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
    # ------------------------------------------------------------------
    # Mangle & Custom Netfilter Rules
    # ------------------------------------------------------------------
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

# (title, subtitle, body_text)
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
