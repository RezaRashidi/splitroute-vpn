"""L2TP and WireGuard protocol field help definitions."""

from __future__ import annotations

PROTO_L2TP_WG_HELP: dict[str, tuple[str, str, str]] = {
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
    "l2tp_random_sport": (
        "Randomize L2TP Source Port (Plain L2TP)",
        "Applies an iptables MASQUERADE rule mapping outbound UDP 1701 -> 41000-60999 when IPsec is disabled.",
        "Scenario: Enable if your router's L2TP ALG corrupts plaintext 1701->1701 tunnels behind NAT (has no effect while IPsec is ON).",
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
}
