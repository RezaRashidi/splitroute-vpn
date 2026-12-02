"""OpenVPN and PPTP protocol field help definitions."""

from __future__ import annotations

PROTO_OVPN_PPTP_HELP: dict[str, tuple[str, str, str]] = {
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
}
