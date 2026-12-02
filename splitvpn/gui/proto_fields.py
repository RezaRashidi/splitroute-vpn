"""Protocol-specific GTK4 form fields builder for Profiles tab."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from ..config import DEFAULT_ESP, DEFAULT_IKE
from .priv import _esc
from .widgets import _attach_help, _combo_row, _entry_row, _spin_row, _switch_row


def build_protocol_settings_group(prof: dict[str, Any], draft: dict[str, str], ed: dict[str, Any]) -> Adw.PreferencesGroup:
    proto = prof["protocol"]
    opts = prof.get("options", {})
    cred_hint = "Configured (leave blank to keep)" if prof.get("credentials_configured") else "Not yet saved"
    pgrp = Adw.PreferencesGroup(title=_esc(f"{proto.upper()} Settings & Secrets"))
    pgrp.set_description(_esc(f"Credential status: {cred_hint}"))

    if proto == "l2tp":
        ed["l2tp_password"] = _entry_row("PPP Password", draft.get("password", ""), password=True, help_key="l2tp_password")
        ed["l2tp_ipsec"] = _switch_row("Enable IPsec PSK", "Disable for plain L2TP without IPsec", opts.get("ipsec_enabled", True), help_key="l2tp_ipsec")
        ed["l2tp_random_sport"] = _switch_row(
            "Randomize L2TP Source Port (Plain L2TP)",
            "Map outbound UDP 1701 -> ephemeral port when IPsec is OFF to bypass router L2TP ALG",
            opts.get("randomize_source_port", False),
            help_key="l2tp_random_sport",
        )
        ed["l2tp_random_sport"].set_sensitive(not ed["l2tp_ipsec"].get_active())
        ed["l2tp_ipsec"].connect("notify::active", lambda sw, _p, rs=ed["l2tp_random_sport"]: rs.set_sensitive(not sw.get_active()))
        ed["l2tp_psk"] = _entry_row("IPsec Pre-Shared Key (PSK)", draft.get("psk", ""), password=True, help_key="l2tp_psk")
        ed["l2tp_ike"] = _entry_row("IKE Algorithms", opts.get("ike", DEFAULT_IKE), help_key="l2tp_ike")
        ed["l2tp_esp"] = _entry_row("ESP Algorithms", opts.get("esp", DEFAULT_ESP), help_key="l2tp_esp")
        for r in (ed["l2tp_password"], ed["l2tp_ipsec"], ed["l2tp_random_sport"], ed["l2tp_psk"], ed["l2tp_ike"], ed["l2tp_esp"]):
            pgrp.add(r)
    elif proto == "wireguard":
        ed["wg_priv"] = _entry_row("Client PrivateKey", draft.get("wg_private_key", ""), password=True, help_key="wg_priv")
        ed["wg_psk"] = _entry_row("PresharedKey (optional)", draft.get("wg_preshared_key", ""), password=True, help_key="wg_psk")
        ed["wg_pub"] = _entry_row("Peer PublicKey", opts.get("peer_public_key", ""), help_key="wg_pub")
        ed["wg_port"] = _spin_row("Endpoint UDP Port", "", int(opts.get("endpoint_port", 51820)), 1, 65535, help_key="wg_port")
        ed["wg_addr"] = _entry_row("Local Tunnel Address CIDR (e.g. 10.66.66.2/32)", opts.get("address_cidr", ""), help_key="wg_addr")
        ed["wg_keepalive"] = _spin_row("PersistentKeepalive (sec)", "0 disables", int(opts.get("persistent_keepalive", 25)), 0, 3600, help_key="wg_keepalive")
        ed["wg_mtu"] = _spin_row("WireGuard MTU", "", int(opts.get("mtu", 1420)), 576, 1500, help_key="wg_mtu")
        for r in (ed["wg_priv"], ed["wg_psk"], ed["wg_pub"], ed["wg_port"], ed["wg_addr"], ed["wg_keepalive"], ed["wg_mtu"]):
            pgrp.add(r)
    elif proto == "openvpn":
        ed["ovpn_port"] = _spin_row("Remote Port", "", int(opts.get("port", 1194)), 1, 65535, help_key="ovpn_port")
        ed["ovpn_proto"], ed["ovpn_proto_keys"] = _combo_row("Transport", "", [("udp", "UDP"), ("tcp", "TCP"), ("tcp-client", "TCP-Client")], opts.get("proto", "udp"), help_key="ovpn_proto")
        ed["ovpn_user_pass"] = _switch_row("Require Username/Password", "", opts.get("use_user_pass", True), help_key="ovpn_user_pass")
        ed["ovpn_password"] = _entry_row("OpenVPN Password", draft.get("password", ""), password=True, help_key="ovpn_password")
        for r in (ed["ovpn_port"], ed["ovpn_proto"], ed["ovpn_user_pass"], ed["ovpn_password"]):
            pgrp.add(r)
        ovpn_exp = Adw.ExpanderRow(title="Inline .ovpn Content", subtitle="Paste .ovpn here or use Import above (leave empty to keep existing)")
        _attach_help(ovpn_exp, "ovpn_inline")
        tv = Gtk.TextView(monospace=True, wrap_mode=Gtk.WrapMode.NONE)
        buf = tv.get_buffer()
        if draft.get("ovpn_config"):
            buf.set_text(draft["ovpn_config"])
        sc = Gtk.ScrolledWindow(min_content_height=160)
        sc.set_child(tv)
        ovpn_exp.add_row(sc)
        ed["ovpn_text_buf"] = buf
        pgrp.add(ovpn_exp)
    elif proto == "pptp":
        ed["pptp_password"] = _entry_row("PPTP Password", draft.get("password", ""), password=True, help_key="pptp_password")
        ed["pptp_mppe"] = _switch_row("Require MPPE-128 Encryption", "", opts.get("require_mppe", True), help_key="pptp_mppe")
        ed["pptp_refuse_eap"] = _switch_row("Refuse EAP (MSCHAPv2 focus)", "", opts.get("refuse_eap", True), help_key="pptp_refuse_eap")
        for r in (ed["pptp_password"], ed["pptp_mppe"], ed["pptp_refuse_eap"]):
            pgrp.add(r)
    return pgrp
