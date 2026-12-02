"""Collect protocol-specific widget values into profile config & secret drafts."""

from __future__ import annotations

from typing import Any

from ..config import DEFAULT_ESP, DEFAULT_IKE
from ..providers.openvpn import parse_and_sanitize_ovpn


def collect_protocol_fields(ed: dict[str, Any], prof: dict[str, Any], sec: dict[str, str], rendered_proto: str) -> None:
    if rendered_proto == "l2tp":
        prof["options"] = {
            "ipsec_enabled": ed["l2tp_ipsec"].get_active(),
            "randomize_source_port": ed["l2tp_random_sport"].get_active(),
            "ike": ed["l2tp_ike"].get_text().strip() or DEFAULT_IKE,
            "esp": ed["l2tp_esp"].get_text().strip() or DEFAULT_ESP,
        }
        if ed["l2tp_password"].get_text():
            sec["password"] = ed["l2tp_password"].get_text()
        if ed["l2tp_psk"].get_text():
            sec["psk"] = ed["l2tp_psk"].get_text()
    elif rendered_proto == "wireguard":
        prof["options"] = {
            "endpoint_port": int(ed["wg_port"].get_value()),
            "address_cidr": ed["wg_addr"].get_text().strip(),
            "peer_public_key": ed["wg_pub"].get_text().strip(),
            "persistent_keepalive": int(ed["wg_keepalive"].get_value()),
            "mtu": int(ed["wg_mtu"].get_value()),
        }
        if ed["wg_priv"].get_text():
            sec["wg_private_key"] = ed["wg_priv"].get_text().strip()
        if ed["wg_psk"].get_text():
            sec["wg_preshared_key"] = ed["wg_psk"].get_text().strip()
    elif rendered_proto == "openvpn":
        ovpn_raw = ed["ovpn_text_buf"].get_text(
            ed["ovpn_text_buf"].get_start_iter(), ed["ovpn_text_buf"].get_end_iter(), True
        ).strip()
        prof["options"] = {
            "port": int(ed["ovpn_port"].get_value()),
            "proto": ed["ovpn_proto_keys"][ed["ovpn_proto"].get_selected()],
            "use_user_pass": ed["ovpn_user_pass"].get_active(),
            "has_inline_config": bool(sec.get("ovpn_config") or ovpn_raw or prof["options"].get("has_inline_config")),
        }
        if ed["ovpn_password"].get_text():
            sec["password"] = ed["ovpn_password"].get_text()
        if ovpn_raw:
            sec["ovpn_config"] = parse_and_sanitize_ovpn(ovpn_raw)["sanitized_ovpn"]
            prof["options"]["has_inline_config"] = True
    elif rendered_proto == "pptp":
        prof["options"] = {
            "require_mppe": ed["pptp_mppe"].get_active(),
            "refuse_eap": ed["pptp_refuse_eap"].get_active(),
        }
        if ed["pptp_password"].get_text():
            sec["password"] = ed["pptp_password"].get_text()
