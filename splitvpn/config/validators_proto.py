"""Protocol-specific option validation (L2TP, WireGuard, OpenVPN, PPTP)."""

from __future__ import annotations

from typing import Any

from .constants import DEFAULT_ESP, DEFAULT_IKE, SAFE_CIPHER_RE, WG_KEY_RE
from .validators_net import _validate_interface_cidr


def _validate_protocol_options(proto: str, raw_opts: dict[str, Any], name: str) -> dict[str, Any]:
    opts = raw_opts if isinstance(raw_opts, dict) else {}
    if proto == "l2tp":
        ike = str(opts.get("ike") or DEFAULT_IKE).strip()
        esp = str(opts.get("esp") or DEFAULT_ESP).strip()
        if not SAFE_CIPHER_RE.match(ike) or not SAFE_CIPHER_RE.match(esp):
            raise ValueError(f"Invalid IKE/ESP characters for {name}")
        return {
            "ipsec_enabled": bool(opts.get("ipsec_enabled", True)),
            "randomize_source_port": bool(opts.get("randomize_source_port", False)),
            "ike": ike,
            "esp": esp,
        }
    if proto == "wireguard":
        port = int(opts.get("endpoint_port", 51820))
        if not (1 <= port <= 65535):
            raise ValueError(f"WireGuard endpoint_port out of range for {name}: {port}")
        addr_raw = str(opts.get("address_cidr") or "").strip()
        addr = _validate_interface_cidr(addr_raw, f"{name}.options.address_cidr") if addr_raw else ""
        pub = str(opts.get("peer_public_key") or "").strip()
        if pub and not WG_KEY_RE.match(pub):
            raise ValueError(f"Invalid WireGuard peer_public_key format for {name}")
        keepalive = int(opts.get("persistent_keepalive", 25))
        if not (0 <= keepalive <= 3600):
            raise ValueError(f"WireGuard persistent_keepalive out of range for {name}")
        mtu = int(opts.get("mtu", 1420))
        if not (576 <= mtu <= 1500):
            raise ValueError(f"WireGuard mtu out of range for {name}")
        return {
            "endpoint_port": port,
            "address_cidr": addr,
            "peer_public_key": pub,
            "persistent_keepalive": keepalive,
            "mtu": mtu,
        }
    if proto == "openvpn":
        port = int(opts.get("port", 1194))
        if not (1 <= port <= 65535):
            raise ValueError(f"OpenVPN port out of range for {name}: {port}")
        transport = str(opts.get("proto") or "udp").strip().lower()
        if transport not in ("udp", "tcp", "tcp-client"):
            raise ValueError(f"OpenVPN proto unsupported for {name}: {transport!r}")
        return {
            "port": port,
            "proto": transport,
            "use_user_pass": bool(opts.get("use_user_pass", True)),
            "has_inline_config": bool(opts.get("has_inline_config", False)),
        }
    if proto == "pptp":
        return {"require_mppe": bool(opts.get("require_mppe", True)), "refuse_eap": bool(opts.get("refuse_eap", True))}
    raise ValueError(f"Unsupported protocol {proto!r} for {name}")
