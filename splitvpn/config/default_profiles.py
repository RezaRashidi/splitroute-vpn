"""Default example profile fixtures using RFC 5737 documentation IPs."""

from __future__ import annotations

from typing import Any

from .constants import DEFAULT_ESP, DEFAULT_IKE


def default_profiles() -> dict[str, Any]:
    return {
        "dc-primary": {
            "label": "DC Primary", "protocol": "l2tp", "enabled": True, "default_connect": True,
            "server": "198.51.100.10", "username": "", "unit": 10,
            "primary_subnets": ["10.10.0.0/24"], "extra_subnets": [],
            "cross_routes": [{
                "id": "x-dc-dr", "enabled": False, "label": "DC DR via Primary",
                "target_profile": "dc-dr", "subnets": [], "metric": 200, "quick_toggle": True,
            }],
            "custom_routes": [], "nat_map": None, "mangle_rules": [],
            "options": {"ipsec_enabled": True, "randomize_source_port": False, "ike": DEFAULT_IKE, "esp": DEFAULT_ESP},
            "credentials_configured": False,
        },
        "dc-dr": {
            "label": "DC DR", "protocol": "wireguard", "enabled": True, "default_connect": False,
            "server": "198.51.100.20", "username": "", "unit": 11,
            "primary_subnets": ["10.20.0.0/24"], "extra_subnets": [],
            "cross_routes": [], "custom_routes": [], "nat_map": None, "mangle_rules": [],
            "options": {"endpoint_port": 51820, "address_cidr": "10.66.66.2/32", "peer_public_key": "", "persistent_keepalive": 25, "mtu": 1420},
            "credentials_configured": False,
        },
        "office-nat": {
            "label": "Office LAN (1:1 NAT)", "protocol": "l2tp", "enabled": True, "default_connect": False,
            "server": "198.51.100.30", "username": "", "unit": 12,
            "primary_subnets": ["172.30.1.0/24"], "extra_subnets": [],
            "cross_routes": [], "custom_routes": [],
            "nat_map": {"enabled": True, "from_cidr": "172.30.1.0/24", "to_cidr": "192.168.1.0/24", "fwmark": "0x110", "table_id": 1110, "masquerade": True},
            "mangle_rules": [],
            "options": {"ipsec_enabled": False, "randomize_source_port": False, "ike": DEFAULT_IKE, "esp": DEFAULT_ESP},
            "credentials_configured": False,
        },
    }
