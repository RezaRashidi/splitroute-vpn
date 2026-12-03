"""Public facade for SplitRoute VPN configuration, validation, secrets & bundles."""

from __future__ import annotations

from .bundle import build_export_bundle, parse_import_bundle
from .constants import (
    CONFIG_DIR, CONFIG_FILE, DEFAULT_ESP, DEFAULT_IKE, DESIRED_STATE_FILE,
    L4_PROTOCOLS, MANGLE_ACTIONS, MANGLE_CHAINS, NAT_ACTIONS, NAT_CHAINS_BY_ACTION,
    OVPN_DIR, PORT_SPEC_RE, PROFILE_NAME_RE, PROTOCOLS_SUPPORTED, RESERVED_TABLES,
    RUNTIME_DIR, SAFE_CIPHER_RE, SAFE_HOST_RE, SECRETS_FILE, STATE_STAMP_FILE,
    TRAY_CLICK_ACTIONS, WG_KEY_RE, iface_for_profile,
)
from .defaults import default_config
from .merge import merge_configs_for_import
from .migrate import migrate_legacy_l2tp_config
from .store import atomic_write_text, load_config, load_secrets, save_config, save_secrets
from .validator_main import validate_config
from .validators_mangle import _validate_mangle_rule
from .validators_net import (
    _validate_cidr, _validate_fwmark, _validate_host_or_ip,
    _validate_interface_cidr, _validate_ipv4, _validate_ports, _validate_table_id,
)
from .validators_secrets import validate_secrets
from .validators_subnets import rebuild_subnets_from_lists
from .validators_proto import _validate_protocol_options
from .validators_routes import (
    _validate_cross_route, _validate_custom_route,
    collect_all_mangle_rules, collect_quick_cross_routes,
)

__all__ = [
    "CONFIG_DIR", "CONFIG_FILE", "DEFAULT_ESP", "DEFAULT_IKE", "DESIRED_STATE_FILE",
    "L4_PROTOCOLS", "MANGLE_ACTIONS", "MANGLE_CHAINS", "NAT_ACTIONS", "NAT_CHAINS_BY_ACTION",
    "OVPN_DIR", "PORT_SPEC_RE", "PROFILE_NAME_RE", "PROTOCOLS_SUPPORTED", "RESERVED_TABLES",
    "RUNTIME_DIR", "SAFE_CIPHER_RE", "SAFE_HOST_RE", "SECRETS_FILE", "STATE_STAMP_FILE",
    "TRAY_CLICK_ACTIONS", "WG_KEY_RE", "_validate_cidr", "_validate_cross_route",
    "_validate_custom_route", "_validate_fwmark", "_validate_host_or_ip",
    "_validate_interface_cidr", "_validate_ipv4", "_validate_mangle_rule",
    "_validate_ports", "_validate_protocol_options", "_validate_table_id",
    "atomic_write_text", "build_export_bundle", "collect_all_mangle_rules",
    "collect_quick_cross_routes", "default_config", "iface_for_profile",
    "load_config", "load_secrets", "merge_configs_for_import",
    "migrate_legacy_l2tp_config", "parse_import_bundle", "rebuild_subnets_from_lists", "save_config",
    "save_secrets", "validate_config", "validate_secrets",
]
