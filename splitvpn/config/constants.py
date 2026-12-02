"""Shared configuration paths, limits, regexes, and protocol defaults."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

CONFIG_DIR = Path(os.environ.get("SPLITVPN_CONFIG_DIR", "/etc/splitvpn"))
CONFIG_FILE = CONFIG_DIR / "config.json"
SECRETS_FILE = CONFIG_DIR / "secrets.json"
OVPN_DIR = CONFIG_DIR / "ovpn"
RUNTIME_DIR = Path(os.environ.get("SPLITVPN_RUNTIME_DIR", "/run/splitvpn"))
STATE_STAMP_FILE = RUNTIME_DIR / "state-stamp"
DESIRED_STATE_FILE = RUNTIME_DIR / "desired.json"

PROTOCOLS_SUPPORTED = ("l2tp", "wireguard", "openvpn", "pptp")
PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")
SAFE_CIPHER_RE = re.compile(r"^[a-zA-Z0-9_.,!:-]+$")
SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")
PORT_SPEC_RE = re.compile(r"^\d{1,5}(:\d{1,5})?(,\d{1,5}(:\d{1,5})?)*$")
WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42,44}={0,2}$")

RESERVED_TABLES = {220, 253, 254, 255, 2022}
MANGLE_CHAINS = {"OUTPUT", "PREROUTING", "POSTROUTING", "FORWARD"}
NAT_CHAINS_BY_ACTION = {
    "NETMAP": {"OUTPUT", "PREROUTING", "POSTROUTING"},
    "MASQUERADE": {"POSTROUTING"},
    "SNAT": {"POSTROUTING"},
}
MANGLE_ACTIONS = {"MARK", "TCPMSS", "TTL", "DSCP"}
NAT_ACTIONS = {"NETMAP", "MASQUERADE", "SNAT"}
L4_PROTOCOLS = {"all", "tcp", "udp", "icmp"}
TRAY_CLICK_ACTIONS = {"toggle_all", "open_gui", "toggle_profile", "open_menu", "verify"}

DEFAULT_IKE = "aes256-sha1-modp1024,aes128-sha1-modp1024,aes256-sha256-modp2048,3des-sha1-modp1024"
DEFAULT_ESP = "aes256-sha1,aes128-sha1,aes256-sha256,3des-sha1"


def iface_for_profile(prof: dict[str, Any]) -> str:
    """Return deterministic kernel interface name for any supported protocol."""
    proto = str(prof.get("protocol", "l2tp")).lower()
    unit = int(prof["unit"])
    if proto == "wireguard":
        return f"wg{unit}"
    if proto == "openvpn":
        return f"ovpn{unit}"
    return f"ppp{unit}"
