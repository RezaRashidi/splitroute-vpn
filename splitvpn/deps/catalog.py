"""OS detection and protocol binary/apt package checks."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

PROTOCOL_DEPS: dict[str, dict[str, Any]] = {
    "core": {
        "label": "Core Routing & NAT (iproute2, iptables)",
        "binaries": ["ip", "iptables"],
        "apt_packages": ["iproute2", "iptables"],
    },
    "l2tp": {
        "label": "L2TP / IPsec (strongSwan, xl2tpd, pppd)",
        "binaries": ["ipsec", "xl2tpd", "pppd"],
        "apt_packages": ["strongswan", "xl2tpd", "ppp"],
    },
    "wireguard": {
        "label": "WireGuard (wireguard-tools)",
        "binaries": ["wg"],
        "apt_packages": ["wireguard-tools"],
    },
    "openvpn": {
        "label": "OpenVPN (openvpn)",
        "binaries": ["openvpn"],
        "apt_packages": ["openvpn"],
    },
    "pptp": {
        "label": "PPTP (pptp-linux, pppd)",
        "binaries": ["pptp", "pppd"],
        "apt_packages": ["pptp-linux", "ppp"],
    },
}


def detect_os_family(os_release_path: Path = Path("/etc/os-release")) -> dict[str, Any]:
    """Detect OS ID/family and whether Debian/Ubuntu apt-get installation is supported."""
    info: dict[str, str] = {}
    if os_release_path.exists():
        for line in os_release_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                info[k.strip()] = v.strip().strip('"').strip("'")
    os_id = info.get("ID", "unknown").lower()
    id_like = info.get("ID_LIKE", "").lower().split()
    is_debian = os_id in ("debian", "ubuntu", "linuxmint", "pop", "kali", "raspbian") or any(
        tok in ("debian", "ubuntu") for tok in id_like
    )
    has_apt = shutil.which("apt-get") is not None
    return {
        "id": os_id,
        "pretty_name": info.get("PRETTY_NAME", os_id),
        "is_debian_ubuntu": is_debian and has_apt,
        "has_apt": has_apt,
    }


def check_protocol_deps(protocol: str) -> dict[str, Any]:
    """Check binary availability and required apt packages for one protocol."""
    key = protocol.strip().lower()
    if key not in PROTOCOL_DEPS:
        raise ValueError(f"Unknown protocol dependency key: {protocol}")
    spec = PROTOCOL_DEPS[key]
    missing_bins = [b for b in spec["binaries"] if shutil.which(b) is None]
    pkgs = list(spec["apt_packages"])
    return {
        "protocol": key,
        "label": spec["label"],
        "installed": len(missing_bins) == 0,
        "binaries": list(spec["binaries"]),
        "missing_binaries": missing_bins,
        "apt_packages": pkgs,
        "manual_command": f"sudo apt-get update && sudo apt-get install -y {' '.join(pkgs)}",
    }


def check_all_deps() -> dict[str, Any]:
    """Return full OS + per-protocol dependency inventory."""
    return {
        "os": detect_os_family(),
        "protocols": {k: check_protocol_deps(k) for k in ("core", "l2tp", "wireguard", "openvpn", "pptp")},
    }
