"""Debian/Ubuntu protocol dependency detection and on-demand apt installer."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

from .logger import log_entry, run_logged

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
    os_info = detect_os_family()
    protocols = {k: check_protocol_deps(k) for k in ("core", "l2tp", "wireguard", "openvpn", "pptp")}
    return {
        "os": os_info,
        "protocols": protocols,
    }


def install_protocol_deps(target: str) -> dict[str, Any]:
    """Install required Debian/Ubuntu packages via apt-get, returning manual fallback on error."""
    os_info = detect_os_family()
    cleaned = target.strip().lower()
    keys = ["core", "l2tp", "wireguard", "openvpn", "pptp"] if cleaned == "all" else [cleaned]
    for k in keys:
        if k not in PROTOCOL_DEPS:
            raise ValueError(f"Unsupported protocol for install: {k}")

    packages: list[str] = []
    for k in keys:
        for pkg in PROTOCOL_DEPS[k]["apt_packages"]:
            if pkg not in packages:
                packages.append(pkg)

    manual_cmd = f"sudo apt-get update && sudo apt-get install -y {' '.join(packages)}"

    if not os_info["is_debian_ubuntu"]:
        msg = (
            f"Automatic package installation is currently supported only on Debian/Ubuntu "
            f"(detected: {os_info['pretty_name']}). Please install manually: {manual_cmd}"
        )
        log_entry("ERROR", "deps", msg)
        return {
            "ok": False,
            "error": msg,
            "manual_command": manual_cmd,
            "packages": packages,
        }

    env = dict(os.environ)
    env["DEBIAN_FRONTEND"] = "noninteractive"

    try:
        log_entry("INFO", "deps", f"Installing packages for {cleaned}: {' '.join(packages)}")
        upd = run_logged(
            ["apt-get", "update"],
            check=False,
            timeout=120,
            category="deps",
            env=env,
        )
        if upd.returncode != 0:
            err = (upd.stderr or upd.stdout or "apt-get update failed").strip().splitlines()[-1]
            msg = f"Package index update failed ({err}). Install manually with: {manual_cmd}"
            log_entry("ERROR", "deps", msg)
            return {"ok": False, "error": msg, "manual_command": manual_cmd, "packages": packages}

        inst = run_logged(
            ["apt-get", "install", "-y", "--no-install-recommends", *packages],
            check=False,
            timeout=300,
            category="deps",
            env=env,
        )
        if inst.returncode != 0:
            err = (inst.stderr or inst.stdout or "apt-get install failed").strip().splitlines()[-1]
            msg = f"Package installation failed ({err}). Install manually with: {manual_cmd}"
            log_entry("ERROR", "deps", msg)
            return {"ok": False, "error": msg, "manual_command": manual_cmd, "packages": packages}
    except Exception as exc:
        msg = f"Installation error ({exc}). Install manually with: {manual_cmd}"
        log_entry("ERROR", "deps", msg)
        return {"ok": False, "error": msg, "manual_command": manual_cmd, "packages": packages}

    status_after = {k: check_protocol_deps(k) for k in keys}
    all_ok = all(v["installed"] for v in status_after.values())
    if not all_ok:
        msg = f"Packages installed but binaries still missing. Verify manually: {manual_cmd}"
        log_entry("ERROR", "deps", msg)
        return {"ok": False, "error": msg, "manual_command": manual_cmd, "status": status_after}

    log_entry("INFO", "deps", f"Successfully installed dependencies for {cleaned}")
    return {
        "ok": True,
        "packages": packages,
        "manual_command": manual_cmd,
        "status": status_after,
    }
