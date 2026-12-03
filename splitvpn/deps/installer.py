"""On-demand Debian/Ubuntu apt-get package installer with manual fallback."""

from __future__ import annotations

import os
import sys
from typing import Any

from ..logger import log_entry, run_logged
from .catalog import PROTOCOL_DEPS, check_protocol_deps, detect_os_family, invalidate_deps_cache


def _deps_pkg() -> Any:
    return sys.modules.get("splitvpn.deps")


def install_protocol_deps(target: str) -> dict[str, Any]:
    """Install required Debian/Ubuntu packages via apt-get, returning manual fallback on error."""
    pkg = _deps_pkg()
    detect_fn = getattr(pkg, "detect_os_family", detect_os_family)
    os_info = detect_fn()
    cleaned = target.strip().lower()
    keys = ["core", "l2tp", "wireguard", "openvpn", "pptp"] if cleaned == "all" else [cleaned]
    for k in keys:
        if k not in PROTOCOL_DEPS:
            raise ValueError(f"Unsupported protocol for install: {k}")

    packages: list[str] = []
    for k in keys:
        for item in PROTOCOL_DEPS[k]["apt_packages"]:
            if item not in packages:
                packages.append(item)

    manual_cmd = f"sudo apt-get update && sudo apt-get install -y {' '.join(packages)}"
    if not os_info["is_debian_ubuntu"]:
        msg = (
            f"Automatic package installation is currently supported only on Debian/Ubuntu "
            f"(detected: {os_info['pretty_name']}). Please install manually: {manual_cmd}"
        )
        log_entry("ERROR", "deps", msg)
        return {"ok": False, "error": msg, "manual_command": manual_cmd, "packages": packages}

    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    try:
        log_entry("INFO", "deps", f"Installing packages for {cleaned}: {' '.join(packages)}")
        upd = run_logged(["apt-get", "update"], check=False, timeout=120, category="deps", env=env)
        if upd.returncode != 0:
            err = (upd.stderr or upd.stdout or "apt-get update failed").strip().splitlines()[-1]
            msg = f"Package index update failed ({err}). Install manually with: {manual_cmd}"
            log_entry("ERROR", "deps", msg)
            return {"ok": False, "error": msg, "manual_command": manual_cmd, "packages": packages}

        inst = run_logged(
            ["apt-get", "install", "-y", "--no-install-recommends", *packages],
            check=False, timeout=300, category="deps", env=env,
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

    invalidate_deps_cache()
    status_after = {k: check_protocol_deps(k) for k in keys}
    if not all(v["installed"] for v in status_after.values()):
        msg = f"Packages installed but binaries still missing. Verify manually: {manual_cmd}"
        log_entry("ERROR", "deps", msg)
        return {"ok": False, "error": msg, "manual_command": manual_cmd, "status": status_after}

    log_entry("INFO", "deps", f"Successfully installed dependencies for {cleaned}")
    return {"ok": True, "packages": packages, "manual_command": manual_cmd, "status": status_after}
