"""OpenVPN config sanitization & secret/auth file sync."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..config import OVPN_DIR, atomic_write_text

_STRIP_DIRECTIVES = re.compile(
    r"^\s*(?:--)?("
    r"redirect-gateway|redirect-private|route\b|route-ipv6|dhcp-option|block-outside-dns|"
    r"dev\b|dev-node\b|daemon\b|writepid\b|auth-user-pass\b|script-security\b|"
    r"up\b|down\b|up-restart\b|up-delay\b|down-pre\b|route-up\b|route-pre-down\b|"
    r"tls-verify\b|ipchange\b|learn-address\b|client-connect\b|client-disconnect\b|"
    r"auth-user-pass-verify\b|plugin\b|config\b|log\b|log-append\b|status\b|"
    r"management\b|cd\b|chroot\b|user\b|group\b|setenv\b|setenv-safe\b|askpass\b|tmp-dir\b"
    r")",
    re.IGNORECASE,
)
_REMOTE_RE = re.compile(r"^\s*(?:--)?remote\s+(\S+)(?:\s+(\d+))?(?:\s+(\S+))?", re.IGNORECASE)


def credentials_ready(prof: dict[str, Any], sec: dict[str, str]) -> tuple[bool, str]:
    if not sec.get("ovpn_config", "").strip():
        return False, "Missing imported .ovpn configuration"
    if prof["options"].get("use_user_pass", True) and (not sec.get("username") or not sec.get("password")):
        return False, "Missing OpenVPN username/password (or disable user/pass auth)"
    return True, ""


def parse_and_sanitize_ovpn(raw_text: str) -> dict[str, Any]:
    """Extract remote host/port/proto and strip directives that could hijack system routing/DNS."""
    server, port, proto, use_user_pass = "", 1194, "udp", False
    cleaned_lines: list[str] = []
    in_block = False
    for raw_line in raw_text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("<") and not stripped.startswith("</") and stripped.endswith(">"):
            in_block = True
            cleaned_lines.append(raw_line)
            continue
        if stripped.startswith("</") and stripped.endswith(">"):
            in_block = False
            cleaned_lines.append(raw_line)
            continue
        if in_block:
            cleaned_lines.append(raw_line)
            continue
        if re.match(r"^\s*(?:--)?auth-user-pass\b", raw_line, re.IGNORECASE):
            use_user_pass = True
        rem_m = _REMOTE_RE.match(raw_line)
        if rem_m and not server:
            server = rem_m.group(1)
            port = int(rem_m.group(2)) if rem_m.group(2) else port
            proto = rem_m.group(3).lower() if rem_m.group(3) else proto
        proto_m = re.match(r"^\s*(?:--)?proto\s+(\S+)", raw_line, re.IGNORECASE)
        if proto_m:
            proto = proto_m.group(1).lower()
        cleaned_lines.append(f"# stripped-by-splitvpn: {raw_line}" if _STRIP_DIRECTIVES.match(raw_line) else raw_line)

    return {
        "server": server,
        "options": {"port": port, "proto": proto if proto in ("udp", "tcp", "tcp-client") else "udp", "use_user_pass": use_user_pass, "has_inline_config": True},
        "sanitized_ovpn": "\n".join(cleaned_lines) + "\n",
    }


def conf_file(name: str) -> Path:
    return OVPN_DIR / f"{name}.ovpn"


def auth_file(name: str) -> Path:
    return OVPN_DIR / f"{name}.auth"


def sync_system_configs(cfg: dict[str, Any], secrets: dict[str, dict[str, str]]) -> None:
    """Write sanitized OpenVPN config + auth files with 0600 permissions."""
    active: set[Path] = set()
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] != "openvpn" or not prof["enabled"]:
            continue
        raw_ovpn = secrets.get(name, {}).get("ovpn_config", "")
        if not raw_ovpn.strip():
            continue
        cf = conf_file(name)
        atomic_write_text(cf, parse_and_sanitize_ovpn(raw_ovpn)["sanitized_ovpn"], mode=0o600)
        active.add(cf)
        af = auth_file(name)
        if prof["options"].get("use_user_pass", True):
            u, p = secrets.get(name, {}).get("username", ""), secrets.get(name, {}).get("password", "")
            atomic_write_text(af, f"{u}\n{p}\n", mode=0o600)
            active.add(af)
        elif af.exists():
            af.unlink(missing_ok=True)
    if OVPN_DIR.exists():
        for stale in OVPN_DIR.iterdir():
            if stale not in active:
                stale.unlink(missing_ok=True)
