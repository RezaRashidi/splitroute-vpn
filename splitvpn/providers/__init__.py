"""Protocol provider registry and common helpers."""

from __future__ import annotations

import ipaddress
import re
import socket
from pathlib import Path
from typing import Any

from ..config import atomic_write_text

MARKER_BEGIN = "# BEGIN SPLITVPN"
MARKER_END = "# END SPLITVPN"


def resolve_endpoint_ipv4(server: str) -> str:
    """Resolve an endpoint hostname or IPv4 literal to an IPv4 address string."""
    text = server.strip()
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        infos = socket.getaddrinfo(text, None, socket.AF_INET)
        if not infos:
            raise RuntimeError(f"Could not resolve IPv4 address for {text}")
        return str(infos[0][4][0])


def escape_double_quoted(value: str) -> str:
    if any(ch in value for ch in ("\n", "\r", "\x00")):
        raise ValueError("Control characters are not allowed in credentials")
    return value.replace("\\", "\\\\").replace('"', '\\"')


def update_fenced_file(path: Path, block_body: str, mode: int = 0o644) -> None:
    """Replace or append fenced managed section without touching existing lines."""
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    pattern = re.compile(
        rf"^{re.escape(MARKER_BEGIN)}\n.*?^{re.escape(MARKER_END)}\n?",
        re.MULTILINE | re.DOTALL,
    )
    cleaned = pattern.sub("", existing).rstrip()
    managed = f"{MARKER_BEGIN}\n{block_body.rstrip()}\n{MARKER_END}\n" if block_body.strip() else ""
    if cleaned and managed:
        new_text = f"{cleaned}\n\n{managed}"
    elif managed:
        new_text = managed
    else:
        new_text = f"{cleaned}\n" if cleaned else ""
    atomic_write_text(path, new_text, mode=mode)


def get_provider(protocol: str):
    """Return provider module for protocol ('l2tp', 'wireguard', 'openvpn', 'pptp')."""
    from . import l2tp, openvpn, pptp, wireguard

    mapping = {
        "l2tp": l2tp,
        "wireguard": wireguard,
        "openvpn": openvpn,
        "pptp": pptp,
    }
    key = protocol.strip().lower()
    if key not in mapping:
        raise ValueError(f"Unsupported protocol: {protocol}")
    return mapping[key]


def trace_step(name: str, step_id: str, status: str, detail: str = "", *, retry_note: str | None = None) -> None:
    """Safely update live connection trace step from any provider."""
    from ..engine.trace import update_connect_step

    update_connect_step(name, step_id, status, detail, retry_note=retry_note)
