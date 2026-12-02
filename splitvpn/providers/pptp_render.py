"""PPTP peer file rendering & credentials checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import atomic_write_text
from . import escape_double_quoted

PEERS_DIR = Path("/etc/ppp/peers")


def credentials_ready(prof: dict[str, Any], sec: dict[str, str]) -> tuple[bool, str]:
    if not sec.get("username") or not sec.get("password"):
        return False, "Missing PPTP username or password"
    return True, ""


def render_pptp_peer(name: str, prof: dict[str, Any], username: str, routing: dict[str, Any]) -> str:
    opts = prof["options"]
    lines = [
        "# Managed by SplitRoute VPN",
        f'pty "pptp {prof["server"]} --nolaunchpppd"',
        f"unit {prof['unit']}", f"ipparam {name}",
        f'name "{escape_double_quoted(username)}"', f"remotename splitvpn-{name}",
        "noauth", "nodefaultroute", "noipdefault", "ipcp-accept-local", "ipcp-accept-remote",
        "nobsdcomp", "nodeflate", "lock",
        f"mtu {routing['mtu']}", f"mru {routing['mru']}",
        "lcp-echo-interval 15", "lcp-echo-failure 4",
    ]
    if opts.get("refuse_eap", True):
        lines.append("refuse-eap")
    if opts.get("require_mppe", True):
        lines.append("require-mppe-128")
    lines.append("")
    return "\n".join(lines)


def sync_system_configs(cfg: dict[str, Any], secrets: dict[str, dict[str, str]]) -> None:
    if not PEERS_DIR.exists():
        return
    active: set[Path] = set()
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] != "pptp" or not prof["enabled"]:
            continue
        peer_file = PEERS_DIR / f"splitvpn-pptp-{name}"
        active.add(peer_file)
        atomic_write_text(peer_file, render_pptp_peer(name, prof, secrets.get(name, {}).get("username", ""), cfg["routing"]), mode=0o640)
    for stale in PEERS_DIR.glob("splitvpn-pptp-*"):
        if stale not in active:
            stale.unlink(missing_ok=True)
