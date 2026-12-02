"""Isolated PPTP provider (pppd + pptp with nodefaultroute, no DNS hijack)."""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path
from typing import Any

from ..config import RUNTIME_DIR, atomic_write_text, iface_for_profile
from ..logger import log_entry, run_logged
from ..net import parse_iface_ipv4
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
        f"unit {prof['unit']}",
        f"ipparam {name}",
        f'name "{escape_double_quoted(username)}"',
        f"remotename splitvpn-{name}",
        "noauth",
        "nodefaultroute",
        "noipdefault",
        "ipcp-accept-local",
        "ipcp-accept-remote",
        "nobsdcomp",
        "nodeflate",
        "lock",
        f"mtu {routing['mtu']}",
        f"mru {routing['mru']}",
        "lcp-echo-interval 15",
        "lcp-echo-failure 4",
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
        username = secrets.get(name, {}).get("username", "")
        atomic_write_text(peer_file, render_pptp_peer(name, prof, username, cfg["routing"]), mode=0o640)
    for stale in PEERS_DIR.glob("splitvpn-pptp-*"):
        if stale not in active:
            stale.unlink(missing_ok=True)


def _pid_file(iface: str) -> Path:
    return Path(f"/var/run/{iface}.pid")


def _get_addr(iface: str) -> tuple[str | None, str | None]:
    if not Path(f"/sys/class/net/{iface}").exists():
        return None, None
    res = run_logged(["ip", "-4", "-o", "addr", "show", "dev", iface], check=False, log_success=False)
    return parse_iface_ipv4(res.stdout) if res.returncode == 0 else (None, None)


def connect(
    name: str,
    prof: dict[str, Any],
    sec: dict[str, str],
    cfg: dict[str, Any],
    *,
    uplink_src: str | None = None,
) -> dict[str, Any]:
    iface = iface_for_profile(prof)
    peer_name = f"splitvpn-pptp-{name}"
    if not (PEERS_DIR / peer_name).exists():
        sync_system_configs(cfg, {name: sec})

    res = run_logged(["pppd", "call", peer_name], check=False, timeout=15, profile=name, category="pptp")
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "pppd call failed").strip().splitlines()[-1]
        return {"ok": False, "error": err}

    deadline = time.monotonic() + 20.0
    local_ip = None
    while time.monotonic() < deadline:
        local_ip, _ = _get_addr(iface)
        if local_ip:
            break
        time.sleep(0.4)

    if not local_ip:
        disconnect(name, prof)
        return {"ok": False, "error": f"Timed out waiting for {iface} (PPTP auth or GRE blocked)"}

    log_entry("INFO", "pptp", f"Connected {iface} ({local_ip})", profile=name)
    return {"ok": True, "iface": iface, "local_ip": local_ip}


def _find_orphan_pptp_pids(name: str) -> list[int]:
    pids: list[int] = []
    peer_name = f"splitvpn-pptp-{name}"
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
            parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
            if parts and "pppd" in Path(parts[0]).name and peer_name in parts:
                pids.append(int(entry.name))
        except OSError:
            continue
    return pids


def _terminate_pid(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline and Path(f"/proc/{pid}").exists():
            time.sleep(0.2)
        if Path(f"/proc/{pid}").exists():
            os.kill(pid, signal.SIGKILL)
    except (ValueError, ProcessLookupError, OSError):
        pass


def disconnect(name: str, prof: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
    iface = iface_for_profile(prof)
    pid_path = _pid_file(iface)
    killed: set[int] = set()
    if pid_path.exists():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            if pid > 0:
                _terminate_pid(pid)
                killed.add(pid)
        except (ValueError, OSError):
            pass
        pid_path.unlink(missing_ok=True)
    for orphan in _find_orphan_pptp_pids(name):
        if orphan not in killed:
            _terminate_pid(orphan)
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    return {"ok": True, "iface": iface}
