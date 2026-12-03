"""Isolated PPTP provider (pppd + pptp with nodefaultroute)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ..config import RUNTIME_DIR, iface_for_profile
from ..logger import log_entry, run_logged
from . import trace_step
from .pptp_render import PEERS_DIR, credentials_ready, render_pptp_peer, sync_system_configs
from .proc_utils import find_orphan_pids, get_iface_addr, terminate_pid


def _pid_file(iface: str) -> Path:
    return Path(f"/var/run/{iface}.pid")


def _find_orphan_pptp_pids(name: str) -> list[int]:
    return find_orphan_pids("pppd", f"splitvpn-pptp-{name}")


def connect(
    name: str, prof: dict[str, Any], sec: dict[str, str], cfg: dict[str, Any], *, uplink_src: str | None = None
) -> dict[str, Any]:
    iface, peer_name = iface_for_profile(prof), f"splitvpn-pptp-{name}"
    if not (PEERS_DIR / peer_name).exists():
        sync_system_configs(cfg, {name: sec})

    trace_step(name, "handshake", "running", "Dialing PPTP peer...")
    res = run_logged(["pppd", "call", peer_name], check=False, timeout=15, profile=name, category="pptp")
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "pppd call failed").strip().splitlines()[-1]
        trace_step(name, "handshake", "failed", err)
        return {"ok": False, "error": err}
    trace_step(name, "handshake", "ok", "pppd session launched")
    trace_step(name, "iface", "running", f"Waiting for {iface}...")

    deadline, local_ip = time.monotonic() + 20.0, None
    while time.monotonic() < deadline:
        local_ip, _ = get_iface_addr(iface)
        if local_ip:
            break
        time.sleep(0.4)
    if not local_ip:
        disconnect(name, prof)
        err = f"Timed out waiting for {iface} (PPTP auth or GRE blocked)"
        trace_step(name, "iface", "failed", err)
        return {"ok": False, "error": err}

    trace_step(name, "iface", "ok", f"{iface} ({local_ip})")
    log_entry("INFO", "pptp", f"Connected {iface} ({local_ip})", profile=name)
    return {"ok": True, "iface": iface, "local_ip": local_ip}


def disconnect(name: str, prof: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
    iface, pid_path, killed = iface_for_profile(prof), _pid_file(iface_for_profile(prof)), set()
    if pid_path.exists():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            if pid > 0:
                terminate_pid(pid)
                killed.add(pid)
        except (ValueError, OSError):
            pass
        pid_path.unlink(missing_ok=True)
    for orphan in _find_orphan_pptp_pids(name):
        if orphan not in killed:
            terminate_pid(orphan)
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    return {"ok": True, "iface": iface}


__all__ = ["PEERS_DIR", "_find_orphan_pptp_pids", "connect", "credentials_ready", "disconnect", "render_pptp_peer", "sync_system_configs"]
