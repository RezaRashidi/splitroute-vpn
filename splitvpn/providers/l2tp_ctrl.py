"""L2TP / L2TP+IPsec connect & disconnect lifecycle."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Any

from ..config import iface_for_profile
from ..logger import log_entry, run_logged
from . import trace_step
from .l2tp_sync import _ensure_service, _xl2tpd_cmd, sync_left_ip
from .proc_utils import get_iface_addr


def credentials_ready(prof: dict[str, Any], sec: dict[str, str]) -> tuple[bool, str]:
    ipsec_on = bool(prof["options"].get("ipsec_enabled", True))
    if not sec.get("username") or not sec.get("password"):
        return False, "Missing username or password"
    if ipsec_on and not sec.get("psk"):
        return False, "Missing IPsec PSK (or disable IPsec for plain L2TP)"
    return True, ""


def connect(
    name: str, prof: dict[str, Any], sec: dict[str, str], cfg: dict[str, Any], *, uplink_src: str | None = None
) -> dict[str, Any]:
    """Bring up an L2TP (IPsec or Plain) tunnel."""
    iface = iface_for_profile(prof)
    ipsec_on = bool(prof["options"].get("ipsec_enabled", True))
    _ensure_service("xl2tpd")
    if ipsec_on:
        trace_step(name, "handshake", "running", "IKEv1 IPsec handshake...")
        _ensure_service("strongswan-starter")
        sync_left_ip(cfg, uplink_src)
        if not Path(f"/sys/class/net/{iface}").exists():
            st = run_logged(["ipsec", "status", f"splitvpn-{name}"], check=False, timeout=5, log_success=False)
            if st.returncode == 0 and f"splitvpn-{name}" in st.stdout:
                run_logged(["ipsec", "down", f"splitvpn-{name}"], check=False, timeout=8, profile=name, category="l2tp", log_success=False)
        try:
            res = run_logged(["ipsec", "up", f"splitvpn-{name}"], check=False, timeout=18, profile=name, category="l2tp")
        except subprocess.TimeoutExpired:
            run_logged(["ipsec", "down", f"splitvpn-{name}"], check=False, timeout=8, profile=name, category="l2tp")
            msg = "IPsec handshake timed out (unreachable peer or PSK/NAT mismatch)"
            trace_step(name, "handshake", "failed", msg)
            return {"ok": False, "error": msg}
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "ipsec up failed").strip().splitlines()[-1]
            trace_step(name, "handshake", "failed", f"IPsec error: {err}")
            return {"ok": False, "error": f"IPsec error: {err}"}
        trace_step(name, "handshake", "ok", "IPsec SA established")
        time.sleep(0.3)
    else:
        trace_step(name, "handshake", "running", "Dialing xl2tpd LAC...")

    _xl2tpd_cmd("connect-lac", name)
    if not ipsec_on:
        trace_step(name, "handshake", "ok", "xl2tpd connect-lac sent")
    trace_step(name, "iface", "running", f"Waiting for {iface} (L2TP/PPP)...")
    deadline, local_ip, retried = time.monotonic() + 20.0, None, False
    while time.monotonic() < deadline:
        local_ip, _ = get_iface_addr(iface)
        if local_ip:
            break
        if not retried and time.monotonic() > (deadline - 11.0):
            retried = True
            trace_step(name, "iface", "retry", f"No {iface} after 9s — retrying connect-lac...", retry_note="xl2tpd connect-lac retried after 9s")
            _xl2tpd_cmd("connect-lac", name)
        time.sleep(0.4)

    if not local_ip:
        _xl2tpd_cmd("disconnect-lac", name)
        if ipsec_on:
            run_logged(["ipsec", "down", f"splitvpn-{name}"], check=False, timeout=10, profile=name, category="l2tp")
        err = f"Timed out waiting for {iface} (L2TP/PPP auth or timeout)"
        trace_step(name, "iface", "failed", err)
        return {"ok": False, "error": err}

    trace_step(name, "iface", "ok", f"{iface} ({local_ip})")
    log_entry("INFO", "l2tp", f"Connected {iface} ({local_ip})", profile=name)
    return {"ok": True, "iface": iface, "local_ip": local_ip}


def disconnect(name: str, prof: dict[str, Any], *, restart_xl2tpd_if_idle: bool = False) -> dict[str, Any]:
    """Tear down an L2TP tunnel cleanly (allowing StopCCN before IPsec teardown)."""
    iface = iface_for_profile(prof)
    was_up = Path(f"/sys/class/net/{iface}").exists()
    _xl2tpd_cmd("disconnect-lac", name)
    if was_up:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and Path(f"/sys/class/net/{iface}").exists():
            time.sleep(0.2)
        time.sleep(1.2)
    if prof["options"].get("ipsec_enabled", True):
        run_logged(["ipsec", "down", f"splitvpn-{name}"], check=False, timeout=15, profile=name, category="l2tp")
    if restart_xl2tpd_if_idle and was_up:
        run_logged(["systemctl", "restart", "xl2tpd"], check=False, timeout=10, category="l2tp", log_success=False)
    return {"ok": True, "iface": iface}
