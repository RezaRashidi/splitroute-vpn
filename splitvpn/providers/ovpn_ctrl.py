"""OpenVPN connect, disconnect, and orphan daemon cleanup."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ..config import RUNTIME_DIR, iface_for_profile
from ..logger import log_entry, run_logged
from . import trace_step
from .ovpn_parser import auth_file, conf_file, sync_system_configs
from .proc_utils import find_orphan_pids, get_iface_addr, terminate_pid

OVPN_HOOK_SCRIPT = "/opt/splitvpn/scripts/ovpn-hook"


def _pid_file(name: str) -> Path:
    return RUNTIME_DIR / f"ovpn-{name}.pid"


def _find_orphan_ovpn_pids(name: str, iface: str) -> list[int]:
    return find_orphan_pids("openvpn", f"splitvpn-ovpn-{name}", extra_pair=("--dev", iface))


def connect(
    name: str, prof: dict[str, Any], sec: dict[str, str], cfg: dict[str, Any], *, uplink_src: str | None = None
) -> dict[str, Any]:
    """Launch isolated OpenVPN daemon refusing server gateway/DNS pushes."""
    iface = iface_for_profile(prof)
    conf_path = conf_file(name)
    if not conf_path.exists():
        sync_system_configs(cfg, {name: sec})
    if not conf_path.exists():
        return {"ok": False, "error": "OpenVPN config file missing — import an .ovpn profile first"}

    disconnect(name, prof)
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    pid_path, log_path = _pid_file(name), RUNTIME_DIR / f"ovpn-{name}.log"
    cmd = [
        "openvpn", "--config", str(conf_path), "--dev-type", "tun", "--dev", iface,
        "--route-nopull", "--pull-filter", "ignore", "redirect-gateway",
        "--pull-filter", "ignore", "dhcp-option", "--pull-filter", "ignore", "route-ipv6",
        "--writepid", str(pid_path), "--log", str(log_path), "--daemon", f"splitvpn-ovpn-{name}",
    ]
    if prof["options"].get("use_user_pass", True) and auth_file(name).exists():
        cmd.extend(["--auth-user-pass", str(auth_file(name))])
    if Path(OVPN_HOOK_SCRIPT).exists():
        cmd.extend(["--script-security", "2", "--setenv", "SPLITVPN_PROFILE", name, "--up", OVPN_HOOK_SCRIPT, "--down", OVPN_HOOK_SCRIPT])

    trace_step(name, "handshake", "running", "Launching OpenVPN daemon...")
    res = run_logged(cmd, check=False, timeout=15, profile=name, category="openvpn")
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "openvpn failed to start").strip().splitlines()[-1]
        trace_step(name, "handshake", "failed", err)
        return {"ok": False, "error": err}
    trace_step(name, "handshake", "ok", "OpenVPN daemon started")
    trace_step(name, "iface", "running", f"Waiting for {iface} (TLS & IP)...")

    deadline, local_ip = time.monotonic() + 22.0, None
    while time.monotonic() < deadline:
        local_ip, _ = get_iface_addr(iface)
        if local_ip:
            break
        time.sleep(0.4)
    if not local_ip:
        disconnect(name, prof)
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines() if log_path.exists() else []
        tail = lines[-1] if lines else ""
        err = f"Timed out waiting for {iface}" + (f": {tail}" if tail else "")
        trace_step(name, "iface", "failed", err)
        return {"ok": False, "error": err}

    trace_step(name, "iface", "ok", f"{iface} ({local_ip})")
    log_entry("INFO", "openvpn", f"Connected {iface} ({local_ip})", profile=name)
    return {"ok": True, "iface": iface, "local_ip": local_ip}


def disconnect(name: str, prof: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
    iface, pid_path, killed = iface_for_profile(prof), _pid_file(name), set()
    if pid_path.exists():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            if pid > 0:
                terminate_pid(pid)
                killed.add(pid)
        except (ValueError, OSError):
            pass
        pid_path.unlink(missing_ok=True)
    for orphan in _find_orphan_ovpn_pids(name, iface):
        if orphan not in killed:
            terminate_pid(orphan)
    if Path(f"/sys/class/net/{iface}").exists():
        run_logged(["ip", "link", "del", "dev", iface], check=False, profile=name, category="openvpn", log_success=False)
    return {"ok": True, "iface": iface}
