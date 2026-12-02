"""Isolated OpenVPN provider (--route-nopull + ignore redirect-gateway & dhcp-option)."""

from __future__ import annotations

import os
import re
import signal
import time
from pathlib import Path
from typing import Any

from ..config import OVPN_DIR, RUNTIME_DIR, atomic_write_text, iface_for_profile
from ..logger import log_entry, run_logged
from ..net import parse_iface_ipv4

OVPN_HOOK_SCRIPT = "/opt/splitvpn/scripts/ovpn-hook"

_STRIP_DIRECTIVES = re.compile(
    r"^\s*(redirect-gateway|redirect-private|route\b|route-ipv6|dhcp-option|block-outside-dns|dev\b|dev-node\b|daemon\b|up\b|down\b|auth-user-pass\b|script-security\b|writepid\b)",
    re.IGNORECASE,
)
_REMOTE_RE = re.compile(r"^\s*remote\s+(\S+)(?:\s+(\d+))?(?:\s+(\S+))?", re.IGNORECASE)


def credentials_ready(prof: dict[str, Any], sec: dict[str, str]) -> tuple[bool, str]:
    if not sec.get("ovpn_config", "").strip():
        return False, "Missing imported .ovpn configuration"
    if prof["options"].get("use_user_pass", True):
        if not sec.get("username") or not sec.get("password"):
            return False, "Missing OpenVPN username/password (or disable user/pass auth)"
    return True, ""


def parse_and_sanitize_ovpn(raw_text: str) -> dict[str, Any]:
    """Extract remote host/port/proto and strip directives that could hijack system routing/DNS."""
    server = ""
    port = 1194
    proto = "udp"
    use_user_pass = False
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

        if re.match(r"^\s*auth-user-pass\b", raw_line, re.IGNORECASE):
            use_user_pass = True
        rem_m = _REMOTE_RE.match(raw_line)
        if rem_m and not server:
            server = rem_m.group(1)
            if rem_m.group(2):
                port = int(rem_m.group(2))
            if rem_m.group(3):
                proto = rem_m.group(3).lower()
        proto_m = re.match(r"^\s*proto\s+(\S+)", raw_line, re.IGNORECASE)
        if proto_m:
            proto = proto_m.group(1).lower()

        if _STRIP_DIRECTIVES.match(raw_line):
            cleaned_lines.append(f"# stripped-by-splitvpn: {raw_line}")
        else:
            cleaned_lines.append(raw_line)

    return {
        "server": server,
        "options": {
            "port": port,
            "proto": proto if proto in ("udp", "tcp", "tcp-client") else "udp",
            "use_user_pass": use_user_pass,
            "has_inline_config": True,
        },
        "sanitized_ovpn": "\n".join(cleaned_lines) + "\n",
    }


def _pid_file(name: str) -> Path:
    return RUNTIME_DIR / f"ovpn-{name}.pid"


def _conf_file(name: str) -> Path:
    return OVPN_DIR / f"{name}.ovpn"


def _auth_file(name: str) -> Path:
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
        parsed = parse_and_sanitize_ovpn(raw_ovpn)
        cf = _conf_file(name)
        atomic_write_text(cf, parsed["sanitized_ovpn"], mode=0o600)
        active.add(cf)

        af = _auth_file(name)
        if prof["options"].get("use_user_pass", True):
            u = secrets.get(name, {}).get("username", "")
            p = secrets.get(name, {}).get("password", "")
            atomic_write_text(af, f"{u}\n{p}\n", mode=0o600)
            active.add(af)
        elif af.exists():
            af.unlink(missing_ok=True)

    if OVPN_DIR.exists():
        for stale in OVPN_DIR.iterdir():
            if stale not in active:
                stale.unlink(missing_ok=True)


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
    """Launch isolated OpenVPN daemon refusing server gateway/DNS pushes."""
    iface = iface_for_profile(prof)
    conf_path = _conf_file(name)
    if not conf_path.exists():
        sync_system_configs(cfg, {name: sec})
    if not conf_path.exists():
        return {"ok": False, "error": "OpenVPN config file missing — import an .ovpn profile first"}

    disconnect(name, prof)
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    pid_path = _pid_file(name)
    log_path = RUNTIME_DIR / f"ovpn-{name}.log"

    cmd = [
        "openvpn",
        "--config", str(conf_path),
        "--dev-type", "tun",
        "--dev", iface,
        "--route-nopull",
        "--pull-filter", "ignore", "redirect-gateway",
        "--pull-filter", "ignore", "dhcp-option",
        "--pull-filter", "ignore", "route-ipv6",
        "--writepid", str(pid_path),
        "--log", str(log_path),
        "--daemon", f"splitvpn-ovpn-{name}",
    ]
    if prof["options"].get("use_user_pass", True) and _auth_file(name).exists():
        cmd.extend(["--auth-user-pass", str(_auth_file(name))])
    if Path(OVPN_HOOK_SCRIPT).exists():
        cmd.extend([
            "--script-security", "2",
            "--setenv", "SPLITVPN_PROFILE", name,
            "--up", OVPN_HOOK_SCRIPT,
            "--down", OVPN_HOOK_SCRIPT,
        ])

    res = run_logged(cmd, check=False, timeout=15, profile=name, category="openvpn")
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "openvpn failed to start").strip().splitlines()[-1]
        return {"ok": False, "error": err}

    deadline = time.monotonic() + 22.0
    local_ip = None
    while time.monotonic() < deadline:
        local_ip, _ = _get_addr(iface)
        if local_ip:
            break
        time.sleep(0.4)

    if not local_ip:
        disconnect(name, prof)
        tail = ""
        if log_path.exists():
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            tail = lines[-1] if lines else ""
        return {"ok": False, "error": f"Timed out waiting for {iface}" + (f": {tail}" if tail else "")}

    log_entry("INFO", "openvpn", f"Connected {iface} ({local_ip})", profile=name)
    return {"ok": True, "iface": iface, "local_ip": local_ip}


def _find_orphan_ovpn_pids(name: str, iface: str) -> list[int]:
    pids: list[int] = []
    marker_daemon = f"splitvpn-ovpn-{name}"
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
            parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
            if not parts or "openvpn" not in Path(parts[0]).name:
                continue
            if marker_daemon in parts or ("--dev" in parts and iface in parts):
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
    pid_path = _pid_file(name)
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
    for orphan in _find_orphan_ovpn_pids(name, iface):
        if orphan not in killed:
            _terminate_pid(orphan)
    if Path(f"/sys/class/net/{iface}").exists():
        run_logged(["ip", "link", "del", "dev", iface], check=False, profile=name, category="openvpn", log_success=False)
    return {"ok": True, "iface": iface}
