"""Shared interface IP lookup and orphan daemon cleanup across VPN providers."""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path

from ..logger import run_logged
from ..net import parse_iface_ipv4


def get_iface_addr(iface: str) -> tuple[str | None, str | None]:
    """Return (local_ip, peer_ip) for a live network interface."""
    if not Path(f"/sys/class/net/{iface}").exists():
        return None, None
    res = run_logged(["ip", "-4", "-o", "addr", "show", "dev", iface], check=False, log_success=False)
    return parse_iface_ipv4(res.stdout) if res.returncode == 0 else (None, None)


def find_orphan_pids(binary_substr: str, marker: str, extra_pair: tuple[str, str] | None = None) -> list[int]:
    """Scan /proc for stray VPN daemon PIDs matching binary and marker tokens."""
    pids: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
            parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
            if not parts or binary_substr not in Path(parts[0]).name:
                continue
            matched = marker in parts or (extra_pair is not None and extra_pair[0] in parts and extra_pair[1] in parts)
            if matched:
                pids.append(int(entry.name))
        except OSError:
            continue
    return pids


def terminate_pid(pid: int) -> None:
    """Gracefully SIGTERM a PID, escalating to SIGKILL after 4s."""
    try:
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline and Path(f"/proc/{pid}").exists():
            time.sleep(0.2)
        if Path(f"/proc/{pid}").exists():
            os.kill(pid, signal.SIGKILL)
    except (ValueError, ProcessLookupError, OSError):
        pass
