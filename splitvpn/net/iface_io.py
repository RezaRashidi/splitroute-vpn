"""Zero-fork Linux ioctl interface IPv4 address lookup."""

from __future__ import annotations

import fcntl
import os
import socket
import struct
import time
from pathlib import Path

_SIOCGIFFLAGS = 0x8913
_SIOCGIFADDR = 0x8915
_SIOCGIFDSTADDR = 0x8917
_IFF_POINTOPOINT = 0x10
_PROC_CACHE: tuple[float, str, str, str] = (0.0, "", "", "")


def read_proc_comms(addr_out: str, rule_out: str) -> str:
    """Read /proc/*/comm without forking ps, cached 30s while addr/rule outputs stay unchanged."""
    global _PROC_CACHE
    now = time.monotonic()
    if (now - _PROC_CACHE[0]) < 30.0 and _PROC_CACHE[1] == addr_out and _PROC_CACHE[2] == rule_out:
        return _PROC_CACHE[3]
    comms: list[str] = []
    try:
        for entry in os.scandir("/proc"):
            if entry.name.isdigit():
                try:
                    with open(f"/proc/{entry.name}/comm", encoding="utf-8", errors="ignore") as f:
                        comms.append(f.read().strip())
                except OSError:
                    pass
    except OSError:
        pass
    out = "\n".join(comms)
    _PROC_CACHE = (now, addr_out, rule_out, out)
    return out


def read_iface_ipv4(iface: str) -> tuple[str | None, str | None]:
    """Read (local_ip, peer_ip) for a live Linux interface via unprivileged ioctl (0 subprocesses)."""
    if not iface or not Path(f"/sys/class/net/{iface}").exists():
        return None, None
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        req = struct.pack("256s", iface[:15].encode("utf-8"))
        local = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, req)[20:24])
        flags = struct.unpack("H", fcntl.ioctl(sock.fileno(), _SIOCGIFFLAGS, req)[16:18])[0]
        peer: str | None = None
        if flags & _IFF_POINTOPOINT:
            try:
                p = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), _SIOCGIFDSTADDR, req)[20:24])
                peer = p if p != local else None
            except OSError:
                peer = None
        return local, peer
    except OSError:
        return None, None
    finally:
        sock.close()
