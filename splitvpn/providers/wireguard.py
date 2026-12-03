"""Kernel WireGuard provider (strictly Table=off / zero default-route hijack)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

from ..config import iface_for_profile
from ..logger import log_entry, run_logged
from . import resolve_endpoint_ipv4, trace_step
from .wg_parser import credentials_ready, parse_wg_conf, render_wg_strip_conf


def connect(
    name: str, prof: dict[str, Any], sec: dict[str, str], cfg: dict[str, Any], *, uplink_src: str | None = None
) -> dict[str, Any]:
    """Create kernel wgN interface directly without wg-quick default route changes."""
    iface, opts = iface_for_profile(prof), prof["options"]
    trace_step(name, "handshake", "running", "Configuring WireGuard peer & keys...")
    endpoint_ip = resolve_endpoint_ipv4(prof["server"])
    wg_conf = render_wg_strip_conf(prof, sec, endpoint_ip)

    if Path(f"/sys/class/net/{iface}").exists():
        run_logged(["ip", "link", "del", "dev", iface], check=False, profile=name, category="wireguard")
    run_logged(["ip", "link", "add", "dev", iface, "type", "wireguard"], check=True, profile=name, category="wireguard")

    fd, tmp_name = tempfile.mkstemp(prefix=f".wg-{name}.", dir="/run")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(wg_conf)
        os.chmod(tmp_path, 0o600)
        run_logged(["wg", "setconf", iface, str(tmp_path)], check=True, profile=name, category="wireguard")
    except Exception:
        run_logged(["ip", "link", "del", "dev", iface], check=False, profile=name, category="wireguard")
        raise
    finally:
        tmp_path.unlink(missing_ok=True)

    run_logged(["ip", "-4", "addr", "replace", opts["address_cidr"], "dev", iface], check=True, profile=name, category="wireguard")
    run_logged(["ip", "link", "set", "dev", iface, "mtu", str(opts.get("mtu", 1420)), "up"], check=True, profile=name, category="wireguard")
    local_ip = opts["address_cidr"].split("/", 1)[0]
    trace_step(name, "handshake", "ok", f"Peer {endpoint_ip}:{opts['endpoint_port']}")
    trace_step(name, "iface", "ok", f"{iface} ({local_ip})")
    log_entry("INFO", "wireguard", f"Connected {iface} ({local_ip}) -> {endpoint_ip}:{opts['endpoint_port']}", profile=name)
    return {"ok": True, "iface": iface, "local_ip": local_ip, "resolved_ip": endpoint_ip}


def disconnect(name: str, prof: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
    iface = iface_for_profile(prof)
    if Path(f"/sys/class/net/{iface}").exists():
        run_logged(["ip", "link", "del", "dev", iface], check=False, profile=name, category="wireguard")
    return {"ok": True, "iface": iface}


__all__ = ["connect", "credentials_ready", "disconnect", "parse_wg_conf", "render_wg_strip_conf"]
