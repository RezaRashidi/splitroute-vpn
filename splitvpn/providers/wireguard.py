"""Kernel WireGuard provider (strictly Table=off / zero default-route hijack)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

from ..config import iface_for_profile
from ..logger import log_entry, run_logged
from . import resolve_endpoint_ipv4


def credentials_ready(prof: dict[str, Any], sec: dict[str, str]) -> tuple[bool, str]:
    opts = prof["options"]
    if not sec.get("wg_private_key"):
        return False, "Missing WireGuard PrivateKey"
    if not opts.get("peer_public_key"):
        return False, "Missing WireGuard peer PublicKey"
    if not opts.get("address_cidr"):
        return False, "Missing WireGuard local Address CIDR (e.g. 10.66.66.2/32)"
    return True, ""


def parse_wg_conf(raw_text: str) -> dict[str, Any]:
    """Parse a standard wg-quick .conf file into SplitRoute profile options & secrets."""
    section = ""
    iface_kv: dict[str, str] = {}
    peer_kv: dict[str, str] = {}
    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" not in line:
            continue
        k, v = [p.strip() for p in line.split("=", 1)]
        if section == "interface":
            iface_kv[k.lower()] = v
        elif section == "peer":
            peer_kv[k.lower()] = v

    endpoint = peer_kv.get("endpoint", "")
    host, port = "", 51820
    if ":" in endpoint:
        host, port_s = endpoint.rsplit(":", 1)
        port = int(port_s)
    else:
        host = endpoint

    addr_list = [a.strip() for a in iface_kv.get("address", "").split(",") if a.strip() and ":" not in a]
    allowed = [
        a.strip()
        for a in peer_kv.get("allowedips", "").split(",")
        if a.strip() and ":" not in a and a.strip() not in ("0.0.0.0/0",)
    ]
    return {
        "server": host,
        "primary_subnets": allowed,
        "options": {
            "endpoint_port": port,
            "address_cidr": addr_list[0] if addr_list else "",
            "peer_public_key": peer_kv.get("publickey", ""),
            "persistent_keepalive": int(peer_kv.get("persistentkeepalive", "25") or "25"),
            "mtu": int(iface_kv.get("mtu", "1420") or "1420"),
        },
        "secrets": {
            "wg_private_key": iface_kv.get("privatekey", ""),
            "wg_preshared_key": peer_kv.get("presharedkey", ""),
        },
    }


def render_wg_strip_conf(
    prof: dict[str, Any],
    sec: dict[str, str],
    resolved_endpoint_ip: str,
) -> str:
    """Render minimal `wg setconf` config (cryptokey-routing 0.0.0.0/0, kernel routes managed separately)."""
    opts = prof["options"]
    lines = [
        "[Interface]",
        f"PrivateKey = {sec['wg_private_key']}",
        "",
        "[Peer]",
        f"PublicKey = {opts['peer_public_key']}",
    ]
    if sec.get("wg_preshared_key"):
        lines.append(f"PresharedKey = {sec['wg_preshared_key']}")
    lines.extend([
        f"Endpoint = {resolved_endpoint_ip}:{int(opts.get('endpoint_port', 51820))}",
        "AllowedIPs = 0.0.0.0/0",
    ])
    keepalive = int(opts.get("persistent_keepalive", 25))
    if keepalive > 0:
        lines.append(f"PersistentKeepalive = {keepalive}")
    lines.append("")
    return "\n".join(lines)


def connect(
    name: str,
    prof: dict[str, Any],
    sec: dict[str, str],
    cfg: dict[str, Any],
    *,
    uplink_src: str | None = None,
) -> dict[str, Any]:
    """Create kernel wgN interface directly without wg-quick default route changes."""
    iface = iface_for_profile(prof)
    opts = prof["options"]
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
    log_entry("INFO", "wireguard", f"Connected {iface} ({local_ip}) -> {endpoint_ip}:{opts['endpoint_port']}", profile=name)
    return {"ok": True, "iface": iface, "local_ip": local_ip, "resolved_ip": endpoint_ip}


def disconnect(name: str, prof: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
    iface = iface_for_profile(prof)
    if Path(f"/sys/class/net/{iface}").exists():
        run_logged(["ip", "link", "del", "dev", iface], check=False, profile=name, category="wireguard")
    return {"ok": True, "iface": iface}
