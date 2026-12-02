"""WireGuard .conf parser, credentials check & minimal wg-setconf renderer."""

from __future__ import annotations

from typing import Any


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
    section, iface_kv, peer_kv = "", {}, {}
    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" in line:
            k, v = [p.strip() for p in line.split("=", 1)]
            if section == "interface":
                iface_kv[k.lower()] = v
            elif section == "peer":
                peer_kv[k.lower()] = v

    endpoint = peer_kv.get("endpoint", "")
    host, port = (endpoint.rsplit(":", 1)[0], int(endpoint.rsplit(":", 1)[1])) if ":" in endpoint else (endpoint, 51820)
    addr_list = [a.strip() for a in iface_kv.get("address", "").split(",") if a.strip() and ":" not in a]
    allowed = [a.strip() for a in peer_kv.get("allowedips", "").split(",") if a.strip() and ":" not in a and a.strip() not in ("0.0.0.0/0",)]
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
        "secrets": {"wg_private_key": iface_kv.get("privatekey", ""), "wg_preshared_key": peer_kv.get("presharedkey", "")},
    }


def render_wg_strip_conf(prof: dict[str, Any], sec: dict[str, str], resolved_endpoint_ip: str) -> str:
    """Render minimal `wg setconf` config (cryptokey-routing 0.0.0.0/0, kernel routes separate)."""
    opts = prof["options"]
    lines = ["[Interface]", f"PrivateKey = {sec['wg_private_key']}", "", "[Peer]", f"PublicKey = {opts['peer_public_key']}"]
    if sec.get("wg_preshared_key"):
        lines.append(f"PresharedKey = {sec['wg_preshared_key']}")
    lines.extend([f"Endpoint = {resolved_endpoint_ip}:{int(opts.get('endpoint_port', 51820))}", "AllowedIPs = 0.0.0.0/0"])
    keepalive = int(opts.get("persistent_keepalive", 25))
    if keepalive > 0:
        lines.append(f"PersistentKeepalive = {keepalive}")
    lines.append("")
    return "\n".join(lines)
