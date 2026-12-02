"""L2TP / L2TP+IPsec (strongSwan + xl2tpd + pppd) provider."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

from ..config import atomic_write_text, iface_for_profile
from ..logger import log_entry, run_logged
from ..net import parse_iface_ipv4
from . import escape_double_quoted, update_fenced_file

IPSEC_D_CONF = Path("/etc/ipsec.d/splitvpn.conf")
IPSEC_D_SECRETS = Path("/etc/ipsec.d/splitvpn.secrets")
IPSEC_MAIN_CONF = Path("/etc/ipsec.conf")
IPSEC_MAIN_SECRETS = Path("/etc/ipsec.secrets")
XL2TPD_CONF = Path("/etc/xl2tpd/xl2tpd.conf")
PPP_DIR = Path("/etc/ppp")
CHAP_SECRETS = PPP_DIR / "chap-secrets"
PAP_SECRETS = PPP_DIR / "pap-secrets"
XL2TPD_CTL = "/var/run/xl2tpd/l2tp-control"


def credentials_ready(prof: dict[str, Any], sec: dict[str, str]) -> tuple[bool, str]:
    ipsec_on = bool(prof["options"].get("ipsec_enabled", True))
    if not sec.get("username") or not sec.get("password"):
        return False, "Missing username or password"
    if ipsec_on and not sec.get("psk"):
        return False, "Missing IPsec PSK (or disable IPsec for plain L2TP)"
    return True, ""


def render_ipsec_conf(cfg: dict[str, Any], left_ip: str | None = None) -> str:
    left_val = left_ip or "%defaultroute"
    lines = ["# Managed by SplitRoute VPN. Do not edit manually.", ""]
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] != "l2tp" or not prof["enabled"]:
            continue
        if not prof["options"].get("ipsec_enabled", True):
            continue
        lines.extend([
            f"conn splitvpn-{name}",
            "    type=transport",
            "    keyexchange=ikev1",
            "    authby=secret",
            f"    left={left_val}",
            "    leftprotoport=17/1701",
            f"    right={prof['server']}",
            "    rightprotoport=17/1701",
            "    auto=add",
            "    dpdaction=clear",
            "    dpddelay=30s",
            "    dpdtimeout=120s",
            "    rekey=yes",
            f"    ike={prof['options']['ike']}",
            f"    esp={prof['options']['esp']}",
            "",
        ])
    return "\n".join(lines)


def render_ipsec_secrets(cfg: dict[str, Any], secrets: dict[str, dict[str, str]]) -> str:
    lines = ["# Managed by SplitRoute VPN. Do not edit manually."]
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] != "l2tp" or not prof["enabled"]:
            continue
        if not prof["options"].get("ipsec_enabled", True):
            continue
        psk = secrets.get(name, {}).get("psk", "")
        if not psk:
            continue
        lines.append(f'%any {prof["server"]} : PSK "{escape_double_quoted(psk)}"')
    lines.append("")
    return "\n".join(lines)


def render_xl2tpd_conf(cfg: dict[str, Any]) -> str:
    lines = [
        "; Managed by SplitRoute VPN",
        "[global]",
        "port = 1701",
        "ipsec saref = no",
        "access control = no",
        "",
    ]
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] != "l2tp" or not prof["enabled"]:
            continue
        lines.extend([
            f"[lac {name}]",
            f"lns = {prof['server']}",
            "ppp debug = no",
            f"pppoptfile = /etc/ppp/options.splitvpn.l2tp.{name}",
            "length bit = yes",
            "redial = no",
            "autodial = no",
            "",
        ])
    return "\n".join(lines)


def render_ppp_options(name: str, prof: dict[str, Any], username: str, routing: dict[str, Any]) -> str:
    lines = [
        "# Managed by SplitRoute VPN",
        f"unit {prof['unit']}",
        f"ipparam {name}",
        f'name "{escape_double_quoted(username)}"',
        f"remotename splitvpn-{name}",
        "noauth",
        "nodefaultroute",
        "noipdefault",
        "ipcp-accept-local",
        "ipcp-accept-remote",
        "noccp",
        "nobsdcomp",
        "novj",
        "novjccomp",
        "nopcomp",
        "noaccomp",
        "refuse-eap",
        f"mtu {routing['mtu']}",
        f"mru {routing['mru']}",
        "lcp-echo-interval 15",
        "lcp-echo-failure 4",
        "lock",
        "",
    ]
    return "\n".join(lines)


def render_ppp_secrets_lines(cfg: dict[str, Any], secrets: dict[str, dict[str, str]]) -> list[str]:
    """Render chap/pap-secrets entries for both L2TP and PPTP profiles."""
    lines: list[str] = []
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] not in ("l2tp", "pptp") or not prof["enabled"]:
            continue
        sec = secrets.get(name, {})
        u = sec.get("username", "")
        p = sec.get("password", "")
        if not u or not p:
            continue
        lines.append(f'"{escape_double_quoted(u)}" splitvpn-{name} "{escape_double_quoted(p)}" *')
    return lines


def sync_system_configs(
    cfg: dict[str, Any],
    secrets: dict[str, dict[str, str]],
    *,
    left_ip: str | None = None,
    any_l2tp_up: bool = False,
) -> None:
    """Materialize strongSwan, xl2tpd, and PPP configs for all L2TP profiles."""
    has_l2tp = any(p["protocol"] == "l2tp" and p["enabled"] for p in cfg["profiles"].values())
    has_ipsec = any(
        p["protocol"] == "l2tp" and p["enabled"] and p["options"].get("ipsec_enabled", True)
        for p in cfg["profiles"].values()
    )

    if IPSEC_MAIN_CONF.parent.exists():
        atomic_write_text(IPSEC_D_CONF, render_ipsec_conf(cfg, left_ip=left_ip), mode=0o644)
        atomic_write_text(IPSEC_D_SECRETS, render_ipsec_secrets(cfg, secrets), mode=0o600)
        update_fenced_file(IPSEC_MAIN_CONF, f"include {IPSEC_D_CONF}" if has_ipsec else "", mode=0o644)
        update_fenced_file(IPSEC_MAIN_SECRETS, f"include {IPSEC_D_SECRETS}" if has_ipsec else "", mode=0o600)

    if XL2TPD_CONF.parent.exists():
        atomic_write_text(XL2TPD_CONF, render_xl2tpd_conf(cfg), mode=0o644)

    active_opts: set[Path] = set()
    if PPP_DIR.exists():
        for name, prof in cfg["profiles"].items():
            if prof["protocol"] != "l2tp" or not prof["enabled"]:
                continue
            opt_path = PPP_DIR / f"options.splitvpn.l2tp.{name}"
            active_opts.add(opt_path)
            username = secrets.get(name, {}).get("username", "")
            atomic_write_text(opt_path, render_ppp_options(name, prof, username, cfg["routing"]), mode=0o644)
        for stale in PPP_DIR.glob("options.splitvpn.l2tp.*"):
            if stale not in active_opts:
                stale.unlink(missing_ok=True)
        ppp_block = "\n".join(render_ppp_secrets_lines(cfg, secrets))
        update_fenced_file(CHAP_SECRETS, ppp_block, mode=0o600)
        update_fenced_file(PAP_SECRETS, ppp_block, mode=0o600)

    if has_ipsec:
        _ensure_service("strongswan-starter")
        run_logged(["ipsec", "rereadsecrets"], check=False, category="l2tp", log_success=False)
        run_logged(["ipsec", "update"], check=False, category="l2tp", log_success=False)

    if has_l2tp:
        _ensure_service("xl2tpd")
        if not any_l2tp_up:
            run_logged(["systemctl", "restart", "xl2tpd"], check=False, category="l2tp", log_success=False)
        else:
            for name, prof in cfg["profiles"].items():
                if prof["protocol"] == "l2tp" and prof["enabled"]:
                    # Never overwrite an already-active LAC in xl2tpd; only sync idle ones
                    if _get_addr(iface_for_profile(prof))[0] is not None:
                        continue
                    run_logged(
                        [
                            "xl2tpd-control",
                            "add-lac",
                            name,
                            f"lns={prof['server']}",
                            f"pppoptfile=/etc/ppp/options.splitvpn.l2tp.{name}",
                            "length bit=yes",
                            "redial=no",
                            "autodial=no",
                        ],
                        check=False,
                        profile=name,
                        category="l2tp",
                        log_success=False,
                    )


def _ensure_service(name: str) -> None:
    if run_logged(["systemctl", "is-active", "--quiet", name], check=False, log_success=False).returncode != 0:
        run_logged(["systemctl", "start", name], check=True, category="l2tp")


def _xl2tpd_cmd(action: str, name: str) -> None:
    res = run_logged(["xl2tpd-control", action, name], check=False, timeout=10, profile=name, category="l2tp")
    if res.returncode == 0:
        return
    if os.path.exists(XL2TPD_CTL):
        verb = "c" if action == "connect-lac" else "d"
        with open(XL2TPD_CTL, "w", encoding="utf-8") as fifo:
            fifo.write(f"{verb} {name}\n")


def _get_addr(iface: str) -> tuple[str | None, str | None]:
    if not Path(f"/sys/class/net/{iface}").exists():
        return None, None
    res = run_logged(["ip", "-4", "-o", "addr", "show", "dev", iface], check=False, log_success=False)
    return parse_iface_ipv4(res.stdout) if res.returncode == 0 else (None, None)


def sync_left_ip(cfg: dict[str, Any], left_ip: str | None) -> None:
    if not left_ip:
        return
    desired = render_ipsec_conf(cfg, left_ip=left_ip)
    current = IPSEC_D_CONF.read_text(encoding="utf-8") if IPSEC_D_CONF.exists() else ""
    if current != desired:
        atomic_write_text(IPSEC_D_CONF, desired, mode=0o644)
        run_logged(["ipsec", "update"], check=False, category="l2tp")


def connect(
    name: str,
    prof: dict[str, Any],
    sec: dict[str, str],
    cfg: dict[str, Any],
    *,
    uplink_src: str | None = None,
) -> dict[str, Any]:
    """Bring up an L2TP (IPsec or Plain) tunnel."""
    iface = iface_for_profile(prof)
    ipsec_on = bool(prof["options"].get("ipsec_enabled", True))
    _ensure_service("xl2tpd")
    if ipsec_on:
        _ensure_service("strongswan-starter")
        sync_left_ip(cfg, uplink_src)
        # Clear any orphaned/half-open IPsec SA if ppp interface is down
        if not Path(f"/sys/class/net/{iface}").exists():
            st_res = run_logged(["ipsec", "status", f"splitvpn-{name}"], check=False, timeout=5, log_success=False)
            if st_res.returncode == 0 and f"splitvpn-{name}" in st_res.stdout:
                run_logged(["ipsec", "down", f"splitvpn-{name}"], check=False, timeout=8, profile=name, category="l2tp", log_success=False)
        try:
            res = run_logged(["ipsec", "up", f"splitvpn-{name}"], check=False, timeout=18, profile=name, category="l2tp")
        except subprocess.TimeoutExpired:
            run_logged(["ipsec", "down", f"splitvpn-{name}"], check=False, timeout=8, profile=name, category="l2tp")
            return {"ok": False, "error": "IPsec handshake timed out (unreachable peer or PSK/NAT mismatch)"}
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "ipsec up failed").strip().splitlines()[-1]
            return {"ok": False, "error": f"IPsec error: {err}"}
        time.sleep(0.3)

    _xl2tpd_cmd("connect-lac", name)
    deadline = time.monotonic() + 20.0
    local_ip = None
    retried = False
    while time.monotonic() < deadline:
        local_ip, _ = _get_addr(iface)
        if local_ip:
            break
        if not retried and time.monotonic() > (deadline - 11.0):
            retried = True
            _xl2tpd_cmd("connect-lac", name)
        time.sleep(0.4)

    if not local_ip:
        _xl2tpd_cmd("disconnect-lac", name)
        if ipsec_on:
            run_logged(["ipsec", "down", f"splitvpn-{name}"], check=False, timeout=10, profile=name, category="l2tp")
        return {"ok": False, "error": f"Timed out waiting for {iface} (L2TP/PPP auth or timeout)"}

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
