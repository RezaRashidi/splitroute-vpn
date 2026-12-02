"""System configuration materialization and xl2tpd IPC helpers."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..config import atomic_write_text, iface_for_profile
from ..logger import run_logged
from . import update_fenced_file
from .l2tp_render import (
    render_ipsec_conf,
    render_ipsec_secrets,
    render_ppp_options,
    render_ppp_secrets_lines,
    render_xl2tpd_conf,
)
from .proc_utils import get_iface_addr

IPSEC_D_CONF = Path("/etc/ipsec.d/splitvpn.conf")
IPSEC_D_SECRETS = Path("/etc/ipsec.d/splitvpn.secrets")
IPSEC_MAIN_CONF = Path("/etc/ipsec.conf")
IPSEC_MAIN_SECRETS = Path("/etc/ipsec.secrets")
XL2TPD_CONF = Path("/etc/xl2tpd/xl2tpd.conf")
PPP_DIR = Path("/etc/ppp")
CHAP_SECRETS = PPP_DIR / "chap-secrets"
PAP_SECRETS = PPP_DIR / "pap-secrets"
XL2TPD_CTL = "/var/run/xl2tpd/l2tp-control"


def _ensure_service(name: str) -> None:
    if run_logged(["systemctl", "is-active", "--quiet", name], check=False, log_success=False).returncode != 0:
        run_logged(["systemctl", "start", name], check=True, category="l2tp")


def _xl2tpd_cmd(action: str, name: str) -> None:
    res = run_logged(["xl2tpd-control", action, name], check=False, timeout=10, profile=name, category="l2tp")
    if res.returncode == 0 or not os.path.exists(XL2TPD_CTL):
        return
    verb = "c" if action == "connect-lac" else "d"
    with open(XL2TPD_CTL, "w", encoding="utf-8") as fifo:
        fifo.write(f"{verb} {name}\n")


def sync_left_ip(cfg: dict[str, Any], left_ip: str | None) -> None:
    if not left_ip:
        return
    desired = render_ipsec_conf(cfg, left_ip=left_ip)
    current = IPSEC_D_CONF.read_text(encoding="utf-8") if IPSEC_D_CONF.exists() else ""
    if current != desired:
        atomic_write_text(IPSEC_D_CONF, desired, mode=0o644)
        run_logged(["ipsec", "update"], check=False, category="l2tp")


def sync_system_configs(
    cfg: dict[str, Any],
    secrets: dict[str, dict[str, str]],
    *,
    left_ip: str | None = None,
    any_l2tp_up: bool = False,
) -> None:
    """Materialize strongSwan, xl2tpd, and PPP configs for all L2TP profiles."""
    has_l2tp = any(p["protocol"] == "l2tp" and p["enabled"] for p in cfg["profiles"].values())
    has_ipsec = any(p["protocol"] == "l2tp" and p["enabled"] and p["options"].get("ipsec_enabled", True) for p in cfg["profiles"].values())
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
            atomic_write_text(opt_path, render_ppp_options(name, prof, secrets.get(name, {}).get("username", ""), cfg["routing"]), mode=0o644)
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
                if prof["protocol"] == "l2tp" and prof["enabled"] and get_iface_addr(iface_for_profile(prof))[0] is None:
                    run_logged(["xl2tpd-control", "add-lac", name, f"lns={prof['server']}", f"pppoptfile=/etc/ppp/options.splitvpn.l2tp.{name}", "length bit=yes", "redial=no", "autodial=no"], check=False, profile=name, category="l2tp", log_success=False)
