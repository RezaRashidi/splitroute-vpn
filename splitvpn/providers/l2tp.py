"""L2TP / L2TP+IPsec (strongSwan + xl2tpd + pppd) provider facade."""

from __future__ import annotations

from .l2tp_ctrl import connect, credentials_ready, disconnect
from .l2tp_render import (
    render_ipsec_conf,
    render_ipsec_secrets,
    render_ppp_options,
    render_ppp_secrets_lines,
    render_xl2tpd_conf,
)
from .l2tp_sync import (
    CHAP_SECRETS,
    IPSEC_D_CONF,
    IPSEC_D_SECRETS,
    IPSEC_MAIN_CONF,
    IPSEC_MAIN_SECRETS,
    PAP_SECRETS,
    PPP_DIR,
    XL2TPD_CONF,
    XL2TPD_CTL,
    _ensure_service,
    _xl2tpd_cmd,
    sync_left_ip,
    sync_system_configs,
)

__all__ = [
    "CHAP_SECRETS",
    "IPSEC_D_CONF",
    "IPSEC_D_SECRETS",
    "IPSEC_MAIN_CONF",
    "IPSEC_MAIN_SECRETS",
    "PAP_SECRETS",
    "PPP_DIR",
    "XL2TPD_CONF",
    "XL2TPD_CTL",
    "_ensure_service",
    "_xl2tpd_cmd",
    "connect",
    "credentials_ready",
    "disconnect",
    "render_ipsec_conf",
    "render_ipsec_secrets",
    "render_ppp_options",
    "render_ppp_secrets_lines",
    "render_xl2tpd_conf",
    "sync_left_ip",
    "sync_system_configs",
]
