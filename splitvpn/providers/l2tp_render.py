"""strongSwan, xl2tpd, and PPP config/secret renderers."""

from __future__ import annotations

from typing import Any

from . import escape_double_quoted


def render_ipsec_conf(cfg: dict[str, Any], left_ip: str | None = None) -> str:
    left_val = left_ip or "%defaultroute"
    lines = ["# Managed by SplitRoute VPN. Do not edit manually.", ""]
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] != "l2tp" or not prof["enabled"] or not prof["options"].get("ipsec_enabled", True):
            continue
        lines.extend([
            f"conn splitvpn-{name}", "    type=transport", "    keyexchange=ikev1",
            "    authby=secret", f"    left={left_val}", "    leftprotoport=17/1701",
            f"    right={prof['server']}", "    rightprotoport=17/1701", "    auto=add",
            "    dpdaction=clear", "    dpddelay=30s", "    dpdtimeout=120s",
            "    rekey=yes", f"    ike={prof['options']['ike']}", f"    esp={prof['options']['esp']}", "",
        ])
    return "\n".join(lines)


def render_ipsec_secrets(cfg: dict[str, Any], secrets: dict[str, dict[str, str]]) -> str:
    lines = ["# Managed by SplitRoute VPN. Do not edit manually."]
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] != "l2tp" or not prof["enabled"] or not prof["options"].get("ipsec_enabled", True):
            continue
        psk = secrets.get(name, {}).get("psk", "")
        if psk:
            lines.append(f'%any {prof["server"]} : PSK "{escape_double_quoted(psk)}"')
    lines.append("")
    return "\n".join(lines)


def render_xl2tpd_conf(cfg: dict[str, Any]) -> str:
    lines = ["; Managed by SplitRoute VPN", "[global]", "port = 1701", "ipsec saref = no", "access control = no", ""]
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] != "l2tp" or not prof["enabled"]:
            continue
        lines.extend([
            f"[lac {name}]", f"lns = {prof['server']}", "ppp debug = no",
            f"pppoptfile = /etc/ppp/options.splitvpn.l2tp.{name}",
            "length bit = yes", "redial = no", "autodial = no", "",
        ])
    return "\n".join(lines)


def render_ppp_options(name: str, prof: dict[str, Any], username: str, routing: dict[str, Any]) -> str:
    return "\n".join([
        "# Managed by SplitRoute VPN", f"unit {prof['unit']}", f"ipparam {name}",
        f'name "{escape_double_quoted(username)}"', f"remotename splitvpn-{name}",
        "noauth", "nodefaultroute", "noipdefault", "ipcp-accept-local", "ipcp-accept-remote",
        "noccp", "nobsdcomp", "novj", "novjccomp", "nopcomp", "noaccomp", "refuse-eap",
        f"mtu {routing['mtu']}", f"mru {routing['mru']}",
        "lcp-echo-interval 15", "lcp-echo-failure 4", "lock", "",
    ])


def render_ppp_secrets_lines(cfg: dict[str, Any], secrets: dict[str, dict[str, str]]) -> list[str]:
    """Render chap/pap-secrets entries for both L2TP and PPTP profiles."""
    lines: list[str] = []
    for name, prof in cfg["profiles"].items():
        if prof["protocol"] not in ("l2tp", "pptp") or not prof["enabled"]:
            continue
        sec = secrets.get(name, {})
        u, p = sec.get("username", ""), sec.get("password", "")
        if u and p:
            lines.append(f'"{escape_double_quoted(u)}" splitvpn-{name} "{escape_double_quoted(p)}" *')
    return lines
