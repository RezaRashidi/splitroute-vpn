"""Command-line interface (`splitvpn`) for DevOps multi-protocol split VPN."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .config import (
    PROTOCOLS_SUPPORTED,
    atomic_write_text,
    collect_all_mangle_rules,
    load_config,
    parse_import_bundle,
    validate_config,
)
from .deps import check_all_deps, install_protocol_deps
from .desktop import get_desktop_status, set_desktop_shortcut, set_user_autostart
from .engine import (
    apply_full_config,
    connect_target,
    disconnect_target,
    export_config_bundle,
    get_status,
    import_config_bundle,
    set_cross_route_enabled,
    toggle_target,
    verify_routing,
)
from .logger import format_log_record, read_logs
from .providers import openvpn, wireguard

CTL_BIN = "/usr/local/bin/splitvpn-ctl"
ADMIN_BIN = "/usr/local/bin/splitvpn-admin"


def _exec_privileged(binary: str, args: list[str], stdin_data: str | None = None) -> int:
    res = subprocess.run(["pkexec", binary, *args], input=stdin_data, text=True, check=False)
    return res.returncode


def _apply_payload(payload: dict[str, Any], is_root: bool) -> int:
    raw = json.dumps(payload)
    if is_root:
        apply_full_config(payload)
        return 0
    return _exec_privileged(ADMIN_BIN, ["import-json", "-"], stdin_data=raw)


def _print_status_human(status: dict[str, Any]) -> None:
    uplink = status.get("uplink")
    uplink_txt = f"{uplink['dev']} via {uplink['gateway']}" if uplink else "none"
    proxy = status.get("proxy", {})
    if proxy.get("active"):
        names = ", ".join(o["name"] for o in proxy.get("overlays", [])) or "TUN"
        proxy_txt = f"{names} (ifaces={','.join(proxy.get('interfaces', []))}, min_pref={proxy.get('min_rule_pref')})"
    else:
        proxy_txt = "none"
    lans = ", ".join(f"{l['cidr']}@{l['dev']}" for l in status.get("local_lans", [])) or "none"
    pri = status.get("priorities", {})
    print(f"Uplink: {uplink_txt} | Local LANs: {lans}")
    print(f"Proxy Overlays: {proxy_txt} | Rule Priorities: {pri.get('bypass')}/{pri.get('nat')}/{pri.get('subnet')}")
    print("-" * 78)

    for name, p in status["profiles"].items():
        state = "UP" if p["connected"] else "DOWN"
        ip_txt = f"ip={p['local_ip']}" if p["local_ip"] else "no-ip"
        print(f"[{state:4s}] {name:12s} ({p['protocol']:9s} / {p['iface']:6s}) server={p['server']} {ip_txt}")
        if p["active_routes"]:
            for rt in p["active_routes"]:
                print(f"       route: {rt}")
        else:
            print(f"       subnets: {', '.join(p['primary_subnets'])}")
        for cr in p.get("cross_routes", []):
            en = "ON" if cr.get("enabled") else "OFF"
            subs = ", ".join(cr.get("subnets") or ["<source primary>"])
            src_label = cr.get("target_profile") or "custom-subnets"
            print(f"       cross-route [{en}]: {cr['id']} <- {src_label} ({subs}, metric={cr['metric']})")
        if p.get("nat_map"):
            nm = p["nat_map"]
            en = "ON" if nm.get("enabled", True) else "OFF"
            print(
                f"       nat-map [{en}]: {nm['from_cidr']} -> {nm['to_cidr']} "
                f"(mark={nm['fwmark']}, table={nm['table_id']}, masq={nm.get('masquerade', True)}, active={p['nat_active']})"
            )
        if p.get("subnet_conflicts"):
            for c in p["subnet_conflicts"]:
                print(f"       WARN LAN overlap: {c['vpn_cidr']} overlaps {c['local_dev']} ({c['local_cidr']})")
        if p.get("last_error"):
            print(f"       last_error: {p['last_error']}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="splitvpn", description="SplitRoute VPN — Multi-protocol DevOps split VPN")
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name in ("up", "down", "toggle"):
        p = sub.add_parser(cmd_name, help=f"{cmd_name} one or all profiles")
        p.add_argument("target", nargs="?", default="all", help="Profile name or 'all'")

    st = sub.add_parser("status", help="Show tunnel, proxy overlay, LAN & route status")
    st.add_argument("--json", action="store_true", help="Output JSON")

    ver = sub.add_parser("verify", help="Verify routing isolation, NAT & proxy bypass")
    ver.add_argument("--json", action="store_true", help="Output JSON")

    sub.add_parser("apply", help="Regenerate provider configs and sync routes")
    sub.add_parser("gui", help="Launch GTK4 GUI")
    tr = sub.add_parser("tray", help="Launch System Tray Icon")
    tr.add_argument("--replace", action="store_true", help="Replace existing tray icon process")
    sub.add_parser("watchdog", help="Run network-switch watchdog daemon")

    lg = sub.add_parser("logs", help="View command, error, and watchdog logs")
    lg.add_argument("-n", "--lines", type=int, default=100)
    lg.add_argument("--errors", action="store_true", help="Show only errors and warnings")
    lg.add_argument("--profile", default=None)
    lg.add_argument("-f", "--follow", action="store_true")

    dp = sub.add_parser("deps", help="Check or install protocol packages (Debian/Ubuntu)")
    dp_sub = dp.add_subparsers(dest="deps_cmd", required=True)
    dp_sub.add_parser("check", help="Check installed binaries and missing packages")
    dp_inst = dp_sub.add_parser("install", help="Install missing packages via apt-get")
    dp_inst.add_argument("target", choices=["all", "core", *PROTOCOLS_SUPPORTED])

    dk = sub.add_parser("desktop", help="Manage desktop shortcut and XDG tray autostart")
    dk_sub = dk.add_subparsers(dest="desktop_cmd", required=True)
    dk_sub.add_parser("status", help="Show desktop shortcut & tray autostart status")
    dk_sc = dk_sub.add_parser("shortcut", help="Create or remove Desktop launcher shortcut")
    dk_sc.add_argument("state", choices=["on", "off"])
    dk_as = dk_sub.add_parser("autostart", help="Enable or disable XDG user tray autostart")
    dk_as.add_argument("state", choices=["on", "off"])

    cfg = sub.add_parser("config", help="View or modify configuration")
    cfg_sub = cfg.add_subparsers(dest="cfg_cmd", required=True)
    cfg_sub.add_parser("show", help="Show non-secret configuration JSON")

    cross = cfg_sub.add_parser("cross", help="Manage customizable cross-routes inside a profile")
    cross_sub = cross.add_subparsers(dest="cross_cmd", required=True)
    ctog = cross_sub.add_parser("toggle", help="Toggle a cross-route on/off live")
    ctog.add_argument("profile")
    ctog.add_argument("cross_id")
    ctog.add_argument("state", choices=["on", "off"])
    cadd = cross_sub.add_parser("add", help="Add custom cross-route to a profile")
    cadd.add_argument("profile")
    cadd.add_argument("--id", default=None)
    cadd.add_argument("--label", default=None)
    cadd.add_argument("--target", default="", help="Optional peer profile whose primary subnets route through this profile")
    cadd.add_argument("--subnets", default="", help="Custom CIDRs (required if --target omitted; overrides target subnets)")
    cadd.add_argument("--metric", type=int, default=200)
    cadd.add_argument("--quick-toggle", choices=["on", "off"], default="on")
    cdel = cross_sub.add_parser("remove", help="Remove a cross-route from a profile")
    cdel.add_argument("profile")
    cdel.add_argument("cross_id")

    rset = cfg_sub.add_parser("set-routing", help="Modify global routing, MTU, proxy bypass & Subnet Guard")
    rset.add_argument("--primary-metric", type=int, default=None)
    rset.add_argument("--cross-metric", type=int, default=None)
    rset.add_argument("--mtu", type=int, default=None)
    rset.add_argument("--mru", type=int, default=None)
    rset.add_argument("--clamp-mss", choices=["on", "off"], default=None)
    rset.add_argument("--bypass-servers", choices=["on", "off"], default=None)
    rset.add_argument("--auto-priority", choices=["on", "off"], default=None)
    rset.add_argument("--bypass-pref", type=int, default=None)
    rset.add_argument("--nat-pref", type=int, default=None)
    rset.add_argument("--subnet-pref", type=int, default=None)
    rset.add_argument("--bypass-extra", default=None)
    rset.add_argument("--subnet-guard", choices=["on", "off"], default=None)
    rset.add_argument("--autoconnect-boot", choices=["on", "off"], default=None)

    cset = cfg_sub.add_parser("set", help="Create or modify a VPN profile")
    cset.add_argument("profile")
    cset.add_argument("--label", default=None)
    cset.add_argument("--protocol", choices=list(PROTOCOLS_SUPPORTED), default=None)
    cset.add_argument("--server", default=None)
    cset.add_argument("--unit", type=int, default=None)
    cset.add_argument("--user", default=None)
    cset.add_argument("--password", default=None)
    cset.add_argument("--psk", default=None)
    cset.add_argument("--ipsec", choices=["on", "off"], default=None)
    cset.add_argument("--subnets", default=None)
    cset.add_argument("--extra-subnets", default=None)
    cset.add_argument("--enabled", choices=["on", "off"], default=None)
    cset.add_argument("--default-connect", choices=["on", "off"], default=None)
    cset.add_argument("--nat-enabled", choices=["on", "off"], default=None)
    cset.add_argument("--nat-from", default=None)
    cset.add_argument("--nat-to", default=None)
    cset.add_argument("--nat-mark", default=None)
    cset.add_argument("--nat-table", type=int, default=None)
    cset.add_argument("--nat-masq", choices=["on", "off"], default=None)
    cset.add_argument("--clear-nat", action="store_true")
    cset.add_argument("--wg-conf", default=None, help="Import WireGuard .conf file")
    cset.add_argument("--ovpn-file", default=None, help="Import OpenVPN .ovpn file")

    rt = cfg_sub.add_parser("route", help="Manage per-profile custom routes")
    rt_sub = rt.add_subparsers(dest="route_cmd", required=True)
    rt_list = rt_sub.add_parser("list")
    rt_list.add_argument("--profile", default=None)
    rt_add = rt_sub.add_parser("add")
    rt_add.add_argument("profile")
    rt_add.add_argument("--cidr", required=True)
    rt_add.add_argument("--metric", type=int, default=100)
    rt_add.add_argument("--table", default="main")
    rt_add.add_argument("--via", default=None)
    rt_del = rt_sub.add_parser("remove")
    rt_del.add_argument("profile")
    rt_del.add_argument("--cidr", required=True)

    mg = cfg_sub.add_parser("mangle", help="Manage mangle and custom NAT rules")
    mg_sub = mg.add_subparsers(dest="mangle_cmd", required=True)
    mg_sub.add_parser("list")
    mg_add = mg_sub.add_parser("add")
    mg_add.add_argument("--id", default=None)
    mg_add.add_argument("--profile", default="global")
    mg_add.add_argument("--chain", default="OUTPUT", choices=["OUTPUT", "PREROUTING", "POSTROUTING", "FORWARD"])
    mg_add.add_argument("--protocol", default="all", choices=["all", "tcp", "udp", "icmp"])
    mg_add.add_argument("--src", default="")
    mg_add.add_argument("--dst", default="")
    mg_add.add_argument("--dport", default="")
    mg_add.add_argument("--action", required=True, choices=["MARK", "NETMAP", "MASQUERADE", "SNAT", "TCPMSS", "TTL", "DSCP"])
    mg_add.add_argument("--value", default="")
    mg_add.add_argument("--route-table", type=int, default=None)
    mg_add.add_argument("--route-cidr", default="")
    mg_add.add_argument("--comment", default="")
    mg_del = mg_sub.add_parser("remove")
    mg_del.add_argument("id")
    mg_tog = mg_sub.add_parser("toggle")
    mg_tog.add_argument("id")
    mg_tog.add_argument("state", choices=["on", "off"])

    cexp = cfg_sub.add_parser("export", help="Export portable configuration JSON")
    cexp.add_argument("file", nargs="?", default="-", help="Output file path (default '-' prints JSON to stdout)")
    cexp.add_argument("--include-secrets", action="store_true", help="Include credentials/keys (prompts admin auth; file mode 0600)")

    cbak = cfg_sub.add_parser("backup", help="Create full configuration backup JSON including secrets (mode 0600)")
    cbak.add_argument("file", nargs="?", default="-", help="Backup file path (default '-' prints JSON to stdout)")
    cbak.add_argument("--no-secrets", action="store_true", help="Omit secrets when saving a template")

    cimp = cfg_sub.add_parser("import", help="Import bundle or config.json from file or '-' (creates .bak backup)")
    cimp.add_argument("file")
    cimp.add_argument("--mode", choices=["replace", "merge"], default="replace", help="Replace full config or merge profiles into existing config")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    is_root = os.geteuid() == 0

    try:
        if args.command == "up":
            if is_root:
                res = connect_target(args.target)
                print(json.dumps(res, indent=2))
                return 0 if all(v.get("ok") for v in res.values()) else 1
            return _exec_privileged(CTL_BIN, ["up", args.target])

        if args.command == "down":
            if is_root:
                print(json.dumps(disconnect_target(args.target), indent=2))
                return 0
            return _exec_privileged(CTL_BIN, ["down", args.target])

        if args.command == "toggle":
            if is_root:
                res = toggle_target(args.target)
                print(json.dumps(res, indent=2))
                return 0 if all(v.get("ok") for v in res.get("results", {}).values()) else 1
            return _exec_privileged(CTL_BIN, ["toggle", args.target])

        if args.command == "status":
            st = get_status()
            print(json.dumps(st, indent=2)) if args.json else _print_status_human(st)
            return 0

        if args.command == "verify":
            rep = verify_routing()
            if args.json:
                print(json.dumps(rep, indent=2))
            else:
                for chk in rep["checks"]:
                    print(f"[{'PASS' if chk['ok'] else 'FAIL'}] {chk['label']}: {chk['output']}")
                if not rep["checks"]:
                    print("No connected tunnels to verify.")
            return 0 if rep["ok"] else 1

        if args.command == "apply":
            if is_root:
                apply_full_config({})
                return 0
            return _exec_privileged(ADMIN_BIN, ["apply"])

        if args.command == "gui":
            from .gui import main as gui_main
            return gui_main([sys.argv[0]])

        if args.command == "tray":
            from .tray import main as tray_main
            return tray_main(["--replace"] if getattr(args, "replace", False) else [])

        if args.command == "watchdog":
            if not is_root:
                print("Watchdog must run as root (systemd service splitvpn-watchdog).", file=sys.stderr)
                return 1
            from .watchdog import main as wd_main
            return wd_main()

        if args.command == "logs":
            seen = set()
            while True:
                recs = read_logs(
                    lines=args.lines,
                    level_filter="ERRORS" if args.errors else None,
                    profile_filter=args.profile,
                )
                for r in recs:
                    key = (r.get("ts"), r.get("category"), r.get("message"), r.get("command"))
                    if not args.follow or key not in seen:
                        print(format_log_record(r))
                        seen.add(key)
                if not args.follow:
                    break
                time.sleep(1.5)
            return 0

        if args.command == "desktop":
            if args.desktop_cmd == "status":
                print(json.dumps(get_desktop_status(), indent=2))
                return 0
            if args.desktop_cmd == "shortcut":
                print(json.dumps(set_desktop_shortcut(args.state == "on"), indent=2))
                return 0
            if args.desktop_cmd == "autostart":
                print(json.dumps(set_user_autostart(args.state == "on"), indent=2))
                return 0

        if args.command == "deps":
            if args.deps_cmd == "check":
                print(json.dumps(check_all_deps(), indent=2))
                return 0
            if args.deps_cmd == "install":
                if is_root:
                    res = install_protocol_deps(args.target)
                    print(json.dumps(res, indent=2))
                    return 0 if res.get("ok") else 1
                return _exec_privileged(ADMIN_BIN, ["install-deps", args.target])

        if args.command == "config":
            if args.cfg_cmd == "show":
                print(json.dumps(load_config(), indent=2))
                return 0

            if args.cfg_cmd == "cross":
                if args.cross_cmd == "toggle":
                    if is_root:
                        print(json.dumps(set_cross_route_enabled(args.profile, args.cross_id, args.state == "on"), indent=2))
                        return 0
                    return _exec_privileged(
                        CTL_BIN,
                        ["set-cross", args.profile, args.cross_id, "1" if args.state == "on" else "0"],
                    )
                cfg = load_config()
                pname = args.profile.strip().lower()
                if pname not in cfg["profiles"]:
                    raise ValueError(f"Unknown profile: {pname}")
                if args.cross_cmd == "add":
                    clist = cfg["profiles"][pname].setdefault("cross_routes", [])
                    peer = args.target.strip().lower()
                    subs = [s.strip() for s in args.subnets.split(",") if s.strip()]
                    if not peer and not subs:
                        raise ValueError("Provide --target <profile> and/or --subnets <cidr,...>")
                    cid = args.id or (f"x-{peer}" if peer else f"x-custom-{len(clist) + 1}")
                    clist.append({
                        "id": cid,
                        "enabled": True,
                        "label": args.label or (f"Route to {peer}" if peer else f"Custom route ({subs[0]})"),
                        "target_profile": peer,
                        "subnets": subs,
                        "metric": args.metric,
                        "quick_toggle": args.quick_toggle == "on",
                    })
                    return _apply_payload({"config": validate_config(cfg)}, is_root)
                if args.cross_cmd == "remove":
                    cfg["profiles"][pname]["cross_routes"] = [
                        c for c in cfg["profiles"][pname].get("cross_routes", [])
                        if c["id"] != args.cross_id
                    ]
                    return _apply_payload({"config": validate_config(cfg)}, is_root)

            if args.cfg_cmd == "set-routing":
                cfg = load_config()
                rt = cfg["routing"]
                for attr, key in (
                    ("primary_metric", "primary_metric"),
                    ("cross_metric", "cross_metric"),
                    ("mtu", "mtu"),
                    ("mru", "mru"),
                    ("bypass_pref", "bypass_rule_pref"),
                    ("nat_pref", "nat_rule_pref"),
                    ("subnet_pref", "subnet_rule_pref"),
                ):
                    val = getattr(args, attr)
                    if val is not None:
                        rt[key] = val
                if args.clamp_mss is not None:
                    rt["clamp_mss"] = args.clamp_mss == "on"
                if args.bypass_servers is not None:
                    rt["bypass_proxy_servers"] = args.bypass_servers == "on"
                if args.auto_priority is not None:
                    rt["auto_proxy_priority"] = args.auto_priority == "on"
                if args.subnet_guard is not None:
                    rt["subnet_guard_enabled"] = args.subnet_guard == "on"
                if args.bypass_extra is not None:
                    rt["bypass_extra_cidrs"] = [s.strip() for s in args.bypass_extra.split(",") if s.strip()]
                if args.autoconnect_boot is not None:
                    cfg["watchdog"]["autoconnect_on_boot"] = args.autoconnect_boot == "on"
                return _apply_payload({"config": validate_config(cfg)}, is_root)

            if args.cfg_cmd in ("export", "backup"):
                inc_secrets = (not bool(args.no_secrets)) if args.cfg_cmd == "backup" else bool(args.include_secrets)
                if inc_secrets and not is_root:
                    proc = subprocess.run(
                        ["pkexec", ADMIN_BIN, "export-json", "--include-secrets"],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if proc.returncode != 0:
                        if proc.stderr:
                            print(proc.stderr.strip(), file=sys.stderr)
                        return proc.returncode
                    out_text = proc.stdout if proc.stdout.endswith("\n") else proc.stdout + "\n"
                else:
                    bundle = export_config_bundle(include_secrets=inc_secrets)
                    out_text = json.dumps(bundle, indent=2) + "\n"
                if args.file == "-":
                    sys.stdout.write(out_text)
                else:
                    mode = 0o600 if inc_secrets else 0o644
                    atomic_write_text(Path(args.file), out_text, mode=mode)
                    print(json.dumps({"ok": True, "path": args.file, "includes_secrets": inc_secrets}, indent=2))
                return 0

            if args.cfg_cmd == "import":
                raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
                raw_obj = json.loads(raw)
                parse_import_bundle(raw_obj)
                if is_root:
                    out = import_config_bundle(raw_obj, mode=args.mode)
                    print(json.dumps(out, indent=2))
                    return 0
                return _exec_privileged(ADMIN_BIN, ["import-bundle", "--mode", args.mode, "-"], stdin_data=json.dumps(raw_obj))

            if args.cfg_cmd == "set":
                cfg = load_config()
                name = args.profile.strip().lower()
                if name not in cfg["profiles"]:
                    max_unit = max((int(p["unit"]) for p in cfg["profiles"].values()), default=9)
                    proto = args.protocol or "l2tp"
                    cfg["profiles"][name] = {
                        "label": args.label or name.title(),
                        "protocol": proto,
                        "enabled": True,
                        "default_connect": True,
                        "server": args.server or "198.51.100.1",
                        "username": args.user or "",
                        "unit": args.unit if args.unit is not None else max_unit + 1,
                        "primary_subnets": [],
                        "extra_subnets": [],
                        "cross_routes": [],
                        "custom_routes": [],
                        "nat_map": None,
                        "mangle_rules": [],
                        "options": {},
                    }
                prof = cfg["profiles"][name]
                if args.label is not None:
                    prof["label"] = args.label
                if args.protocol is not None:
                    prof["protocol"] = args.protocol
                if args.server is not None:
                    prof["server"] = args.server
                if args.unit is not None:
                    prof["unit"] = args.unit
                if args.user is not None:
                    prof["username"] = args.user
                if args.subnets is not None:
                    prof["primary_subnets"] = [s.strip() for s in args.subnets.split(",") if s.strip()]
                if args.extra_subnets is not None:
                    prof["extra_subnets"] = [s.strip() for s in args.extra_subnets.split(",") if s.strip()]
                if args.enabled is not None:
                    prof["enabled"] = args.enabled == "on"
                if args.default_connect is not None:
                    prof["default_connect"] = args.default_connect == "on"
                if args.ipsec is not None and prof["protocol"] == "l2tp":
                    prof.setdefault("options", {})["ipsec_enabled"] = args.ipsec == "on"

                sec_patch: dict[str, str] = {}
                if args.wg_conf:
                    parsed = wireguard.parse_wg_conf(Path(args.wg_conf).read_text(encoding="utf-8"))
                    prof["protocol"] = "wireguard"
                    if parsed["server"]:
                        prof["server"] = parsed["server"]
                    if parsed["primary_subnets"] and not prof["primary_subnets"]:
                        prof["primary_subnets"] = parsed["primary_subnets"]
                    prof["options"] = parsed["options"]
                    sec_patch.update(parsed["secrets"])
                if args.ovpn_file:
                    raw_ovpn = Path(args.ovpn_file).read_text(encoding="utf-8")
                    parsed = openvpn.parse_and_sanitize_ovpn(raw_ovpn)
                    prof["protocol"] = "openvpn"
                    if parsed["server"]:
                        prof["server"] = parsed["server"]
                    prof["options"] = parsed["options"]
                    sec_patch["ovpn_config"] = raw_ovpn

                if args.clear_nat:
                    prof["nat_map"] = None
                elif any(v is not None for v in (args.nat_enabled, args.nat_from, args.nat_to, args.nat_mark, args.nat_table, args.nat_masq)):
                    cur_nat = prof.get("nat_map") or {
                        "enabled": True,
                        "from_cidr": "172.30.1.0/24",
                        "to_cidr": "192.168.1.0/24",
                        "fwmark": hex(0x100 + int(prof["unit"])),
                        "table_id": 1100 + int(prof["unit"]),
                        "masquerade": True,
                    }
                    if args.nat_enabled is not None:
                        cur_nat["enabled"] = args.nat_enabled == "on"
                    if args.nat_from is not None:
                        cur_nat["from_cidr"] = args.nat_from
                    if args.nat_to is not None:
                        cur_nat["to_cidr"] = args.nat_to
                    if args.nat_mark is not None:
                        cur_nat["fwmark"] = args.nat_mark
                    if args.nat_table is not None:
                        cur_nat["table_id"] = args.nat_table
                    if args.nat_masq is not None:
                        cur_nat["masquerade"] = args.nat_masq == "on"
                    prof["nat_map"] = cur_nat

                cfg = validate_config(cfg)
                payload: dict[str, Any] = {"config": cfg}
                if args.user is not None:
                    sec_patch["username"] = args.user
                if args.password is not None:
                    sec_patch["password"] = args.password
                if args.psk is not None:
                    sec_patch["psk"] = args.psk
                if sec_patch:
                    payload["secrets"] = {name: sec_patch}
                return _apply_payload(payload, is_root)

            if args.cfg_cmd == "route":
                cfg = load_config()
                if args.route_cmd == "list":
                    target_profs = [args.profile.lower()] if args.profile else list(cfg["profiles"].keys())
                    for p_name in target_profs:
                        print(json.dumps({p_name: cfg["profiles"][p_name].get("custom_routes", [])}, indent=2))
                    return 0
                pname = args.profile.strip().lower()
                if pname not in cfg["profiles"]:
                    raise ValueError(f"Unknown profile: {pname}")
                if args.route_cmd == "add":
                    cfg["profiles"][pname].setdefault("custom_routes", []).append({
                        "enabled": True,
                        "cidr": args.cidr,
                        "metric": args.metric,
                        "table": args.table,
                        "via": args.via,
                    })
                elif args.route_cmd == "remove":
                    cfg["profiles"][pname]["custom_routes"] = [
                        r for r in cfg["profiles"][pname].get("custom_routes", [])
                        if r["cidr"] != args.cidr
                    ]
                return _apply_payload({"config": validate_config(cfg)}, is_root)

            if args.cfg_cmd == "mangle":
                cfg = load_config()
                if args.mangle_cmd == "list":
                    print(json.dumps(collect_all_mangle_rules(cfg), indent=2))
                    return 0
                if args.mangle_cmd == "add":
                    target_prof = args.profile.strip().lower()
                    new_id = args.id or f"rule-{len(collect_all_mangle_rules(cfg)) + 1}"
                    rule_obj = {
                        "id": new_id,
                        "enabled": True,
                        "profile": target_prof,
                        "chain": args.chain,
                        "protocol": args.protocol,
                        "src_cidr": args.src,
                        "dst_cidr": args.dst,
                        "dport": args.dport,
                        "action": args.action,
                        "value": args.value,
                        "route_table_id": args.route_table,
                        "route_cidr": args.route_cidr,
                        "comment": args.comment,
                    }
                    if target_prof == "global":
                        cfg.setdefault("mangle_rules", []).append(rule_obj)
                    elif target_prof in cfg["profiles"]:
                        cfg["profiles"][target_prof].setdefault("mangle_rules", []).append(rule_obj)
                    else:
                        raise ValueError(f"Unknown profile: {args.profile}")
                    return _apply_payload({"config": validate_config(cfg)}, is_root)
                if args.mangle_cmd == "remove":
                    cfg["mangle_rules"] = [r for r in cfg.get("mangle_rules", []) if r["id"] != args.id]
                    for p in cfg["profiles"].values():
                        p["mangle_rules"] = [r for r in p.get("mangle_rules", []) if r["id"] != args.id]
                    return _apply_payload({"config": validate_config(cfg)}, is_root)
                if args.mangle_cmd == "toggle":
                    found = False
                    for r in cfg.get("mangle_rules", []):
                        if r["id"] == args.id:
                            r["enabled"] = args.state == "on"
                            found = True
                    for p in cfg["profiles"].values():
                        for r in p.get("mangle_rules", []):
                            if r["id"] == args.id:
                                r["enabled"] = args.state == "on"
                                found = True
                    if not found:
                        raise ValueError(f"Mangle rule not found: {args.id}")
                    return _apply_payload({"config": validate_config(cfg)}, is_root)

    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
