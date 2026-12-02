"""Core orchestration engine for multi-protocol tunnels, proxy bypass, Subnet Guard & NAT/mangles."""

from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Iterator

from .config import (
    CONFIG_DIR,
    CONFIG_FILE,
    DESIRED_STATE_FILE,
    PROFILE_NAME_RE,
    RUNTIME_DIR,
    SECRETS_FILE,
    STATE_STAMP_FILE,
    atomic_write_text,
    build_export_bundle,
    collect_all_mangle_rules,
    collect_quick_cross_routes,
    iface_for_profile,
    load_config,
    load_secrets,
    merge_configs_for_import,
    parse_import_bundle,
    save_config,
    save_secrets,
    validate_config,
)
from .deps import check_all_deps, check_protocol_deps
from .logger import emit_event, log_entry, run_logged
from .net import (
    MANGLE_CHAINS,
    MANGLE_POST_CHAIN,
    NAT_CHAINS,
    NAT_OUT_CHAIN,
    NAT_POST_CHAIN,
    MANGLE_OUT_CHAIN,
    UplinkRoute,
    build_mangle_rule_iptables_cmd,
    compute_custom_route_specs,
    compute_profile_routes,
    parse_default_route,
    parse_iface_ipv4,
    parse_managed_rules,
    plan_bypass_rules_and_routes,
)
from .providers import get_provider, l2tp, openvpn, pptp, resolve_endpoint_ipv4
from .proxy_detect import (
    LocalLanSubnet,
    compute_safe_rule_priorities,
    detect_local_lan_subnets,
    detect_proxy_overlays,
)

CTRL_LOCK_FILE = RUNTIME_DIR / "ctrl.lock"
ROUTES_LOCK_FILE = RUNTIME_DIR / "routes.lock"
BYPASS_STATE_FILE = RUNTIME_DIR / "bypass.json"
RUNTIME_STATE_FILE = RUNTIME_DIR / "runtime-state.json"
TRACKED_PREFS_FILE = RUNTIME_DIR / "tracked-prefs.json"


@contextlib.contextmanager
def _lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _touch_state_stamp() -> None:
    if os.geteuid() != 0:
        return
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(RUNTIME_DIR, 0o755)
    atomic_write_text(STATE_STAMP_FILE, f"{time.time():.6f}\n", mode=0o644)


def _iface_exists(iface: str) -> bool:
    return Path(f"/sys/class/net/{iface}").exists()


def _pid_running(pid: int) -> bool:
    return pid > 0 and Path(f"/proc/{pid}").exists()


def is_profile_alive(name: str, prof: dict[str, Any]) -> tuple[bool, str | None, str | None]:
    """Verify tunnel has a live interface IP AND no dead-daemon zombie state."""
    iface = iface_for_profile(prof)
    local_ip, peer_ip = _get_iface_addr(iface)
    if not local_ip:
        return False, None, None

    proto = prof.get("protocol", "l2tp")
    if proto == "openvpn":
        pid_file = RUNTIME_DIR / f"ovpn-{name}.pid"
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text(encoding="utf-8").strip())
                if not _pid_running(pid) and not openvpn._find_orphan_ovpn_pids(name, iface):
                    pid_file.unlink(missing_ok=True)
                    return False, None, None
            except (ValueError, OSError):
                pass
    elif proto == "pptp":
        pid_file = Path(f"/var/run/{iface}.pid")
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text(encoding="utf-8").strip())
                if not _pid_running(pid) and not pptp._find_orphan_pptp_pids(name):
                    return False, None, None
            except (ValueError, OSError):
                pass

    return True, local_ip, peer_ip


def _cleanup_stale_pids() -> None:
    if os.geteuid() != 0 or not RUNTIME_DIR.exists():
        return
    for pid_path in RUNTIME_DIR.glob("ovpn-*.pid"):
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
        except (ValueError, OSError):
            pid = -1
        if not _pid_running(pid):
            pid_path.unlink(missing_ok=True)


def reconcile_startup_state(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Adopt already-running tunnels into desired state, clean zombie PIDs, and sync routes."""
    cfg = cfg or load_config()
    _cleanup_stale_pids()
    live_up: list[str] = []
    for name, prof in cfg["profiles"].items():
        if not prof.get("enabled", True):
            continue
        alive, _ip, _peer = is_profile_alive(name, prof)
        if alive:
            live_up.append(name)

    if live_up:
        existing_desired = set(get_desired_profiles())
        newly_adopted = [n for n in live_up if n not in existing_desired]
        if newly_adopted:
            _update_desired_profiles(add=newly_adopted)
            log_entry("INFO", "engine", f"Adopted already-active tunnel(s): {', '.join(newly_adopted)}")

    sync_out = sync_routes_locked(cfg)
    return {"adopted": live_up, "sync": sync_out}


def _get_iface_addr(iface: str) -> tuple[str | None, str | None]:
    if not _iface_exists(iface):
        return None, None
    res = run_logged(["ip", "-4", "-o", "addr", "show", "dev", iface], check=False, log_success=False)
    if res.returncode != 0:
        return None, None
    return parse_iface_ipv4(res.stdout)


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _load_tracked_prefs(routing: dict[str, Any]) -> set[int]:
    defaults = {
        int(routing.get("bypass_rule_pref", 8890)),
        int(routing.get("nat_rule_pref", 8900)),
        int(routing.get("subnet_rule_pref", 8910)),
    }
    raw = _load_json_dict(TRACKED_PREFS_FILE).get("prefs", [])
    return defaults | {int(p) for p in raw if isinstance(p, int)}


def _save_tracked_prefs(prefs: set[int]) -> None:
    if os.geteuid() != 0:
        return
    atomic_write_text(TRACKED_PREFS_FILE, json.dumps({"prefs": sorted(prefs)}) + "\n", mode=0o644)


def get_desired_profiles() -> list[str]:
    data = _load_json_dict(DESIRED_STATE_FILE)
    items = data.get("profiles", [])
    return [str(x) for x in items] if isinstance(items, list) else []


def _update_desired_profiles(add: list[str] | None = None, remove: list[str] | None = None) -> None:
    if os.geteuid() != 0:
        return
    cur = set(get_desired_profiles())
    if add:
        cur.update(add)
    if remove:
        cur.difference_update(remove)
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        DESIRED_STATE_FILE,
        json.dumps({"profiles": sorted(cur), "updated_at": time.time()}) + "\n",
        mode=0o644,
    )


def _record_runtime_state(
    *,
    errors: dict[str, str | None] | None = None,
    conflicts: dict[str, list[dict[str, str]]] | None = None,
) -> None:
    if os.geteuid() != 0:
        return
    state = _load_json_dict(RUNTIME_STATE_FILE)
    if errors is not None:
        err_map = state.setdefault("errors", {})
        for k, v in errors.items():
            if v:
                err_map[k] = v
            else:
                err_map.pop(k, None)
    if conflicts is not None:
        state["conflicts"] = conflicts
    state["updated_at"] = time.time()
    atomic_write_text(RUNTIME_STATE_FILE, json.dumps(state, indent=2) + "\n", mode=0o644)


def detect_environment(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Inspect active proxy TUN overlays, physical uplink gateway, local LANs & safe rule prefs."""
    cfg = cfg or load_config()
    managed_ifaces = {iface_for_profile(p) for p in cfg["profiles"].values()}

    addr_res = run_logged(["ip", "-4", "-br", "addr"], check=False, log_success=False)
    rule_res = run_logged(["ip", "-4", "rule", "show"], check=False, log_success=False)
    route_res = run_logged(["ip", "-4", "route", "show", "table", "main"], check=False, log_success=False)
    ps_res = run_logged(["ps", "-eo", "comm="], check=False, log_success=False)

    proxy_info = detect_proxy_overlays(
        addr_res.stdout if addr_res.returncode == 0 else "",
        rule_res.stdout if rule_res.returncode == 0 else "",
        ps_res.stdout if ps_res.returncode == 0 else "",
        managed_vpn_ifaces=managed_ifaces,
    )
    proxy_ifaces = set(proxy_info["interfaces"])
    local_lans = detect_local_lan_subnets(
        route_res.stdout if route_res.returncode == 0 else "",
        proxy_ifaces=proxy_ifaces,
        managed_vpn_ifaces=managed_ifaces,
    )
    uplink = parse_default_route(
        route_res.stdout if route_res.returncode == 0 else "",
        proxy_ifaces=proxy_ifaces,
        managed_vpn_ifaces=managed_ifaces,
    )

    routing = cfg["routing"]
    bypass_pref, nat_pref, subnet_pref = compute_safe_rule_priorities(
        proxy_info,
        auto_priority=bool(routing.get("auto_proxy_priority", True)),
        configured_bypass=int(routing.get("bypass_rule_pref", 8890)),
        configured_nat=int(routing.get("nat_rule_pref", 8900)),
        configured_subnet=int(routing.get("subnet_rule_pref", 8910)),
    )

    return {
        "proxy": proxy_info,
        "local_lans": local_lans,
        "uplink": uplink,
        "priorities": {
            "bypass": bypass_pref,
            "nat": nat_pref,
            "subnet": subnet_pref,
        },
        "rules_text": rule_res.stdout if rule_res.returncode == 0 else "",
    }


def _ipt_probe(args: list[str]) -> int:
    return subprocess.run(["iptables", *args], capture_output=True, text=True, check=False).returncode


def _ensure_chain(table: str, chain: str, parent_hook: str) -> None:
    if _ipt_probe(["-t", table, "-L", chain]) != 0:
        run_logged(["iptables", "-t", table, "-N", chain], check=True, category="iptables")
    run_logged(["iptables", "-t", table, "-F", chain], check=True, category="iptables", log_success=False)
    if _ipt_probe(["-t", table, "-C", parent_hook, "-j", chain]) != 0:
        run_logged(["iptables", "-t", table, "-I", parent_hook, "1", "-j", chain], check=True, category="iptables")


def _teardown_chain(table: str, chain: str, parent_hook: str) -> None:
    for _ in range(16):
        if _ipt_probe(["-t", table, "-C", parent_hook, "-j", chain]) != 0:
            break
        if run_logged(["iptables", "-t", table, "-D", parent_hook, "-j", chain], check=False, category="iptables").returncode != 0:
            break
    if _ipt_probe(["-t", table, "-L", chain]) == 0:
        run_logged(["iptables", "-t", table, "-F", chain], check=False, log_success=False)
        run_logged(["iptables", "-t", table, "-X", chain], check=False, log_success=False)


def _normalize_existing_rule(tokens: list[str]) -> tuple[int, str, str, str] | None:
    if len(tokens) < 4 or tokens[0] != "pref":
        return None
    try:
        pref = int(tokens[1])
    except ValueError:
        return None
    rest = tokens[2:]
    if "lookup" not in rest:
        return None
    table = rest[rest.index("lookup") + 1]
    if "to" in rest:
        raw_val = rest[rest.index("to") + 1]
        norm_val = f"{raw_val}/32" if "/" not in raw_val else raw_val
        return (pref, "to", norm_val, table)
    if "fwmark" in rest:
        return (pref, "fwmark", rest[rest.index("fwmark") + 1].lower(), table)
    return None


def _reconcile_ip_rules(desired: set[tuple[int, str, str, str]], routing: dict[str, Any]) -> None:
    """Add new policy rules before deleting stale ones (zero routing gap)."""
    tracked = _load_tracked_prefs(routing) | {r[0] for r in desired}
    _save_tracked_prefs(tracked)

    res = run_logged(["ip", "-4", "rule", "show"], check=False, log_success=False)
    existing_raw = parse_managed_rules(res.stdout, tracked) if res.returncode == 0 else []
    existing_norm: list[tuple[tuple[int, str, str, str] | None, list[str]]] = [
        (_normalize_existing_rule(toks), toks) for toks in existing_raw
    ]
    present = {norm for norm, _toks in existing_norm if norm is not None}

    for rule in sorted(desired):
        if rule not in present:
            pref, kind, val, table = rule
            run_logged(
                ["ip", "-4", "rule", "add", "pref", str(pref), kind, val, "lookup", table],
                check=False,
                category="route",
            )

    seen_keep: set[tuple[int, str, str, str]] = set()
    for norm, toks in existing_norm:
        if norm is not None and norm in desired and norm not in seen_keep:
            seen_keep.add(norm)
            continue
        run_logged(["ip", "-4", "rule", "del", *toks], check=False, category="route", log_success=False)


def _save_bypass_state(data: dict[str, dict[str, Any]]) -> None:
    if not data:
        BYPASS_STATE_FILE.unlink(missing_ok=True)
        return
    atomic_write_text(BYPASS_STATE_FILE, json.dumps(data, indent=2) + "\n", mode=0o644)


def _ensure_bypass_for_prefixes(
    prefixes: list[str],
    uplink: UplinkRoute,
    bypass_pref: int,
) -> None:
    if not prefixes:
        return
    route_cmds, _ = plan_bypass_rules_and_routes(prefixes, uplink, bypass_pref)
    bypass = _load_json_dict(BYPASS_STATE_FILE)
    for entry, cmd in zip(sorted(set(prefixes)), route_cmds):
        run_logged(cmd, check=True, category="route")
        bypass[entry] = {"gateway": uplink.gateway, "dev": uplink.dev, "src": uplink.src}
    _save_bypass_state(bypass)


def _cleanup_unused_bypass(keep_prefixes: set[str]) -> None:
    bypass = _load_json_dict(BYPASS_STATE_FILE)
    remaining: dict[str, dict[str, Any]] = {}
    for entry, meta in bypass.items():
        if entry in keep_prefixes:
            remaining[entry] = meta
            continue
        prefix = entry if "/" in entry else f"{entry}/32"
        cmd = ["ip", "-4", "route", "del", prefix]
        if meta.get("gateway"):
            cmd.extend(["via", meta["gateway"]])
        if meta.get("dev"):
            cmd.extend(["dev", meta["dev"]])
        run_logged(cmd, check=False, category="route", log_success=False)
    _save_bypass_state(remaining)


def _resolve_profile_server_ip(prof: dict[str, Any], cached: dict[str, str] | None = None) -> str:
    srv = prof["server"]
    try:
        return str(ipaddress.IPv4Address(srv))
    except ValueError:
        if cached and srv in cached:
            return cached[srv]
        return resolve_endpoint_ipv4(srv)


def sync_routes_locked(
    cfg: dict[str, Any] | None = None,
    *,
    exclude_profiles: set[str] | None = None,
    resolved_endpoints: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Reconcile all routes, Subnet Guard, proxy bypasses, NAT maps, and mangle rules."""
    cfg = cfg or load_config()
    excluded = exclude_profiles or set()
    routing = cfg["routing"]

    with _lock(ROUTES_LOCK_FILE):
        env = detect_environment(cfg)
        uplink: UplinkRoute | None = env["uplink"]
        local_lans: list[LocalLanSubnet] = env["local_lans"]
        bypass_pref = env["priorities"]["bypass"]
        nat_pref = env["priorities"]["nat"]
        subnet_pref = env["priorities"]["subnet"]

        active_ifaces: dict[str, tuple[str, str]] = {}
        for name, prof in cfg["profiles"].items():
            if name in excluded:
                continue
            iface = iface_for_profile(prof)
            alive, local_ip, _ = is_profile_alive(name, prof)
            if alive and local_ip:
                active_ifaces[name] = (iface, local_ip)
                run_logged(["sysctl", "-q", "-w", f"net.ipv4.conf.{iface}.rp_filter=2"], check=False, log_success=False)

        keep_prefixes: set[str] = set(routing.get("bypass_extra_cidrs", []))
        if routing.get("bypass_proxy_servers", True):
            for n in active_ifaces:
                try:
                    keep_prefixes.add(_resolve_profile_server_ip(cfg["profiles"][n], resolved_endpoints))
                except Exception:
                    pass

        _cleanup_unused_bypass(keep_prefixes)
        if keep_prefixes and uplink:
            _ensure_bypass_for_prefixes(sorted(keep_prefixes), uplink, bypass_pref)

        bypass = _load_json_dict(BYPASS_STATE_FILE)
        all_mangles = collect_all_mangle_rules(cfg)

        managed_tables: set[int] = {
            int(p["nat_map"]["table_id"])
            for p in cfg["profiles"].values()
            if p.get("nat_map")
        }
        for p in cfg["profiles"].values():
            for cr in p.get("custom_routes", []):
                if str(cr.get("table", "main")) != "main":
                    managed_tables.add(int(cr["table"]))
        for mr in all_mangles:
            if mr.get("route_table_id"):
                managed_tables.add(int(mr["route_table_id"]))
        for tid in managed_tables:
            run_logged(["ip", "-4", "route", "flush", "table", str(tid)], check=False, log_success=False)

        desired_rules: set[tuple[int, str, str, str]] = {
            (bypass_pref, "to", entry if "/" in entry else f"{entry}/32", "main")
            for entry in bypass.keys()
        }

        enabled_mangles = [
            mr for mr in all_mangles
            if mr.get("enabled", True) and (mr["profile"] == "global" or mr["profile"] in active_ifaces)
        ]

        needed_mangle_hooks: set[str] = set()
        needed_nat_hooks: set[str] = set()
        if active_ifaces:
            needed_mangle_hooks.add("POSTROUTING")
            needed_nat_hooks.add("POSTROUTING")
            if any(
                cfg["profiles"][n].get("nat_map") and cfg["profiles"][n]["nat_map"].get("enabled", True)
                for n in active_ifaces
            ):
                needed_mangle_hooks.add("OUTPUT")
                needed_nat_hooks.add("OUTPUT")
        for mr in enabled_mangles:
            if mr["table"] == "mangle":
                needed_mangle_hooks.add(mr["chain"])
            else:
                needed_nat_hooks.add(mr["chain"])

        for hook, chain in MANGLE_CHAINS.items():
            if hook in needed_mangle_hooks:
                _ensure_chain("mangle", chain, hook)
            else:
                _teardown_chain("mangle", chain, hook)
        for hook, chain in NAT_CHAINS.items():
            if hook in needed_nat_hooks:
                _ensure_chain("nat", chain, hook)
            else:
                _teardown_chain("nat", chain, hook)

        clamp_mss = bool(routing.get("clamp_mss", True))
        active_subnet_rules: set[str] = set()
        all_conflicts: dict[str, list[dict[str, str]]] = {}

        for name, prof in cfg["profiles"].items():
            iface = iface_for_profile(prof)
            if name not in active_ifaces:
                if _iface_exists(iface):
                    run_logged(["ip", "-4", "route", "flush", "table", "main", "dev", iface], check=False, log_success=False)
                continue

            _, local_ip = active_ifaces[name]
            desired, conflicts = compute_profile_routes(cfg, name, local_lans=local_lans)
            if conflicts:
                all_conflicts[name] = conflicts
                c_txt = ", ".join(f"{c['vpn_cidr']} overlaps {c['local_dev']} ({c['local_cidr']})" for c in conflicts)
                log_entry("WARN", "subnet_guard", f"Blocked overlapping route(s): {c_txt}. Use 1:1 NAT Map.", profile=name)
                emit_event(
                    "subnet_conflict",
                    f"LAN Subnet Conflict Protected ({prof['label']})",
                    f"{c_txt}. Configure 1:1 NAT Map to reach remote hosts safely.",
                    urgency="critical",
                    profile=name,
                )

            desired_by_cidr = {cidr: metric for cidr, metric in desired}

            cur_res = run_logged(["ip", "-4", "route", "show", "table", "main", "dev", iface], check=False, log_success=False)
            if cur_res.returncode == 0:
                for line in cur_res.stdout.splitlines():
                    parts = line.strip().split()
                    if not parts:
                        continue
                    dest = parts[0]
                    try:
                        norm_dest = str(ipaddress.IPv4Network(dest, strict=False))
                    except ValueError:
                        continue
                    if "proto" in parts and "kernel" in parts:
                        continue
                    cur_metric = 0
                    if "metric" in parts:
                        idx = parts.index("metric")
                        if idx + 1 < len(parts):
                            cur_metric = int(parts[idx + 1])
                    if desired_by_cidr.get(norm_dest) != cur_metric:
                        del_cmd = ["ip", "-4", "route", "del", dest, "dev", iface]
                        if cur_metric:
                            del_cmd.extend(["metric", str(cur_metric)])
                        run_logged(del_cmd, check=False, profile=name, category="route")

            for cidr, metric in desired:
                run_logged(
                    [
                        "ip", "-4", "route", "replace", cidr,
                        "dev", iface,
                        "src", local_ip,
                        "proto", "static",
                        "metric", str(metric),
                    ],
                    check=True,
                    profile=name,
                    category="route",
                )
                active_subnet_rules.add(cidr)

            for cr in compute_custom_route_specs(cfg, name):
                cr_cmd = ["ip", "-4", "route", "replace", cr["cidr"]]
                if cr.get("via"):
                    cr_cmd.extend(["via", cr["via"]])
                cr_cmd.extend(["dev", iface, "src", local_ip, "proto", "static", "metric", str(cr["metric"])])
                if str(cr.get("table", "main")) != "main":
                    cr_cmd.extend(["table", str(cr["table"])])
                else:
                    active_subnet_rules.add(cr["cidr"])
                run_logged(cr_cmd, check=True, profile=name, category="route")

            if clamp_mss:
                run_logged(
                    [
                        "iptables", "-t", "mangle", "-A", MANGLE_POST_CHAIN,
                        "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
                        "-j", "TCPMSS", "--clamp-mss-to-pmtu",
                    ],
                    check=True,
                    profile=name,
                    category="iptables",
                )
            nat_map = prof.get("nat_map")
            want_masq = True if not nat_map else bool(nat_map.get("masquerade", True))
            if want_masq:
                run_logged(
                    ["iptables", "-t", "nat", "-A", NAT_POST_CHAIN, "-o", iface, "-j", "MASQUERADE"],
                    check=True,
                    profile=name,
                    category="iptables",
                )

            if nat_map and nat_map.get("enabled", True):
                from_cidr = nat_map["from_cidr"]
                to_cidr = nat_map["to_cidr"]
                fwmark = nat_map["fwmark"]
                table_id = int(nat_map["table_id"])
                run_logged(
                    [
                        "ip", "-4", "route", "replace", to_cidr,
                        "dev", iface, "src", local_ip, "table", str(table_id),
                    ],
                    check=True,
                    profile=name,
                    category="route",
                )
                desired_rules.add((nat_pref, "fwmark", fwmark.lower(), str(table_id)))
                run_logged(
                    ["iptables", "-t", "mangle", "-A", MANGLE_OUT_CHAIN, "-d", from_cidr, "-j", "MARK", "--set-mark", fwmark],
                    check=True,
                    profile=name,
                    category="iptables",
                )
                run_logged(
                    ["iptables", "-t", "nat", "-A", NAT_OUT_CHAIN, "-d", from_cidr, "-j", "NETMAP", "--to", to_cidr],
                    check=True,
                    profile=name,
                    category="iptables",
                )

        for mr in enabled_mangles:
            mr_iface = active_ifaces[mr["profile"]][0] if mr["profile"] != "global" else None
            run_logged(build_mangle_rule_iptables_cmd(mr, iface=mr_iface), check=True, profile=mr["profile"], category="iptables")
            if mr["action"] == "MARK" and mr.get("route_table_id"):
                tid = int(mr["route_table_id"])
                desired_rules.add((nat_pref, "fwmark", mr["value"].lower(), str(tid)))
                if mr.get("route_cidr") and mr["profile"] in active_ifaces:
                    p_iface, p_ip = active_ifaces[mr["profile"]]
                    run_logged(
                        ["ip", "-4", "route", "replace", mr["route_cidr"], "dev", p_iface, "src", p_ip, "table", str(tid)],
                        check=True,
                        profile=mr["profile"],
                        category="route",
                    )

        for cidr in sorted(active_subnet_rules):
            desired_rules.add((subnet_pref, "to", cidr, "main"))

        _reconcile_ip_rules(desired_rules, routing)
        _record_runtime_state(conflicts=all_conflicts)
        _touch_state_stamp()
        return {
            "active": {k: {"iface": v[0], "local_ip": v[1]} for k, v in active_ifaces.items()},
            "conflicts": all_conflicts,
            "priorities": env["priorities"],
        }


def _resolve_targets(cfg: dict[str, Any], target: str, for_up: bool) -> list[str]:
    cleaned = target.strip().lower()
    if cleaned == "all":
        if for_up:
            return [
                name for name, prof in cfg["profiles"].items()
                if prof["enabled"] and prof.get("default_connect", True)
            ]
        return list(cfg["profiles"].keys())
    if not PROFILE_NAME_RE.match(cleaned) or cleaned not in cfg["profiles"]:
        raise ValueError(f"Unknown VPN profile: {target}")
    return [cleaned]


def connect_target(target: str, *, record_desired: bool = True) -> dict[str, Any]:
    """Connect one or all VPN profiles with dependency check, proxy bypass & Subnet Guard."""
    cfg = load_config()
    secrets = load_secrets(profile_names=list(cfg["profiles"].keys()))
    names = _resolve_targets(cfg, target, for_up=True)
    if record_desired:
        _update_desired_profiles(add=[n for n in names if cfg["profiles"][n]["enabled"]])

    with _lock(CTRL_LOCK_FILE):
        env = detect_environment(cfg)
        uplink: UplinkRoute | None = env["uplink"]
        if not uplink:
            msg = "No active physical IPv4 default gateway found"
            log_entry("ERROR", "engine", msg)
            raise RuntimeError(msg)

        # Ensure provider configs exist
        l2tp_conf = Path("/etc/ipsec.d/splitvpn.conf")
        if not l2tp_conf.exists() and any(cfg["profiles"][n]["protocol"] == "l2tp" for n in names):
            l2tp.sync_system_configs(cfg, secrets, left_ip=uplink.src, any_l2tp_up=False)

        bypass_pref = env["priorities"]["bypass"]
        resolved_map: dict[str, str] = {}
        if cfg["routing"].get("bypass_proxy_servers", True):
            for n in names:
                if cfg["profiles"][n]["enabled"]:
                    try:
                        ip = _resolve_profile_server_ip(cfg["profiles"][n])
                        resolved_map[cfg["profiles"][n]["server"]] = ip
                    except Exception as exc:
                        log_entry("WARN", "dns", f"Failed resolving {cfg['profiles'][n]['server']}: {exc}", profile=n)

            bypass_prefixes = list(resolved_map.values()) + list(cfg["routing"].get("bypass_extra_cidrs", []))
            if bypass_prefixes:
                _ensure_bypass_for_prefixes(bypass_prefixes, uplink, bypass_pref)
                with _lock(ROUTES_LOCK_FILE):
                    res = run_logged(["ip", "-4", "rule", "show"], check=False, log_success=False)
                    tracked = _load_tracked_prefs(cfg["routing"]) | {bypass_pref}
                    existing_norms = {
                        _normalize_existing_rule(toks)
                        for toks in (parse_managed_rules(res.stdout, tracked) if res.returncode == 0 else [])
                    }
                    for entry in sorted(set(bypass_prefixes)):
                        pfx = entry if "/" in entry else f"{entry}/32"
                        if (bypass_pref, "to", pfx, "main") not in existing_norms:
                            run_logged(["ip", "-4", "rule", "add", "pref", str(bypass_pref), "to", pfx, "lookup", "main"], check=False, category="route")

        results: dict[str, Any] = {}
        for name in names:
            prof = cfg["profiles"][name]
            if not prof["enabled"]:
                results[name] = {"ok": False, "error": "Profile is disabled"}
                continue

            dep = check_protocol_deps(prof["protocol"])
            if not dep["installed"]:
                msg = f"Missing {prof['protocol']} binary ({', '.join(dep['missing_binaries'])}). Install via Settings or: {dep['manual_command']}"
                _record_runtime_state(errors={name: msg})
                log_entry("ERROR", "deps", msg, profile=name)
                results[name] = {"ok": False, "error": msg}
                continue

            provider = get_provider(prof["protocol"])
            sec = secrets.get(name, {})
            ready, reason = provider.credentials_ready(prof, sec)
            if not ready:
                _record_runtime_state(errors={name: reason})
                log_entry("ERROR", "auth", reason, profile=name)
                results[name] = {"ok": False, "error": reason}
                continue

            iface = iface_for_profile(prof)
            alive, cur_ip, _ = is_profile_alive(name, prof)
            if alive and cur_ip:
                _record_runtime_state(errors={name: None})
                results[name] = {"ok": True, "iface": iface, "local_ip": cur_ip, "already_up": True}
                continue
            if _iface_exists(iface):
                # Clean leftover half-dead interface after crash before reconnecting
                try:
                    provider.disconnect(name, prof)
                except Exception:
                    pass

            try:
                res = provider.connect(name, prof, sec, cfg, uplink_src=uplink.src)
            except Exception as exc:
                res = {"ok": False, "error": str(exc)}
                log_entry("ERROR", prof["protocol"], f"Connect failed: {exc}", profile=name)

            if res.get("ok"):
                if res.get("resolved_ip"):
                    resolved_map[prof["server"]] = res["resolved_ip"]
                _record_runtime_state(errors={name: None})
                emit_event("connected", f"Connected: {prof['label']}", f"{iface} • IP {res.get('local_ip')}", profile=name)
            else:
                _record_runtime_state(errors={name: res.get("error", "Connect failed")})
                emit_event("error", f"Failed: {prof['label']}", res.get("error", "Unknown error"), urgency="critical", profile=name)
            results[name] = res

        sync_routes_locked(cfg, resolved_endpoints=resolved_map)
        return results


def disconnect_target(target: str, *, record_desired: bool = True) -> dict[str, Any]:
    """Disconnect one or all profiles and tear down their routes, NAT & mangle rules."""
    cfg = load_config()
    names = _resolve_targets(cfg, target, for_up=False)
    if record_desired:
        _update_desired_profiles(remove=names)

    with _lock(CTRL_LOCK_FILE):
        results: dict[str, Any] = {}
        l2tp_targets = [n for n in names if cfg["profiles"][n]["protocol"] == "l2tp"]
        other_targets = [n for n in names if cfg["profiles"][n]["protocol"] != "l2tp"]

        for name in other_targets:
            prof = cfg["profiles"][name]
            provider = get_provider(prof["protocol"])
            results[name] = provider.disconnect(name, prof)
            _record_runtime_state(errors={name: None})

        # Handle L2TP disconnects gracefully (batch StopCCN grace window).
        if l2tp_targets:
            was_up_l2tp: list[str] = []
            for name in l2tp_targets:
                iface = iface_for_profile(cfg["profiles"][name])
                if _iface_exists(iface):
                    was_up_l2tp.append(iface)
                l2tp._xl2tpd_cmd("disconnect-lac", name)
            if was_up_l2tp:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and any(_iface_exists(i) for i in was_up_l2tp):
                    time.sleep(0.2)
                time.sleep(1.2)
            for name in l2tp_targets:
                prof = cfg["profiles"][name]
                if prof["options"].get("ipsec_enabled", True):
                    run_logged(["ipsec", "down", f"splitvpn-{name}"], check=False, timeout=15, profile=name, category="l2tp")
                _record_runtime_state(errors={name: None})
                results[name] = {"ok": True, "iface": iface_for_profile(prof)}

        sync_routes_locked(cfg, exclude_profiles=set(names))

        # Restart xl2tpd cleanly if no L2TP tunnels remain active and any were just stopped.
        if l2tp_targets:
            any_l2tp_up = any(
                _get_iface_addr(iface_for_profile(p))[0] is not None
                for p in cfg["profiles"].values()
                if p["protocol"] == "l2tp"
            )
            if not any_l2tp_up:
                run_logged(["systemctl", "restart", "xl2tpd"], check=False, timeout=10, category="l2tp", log_success=False)

        emit_event("disconnected", "Disconnected", ", ".join(names))
        return results


def toggle_target(target: str) -> dict[str, Any]:
    cfg = load_config()
    if target.strip().lower() == "all":
        any_up = any(is_profile_alive(n, p)[0] for n, p in cfg["profiles"].items())
        if any_up:
            return {"action": "down", "results": disconnect_target("all")}
        return {"action": "up", "results": connect_target("all")}

    name = _resolve_targets(cfg, target, for_up=False)[0]
    alive, _ip, _peer = is_profile_alive(name, cfg["profiles"][name])
    if alive:
        return {"action": "down", "results": disconnect_target(name)}
    return {"action": "up", "results": connect_target(name)}


def set_cross_route_enabled(profile_name: str, cross_id: str, enabled: bool) -> dict[str, Any]:
    """Toggle one customizable cross-route item inside a profile and sync live routes."""
    with _lock(CTRL_LOCK_FILE):
        cfg = load_config()
        pname = profile_name.strip().lower()
        if pname not in cfg["profiles"]:
            raise ValueError(f"Unknown profile: {profile_name}")
        found = False
        for cr in cfg["profiles"][pname].get("cross_routes", []):
            if cr["id"] == cross_id:
                cr["enabled"] = bool(enabled)
                found = True
                break
        if not found:
            raise ValueError(f"Cross-route {cross_id!r} not found in profile {pname!r}")
        saved = save_config(cfg)
        sync_routes_locked(saved)
        log_entry("INFO", "cross", f"Set cross-route {cross_id}={enabled}", profile=pname)
        return saved["profiles"][pname]


def _apply_full_config_locked(payload: dict[str, Any], replace_secrets: bool = False) -> dict[str, Any]:
    """Validate, persist config + secrets, materialize providers & sync routes (caller holds lock)."""
    current_cfg = load_config()
    new_cfg = payload.get("config") or current_cfg
    validated_cfg = validate_config(new_cfg)
    profile_names = list(validated_cfg["profiles"].keys())
    current_secrets = load_secrets(profile_names=profile_names)

    incoming_secrets = payload.get("secrets")
    merged_secrets: dict[str, dict[str, str]] = {}
    for name in profile_names:
        prev = {} if replace_secrets else current_secrets.get(name, {})
        inc = (incoming_secrets or {}).get(name, {}) if isinstance(incoming_secrets, dict) else {}
        prof = validated_cfg["profiles"][name]
        resolved_user = str(
            inc.get("username") if (replace_secrets and "username" in inc) else (inc.get("username") or prof.get("username") or prev.get("username", ""))
        ).strip()
        merged_secrets[name] = {
            "username": resolved_user,
            "password": str(inc.get("password") or prev.get("password", "")),
            "psk": str(inc.get("psk") or prev.get("psk", "")),
            "wg_private_key": str(inc.get("wg_private_key") or prev.get("wg_private_key", "")).strip(),
            "wg_preshared_key": str(inc.get("wg_preshared_key") or prev.get("wg_preshared_key", "")).strip(),
            "ovpn_config": str(inc.get("ovpn_config") or prev.get("ovpn_config", "")),
        }
        prof["username"] = resolved_user
        provider = get_provider(prof["protocol"])
        ready, _ = provider.credentials_ready(prof, merged_secrets[name])
        prof["credentials_configured"] = ready

    saved_cfg = save_config(validated_cfg)
    saved_secrets = save_secrets(merged_secrets, profile_names)

    env = detect_environment(saved_cfg)
    left_ip = env["uplink"].src if env["uplink"] else None
    any_l2tp_up = any(
        _get_iface_addr(iface_for_profile(p))[0] is not None
        for p in saved_cfg["profiles"].values()
        if p["protocol"] == "l2tp"
    )

    l2tp.sync_system_configs(saved_cfg, saved_secrets, left_ip=left_ip, any_l2tp_up=any_l2tp_up)
    openvpn.sync_system_configs(saved_cfg, saved_secrets)
    pptp.sync_system_configs(saved_cfg, saved_secrets)

    stale_desired = [d for d in get_desired_profiles() if d not in validated_cfg["profiles"] or not validated_cfg["profiles"][d]["enabled"]]
    if stale_desired:
        _update_desired_profiles(remove=stale_desired)

    sync_routes_locked(saved_cfg)
    log_entry("INFO", "config", f"Applied configuration ({len(saved_cfg['profiles'])} profiles)")
    return saved_cfg


def apply_full_config(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate, persist config + secrets, materialize all 4 providers' files & sync routes."""
    with _lock(CTRL_LOCK_FILE):
        return _apply_full_config_locked(payload, replace_secrets=False)


def export_config_bundle(
    include_secrets: bool = False,
    cfg_override: dict[str, Any] | None = None,
    secret_drafts: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Export validated config bundle, reading secrets only when requested."""
    cfg = validate_config(cfg_override) if cfg_override is not None else load_config()
    sec: dict[str, dict[str, str]] | None = None
    if include_secrets:
        names = list(cfg["profiles"].keys())
        base_sec = load_secrets(profile_names=names)
        if secret_drafts:
            for pname, draft in secret_drafts.items():
                if pname in base_sec and isinstance(draft, dict):
                    for k, v in draft.items():
                        if v:
                            base_sec[pname][k] = str(v)
        sec = base_sec
    bundle = build_export_bundle(cfg, secrets=sec, include_secrets=include_secrets)
    log_entry("INFO", "config", f"Exported configuration bundle (secrets={bool(include_secrets)}, profiles={len(cfg['profiles'])})")
    return bundle


def import_config_bundle(raw_payload: Any, mode: str = "replace") -> dict[str, Any]:
    """Validate, back up existing config/secrets (.bak), and apply/merge an imported bundle."""
    imported_cfg, imported_sec, meta = parse_import_bundle(raw_payload)
    with _lock(CTRL_LOCK_FILE):
        if CONFIG_FILE.exists():
            atomic_write_text(CONFIG_DIR / "config.json.bak", CONFIG_FILE.read_text(encoding="utf-8"), mode=0o644)
        if SECRETS_FILE.exists():
            atomic_write_text(CONFIG_DIR / "secrets.json.bak", SECRETS_FILE.read_text(encoding="utf-8"), mode=0o600)

        current_cfg = load_config()
        current_sec = load_secrets(profile_names=list(current_cfg["profiles"].keys()))
        merged_cfg, merged_sec = merge_configs_for_import(
            current_cfg,
            imported_cfg,
            current_secrets=current_sec,
            imported_secrets=imported_sec,
            mode=mode,
        )
        replace_sec = mode == "replace" and imported_sec is not None
        saved_cfg = _apply_full_config_locked({"config": merged_cfg, "secrets": merged_sec}, replace_secrets=replace_sec)
        log_entry(
            "INFO",
            "config",
            f"Imported configuration bundle (format={meta['format']}, mode={mode}, secrets={meta['includes_secrets']}, profiles={len(saved_cfg['profiles'])})",
        )
        return {
            "ok": True,
            "mode": mode,
            "format": meta["format"],
            "imported_profiles": meta["profiles"],
            "includes_secrets": meta["includes_secrets"],
            "backup_created": True,
            "config": saved_cfg,
        }


def get_status() -> dict[str, Any]:
    """Gather unprivileged live status across all protocols, proxies, LAN subnets, and conflicts."""
    cfg = load_config()
    env = detect_environment(cfg)
    runtime_state = _load_json_dict(RUNTIME_STATE_FILE)
    runtime_errors = runtime_state.get("errors", {})
    runtime_conflicts = runtime_state.get("conflicts", {})
    rules_text = env["rules_text"]
    desired_set = set(get_desired_profiles())

    profiles_status: dict[str, Any] = {}
    active_count = 0
    for name, prof in cfg["profiles"].items():
        iface = iface_for_profile(prof)
        connected, local_ip, peer_ip = is_profile_alive(name, prof)
        if connected:
            active_count += 1

        active_routes: list[str] = []
        if connected:
            route_res = run_logged(["ip", "-4", "route", "show", "table", "main", "dev", iface], check=False, log_success=False)
            active_routes = [
                line.strip()
                for line in (route_res.stdout.splitlines() if route_res.returncode == 0 else [])
                if line.strip() and "proto kernel" not in line
            ]

        nat_map = prof.get("nat_map")
        nat_active = False
        if nat_map and nat_map.get("enabled", True) and connected:
            t_res = run_logged(
                ["ip", "-4", "route", "show", "table", str(nat_map["table_id"]), "dev", iface],
                check=False,
                log_success=False,
            )
            nat_active = bool(t_res.stdout.strip()) and (f"fwmark {nat_map['fwmark']}" in rules_text)

        _, live_conflicts = compute_profile_routes(cfg, name, local_lans=env["local_lans"])

        profiles_status[name] = {
            "label": prof["label"],
            "protocol": prof["protocol"],
            "enabled": prof["enabled"],
            "default_connect": prof.get("default_connect", True),
            "desired_up": name in desired_set,
            "server": prof["server"],
            "iface": iface,
            "connected": connected,
            "local_ip": local_ip,
            "peer_ip": peer_ip,
            "primary_subnets": prof["primary_subnets"],
            "extra_subnets": prof["extra_subnets"],
            "cross_routes": prof.get("cross_routes", []),
            "custom_routes": prof.get("custom_routes", []),
            "active_routes": active_routes,
            "nat_map": nat_map,
            "nat_active": nat_active,
            "mangle_rules": prof.get("mangle_rules", []),
            "options": prof["options"],
            "subnet_conflicts": runtime_conflicts.get(name) or live_conflicts,
            "last_error": runtime_errors.get(name),
        }

    return {
        "active_count": active_count,
        "total_profiles": len(cfg["profiles"]),
        "proxy": env["proxy"],
        "local_lans": [lan.to_dict() for lan in env["local_lans"]],
        "priorities": env["priorities"],
        "uplink": env["uplink"].to_dict() if env["uplink"] else None,
        "routing": cfg["routing"],
        "watchdog": cfg["watchdog"],
        "tray": cfg["tray"],
        "deps": check_all_deps(),
        "quick_cross_routes": collect_quick_cross_routes(cfg),
        "profiles": profiles_status,
        "mangle_rules": collect_all_mangle_rules(cfg),
    }


def _sample_ip_from_cidr(cidr: str) -> str:
    net = ipaddress.IPv4Network(cidr, strict=False)
    if net.num_addresses > 2:
        return str(net.network_address + 10 if net.num_addresses > 12 else net.network_address + 1)
    return str(net.network_address)


def verify_routing() -> dict[str, Any]:
    """Run non-destructive `ip route get` verification for endpoints, subnets, NAT & proxy TUNs."""
    status = get_status()
    cfg = load_config()
    env = detect_environment(cfg)
    checks: list[dict[str, Any]] = []
    proxy_ifaces = set(status["proxy"]["interfaces"])

    def _probe(label: str, cmd: list[str], expect_devs: set[str] | None, forbid_proxy: bool = True) -> None:
        res = run_logged(cmd, check=False, log_success=False)
        line = res.stdout.replace("\n", " ").strip()
        dev_ok = True if not expect_devs else any(f"dev {d}" in line for d in expect_devs)
        proxy_ok = (not forbid_proxy) or not any(f"dev {p}" in line for p in proxy_ifaces)
        checks.append({
            "label": label,
            "command": " ".join(cmd),
            "output": line,
            "ok": res.returncode == 0 and dev_ok and proxy_ok,
        })

    uplink_dev = status["uplink"]["dev"] if status["uplink"] else None
    for name, prof in cfg["profiles"].items():
        pstat = status["profiles"][name]
        if not pstat["connected"]:
            continue
        try:
            srv_ip = _resolve_profile_server_ip(prof)
            if uplink_dev:
                _probe(f"Server bypass ({name})", ["ip", "-4", "route", "get", srv_ip], {uplink_dev})
        except Exception:
            pass

        desired, conflicts = compute_profile_routes(cfg, name, local_lans=env["local_lans"])
        for cidr, _metric in desired:
            # Verify primary routes belong to this tunnel (or higher-priority active tunnel)
            sample = _sample_ip_from_cidr(cidr)
            active_devs = {p["iface"] for p in status["profiles"].values() if p["connected"]}
            _probe(f"Route {cidr} ({name})", ["ip", "-4", "route", "get", sample], active_devs)

        if conflicts:
            for c in conflicts:
                checks.append({
                    "label": f"Subnet Guard ({name})",
                    "command": "LAN overlap check",
                    "output": f"Blocked {c['vpn_cidr']} (overlaps {c['local_dev']} {c['local_cidr']}); use 1:1 NAT Map",
                    "ok": True,
                })

        nat_map = prof.get("nat_map")
        if nat_map and nat_map.get("enabled", True):
            mapped_sample = _sample_ip_from_cidr(nat_map["to_cidr"])
            _probe(
                f"NAT reroute ({name} {nat_map['to_cidr']} fwmark {nat_map['fwmark']})",
                ["ip", "-4", "route", "get", mapped_sample, "mark", nat_map["fwmark"]],
                {pstat["iface"]},
            )
            if uplink_dev:
                _probe(
                    f"Local LAN preserved ({nat_map['to_cidr']} no mark)",
                    ["ip", "-4", "route", "get", mapped_sample],
                    {uplink_dev},
                )

    if status["proxy"]["active"] and proxy_ifaces:
        _probe(
            f"Public traffic stays inside proxy ({', '.join(sorted(proxy_ifaces))})",
            ["ip", "-4", "route", "get", "1.1.1.1"],
            proxy_ifaces,
            forbid_proxy=False,
        )

    return {"ok": all(c["ok"] for c in checks), "checks": checks, "status": status}
