"""Comprehensive unit & integration test suite for SplitRoute VPN."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from splitvpn import cli, config, ctl, deps, desktop, engine, logger, net, proxy_detect, tray, watchdog  # noqa: E402
from splitvpn.providers import l2tp, openvpn, pptp, wireguard  # noqa: E402

_TEST_LOG_DIR: tempfile.TemporaryDirectory[str] | None = None
_LOG_PATCHES: list[mock._patch[object]] = []


def setUpModule() -> None:
    global _TEST_LOG_DIR
    _TEST_LOG_DIR = tempfile.TemporaryDirectory()
    td = Path(_TEST_LOG_DIR.name)
    _LOG_PATCHES.extend([
        mock.patch.object(logger, "LOG_FILE", td / "splitvpn.log"),
        mock.patch.object(logger, "EVENTS_FILE", td / "events.jsonl"),
        mock.patch.object(logger, "_fallback_user_log", return_value=td / "splitvpn.log"),
    ])
    for p in _LOG_PATCHES:
        p.start()


def tearDownModule() -> None:
    for p in reversed(_LOG_PATCHES):
        p.stop()
    _LOG_PATCHES.clear()
    if _TEST_LOG_DIR is not None:
        _TEST_LOG_DIR.cleanup()


class TestConfigAndMigration(unittest.TestCase):
    def test_default_config_validates_and_uses_doc_ips(self) -> None:
        cfg = config.default_config()
        validated = config.validate_config(cfg)
        self.assertEqual(validated["version"], 2)
        self.assertIn("dc-primary", validated["profiles"])
        self.assertIn("dc-dr", validated["profiles"])
        self.assertIn("office-nat", validated["profiles"])
        self.assertEqual(validated["profiles"]["dc-primary"]["server"], "198.51.100.10")

    def test_reserved_table_and_duplicate_prefs_rejected(self) -> None:
        cfg = config.default_config()
        cfg["routing"]["nat_rule_pref"] = cfg["routing"]["bypass_rule_pref"]
        with self.assertRaises(ValueError):
            config.validate_config(cfg)

        cfg2 = config.default_config()
        cfg2["profiles"]["office-nat"]["nat_map"]["table_id"] = 2022
        with self.assertRaises(ValueError):
            config.validate_config(cfg2)

    def test_migrate_legacy_l2tp_config(self) -> None:
        legacy_cfg = {
            "version": 1,
            "routing": {
                "primary_metric": 100,
                "cross_metric": 200,
                "mtu": 1400,
                "mru": 1400,
                "clamp_mss": True,
                "bypass_clash_servers": True,
                "bypass_rule_pref": 8890,
                "nat_rule_pref": 8900,
                "subnet_rule_pref": 8910,
            },
            "profiles": {
                "edge-a": {
                    "label": "Edge A",
                    "enabled": True,
                    "server_ip": "198.51.100.11",
                    "username": "user-a",
                    "unit": 10,
                    "ipsec_enabled": True,
                    "primary_subnets": ["10.10.0.0/24"],
                    "cross_profiles": ["edge-b"],
                },
                "edge-b": {
                    "label": "Edge B",
                    "enabled": True,
                    "server_ip": "198.51.100.22",
                    "username": "user-b",
                    "unit": 11,
                    "ipsec_enabled": False,
                    "primary_subnets": ["10.20.0.0/24"],
                    "cross_target": "edge-a",
                },
            },
        }
        legacy_sec = {
            "edge-a": {"username": "user-a", "password": "secret-a", "psk": "psk-a"},
            "edge-b": {"username": "user-b", "password": "secret-b", "psk": ""},
        }
        v2_cfg, v2_sec = config.migrate_legacy_l2tp_config(legacy_cfg, legacy_sec)
        self.assertEqual(v2_cfg["version"], 2)
        self.assertEqual(v2_cfg["profiles"]["edge-a"]["protocol"], "l2tp")
        self.assertEqual(v2_cfg["profiles"]["edge-a"]["server"], "198.51.100.11")
        self.assertTrue(v2_cfg["profiles"]["edge-a"]["options"]["ipsec_enabled"])
        self.assertFalse(v2_cfg["profiles"]["edge-b"]["options"]["ipsec_enabled"])
        self.assertEqual(v2_cfg["profiles"]["edge-a"]["cross_routes"][0]["target_profile"], "edge-b")
        self.assertTrue(v2_cfg["profiles"]["edge-a"]["cross_routes"][0]["enabled"])
        self.assertEqual(v2_cfg["profiles"]["edge-b"]["cross_routes"][0]["target_profile"], "edge-a")
        self.assertFalse(v2_cfg["profiles"]["edge-b"]["cross_routes"][0]["enabled"])
        self.assertEqual(v2_sec["edge-a"]["psk"], "psk-a")


class TestProxyDetectAndSubnetGuard(unittest.TestCase):
    def test_detects_clash_singbox_xray_and_skips_vpn_ifaces(self) -> None:
        ip_addr = "\n".join([
            "lo               UNKNOWN        127.0.0.1/8 ::1/128",
            "wlp2s0           UP             192.168.1.50/24",
            "Meta             UNKNOWN        198.18.0.1/16",
            "singbox0         UNKNOWN        172.19.0.1/30",
            "ppp10            POINTOPOINT    10.250.0.2/32",
            "wg11             UNKNOWN        10.66.66.2/32",
        ])
        ip_rule = "\n".join([
            "0:      from all lookup local",
            "9000:   from all lookup 2022",
            "9020:   from all lookup 2025",
            "32766:  from all lookup main",
        ])
        ps_out = "mihomo -d /etc/mihomo\nsing-box run -c /etc/sing-box/config.json\n"
        info = proxy_detect.detect_proxy_overlays(
            ip_addr,
            ip_rule,
            ps_out,
            managed_vpn_ifaces={"ppp10", "wg11"},
        )
        self.assertTrue(info["active"])
        self.assertEqual(info["min_rule_pref"], 9000)
        self.assertIn("Meta", info["interfaces"])
        self.assertIn("singbox0", info["interfaces"])
        self.assertNotIn("ppp10", info["interfaces"])
        self.assertNotIn("wg11", info["interfaces"])

        # Auto-priority shifts rules cleanly below min_rule_pref when defaults collide
        proxy_low = {"min_rule_pref": 500}
        b, n, s = proxy_detect.compute_safe_rule_priorities(proxy_low, auto_priority=True)
        self.assertTrue(220 < b < n < s < 500)

    def test_lan_detection_and_subnet_guard(self) -> None:
        route_main = "\n".join([
            "default via 192.168.1.1 dev wlp2s0 proto dhcp src 192.168.1.42 metric 600",
            "192.168.1.0/24 dev wlp2s0 proto kernel scope link src 192.168.1.42 metric 600",
            "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1",
            "198.18.0.0/15 dev Meta proto kernel scope link src 198.18.0.1",
        ])
        lans = proxy_detect.detect_local_lan_subnets(
            route_main,
            proxy_ifaces={"Meta"},
            managed_vpn_ifaces={"ppp10"},
        )
        self.assertEqual(len(lans), 1)
        self.assertEqual(lans[0].cidr, "192.168.1.0/24")
        self.assertEqual(lans[0].dev, "wlp2s0")

        # Profile trying to route 192.168.1.0/24 should get blocked by Subnet Guard while 10.10.0.0/24 remains
        cfg = config.default_config()
        cfg["profiles"]["dc-primary"]["primary_subnets"] = ["10.10.0.0/24", "192.168.1.0/24"]
        routes, conflicts = net.compute_profile_routes(cfg, "dc-primary", local_lans=lans)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]["vpn_cidr"], "192.168.1.0/24")
        self.assertEqual([c for c, _m in routes], ["10.10.0.0/24"])

    def test_customizable_cross_routes_and_iptables_builder(self) -> None:
        cfg = config.default_config()
        cfg["profiles"]["dc-primary"]["cross_routes"] = [
            {
                "id": "x-custom",
                "enabled": True,
                "label": "Custom DR & Mgmt via Primary",
                "target_profile": "dc-dr",
                "subnets": ["10.90.0.0/24"],
                "metric": 250,
                "quick_toggle": True,
            },
            {
                "id": "x-direct-sub",
                "enabled": True,
                "label": "Custom Subnet Only",
                "target_profile": "",
                "subnets": ["10.91.0.0/24"],
                "metric": 260,
                "quick_toggle": True,
            },
        ]
        validated = config.validate_config(cfg)
        routes, conflicts = net.compute_profile_routes(validated, "dc-primary")
        self.assertFalse(conflicts)
        self.assertIn(("10.10.0.0/24", 100), routes)
        self.assertIn(("10.90.0.0/24", 250), routes)
        self.assertIn(("10.91.0.0/24", 260), routes)

        uplink = net.UplinkRoute(gateway="192.0.2.1", dev="eth0", src="192.0.2.50")
        rcmds, rules = net.plan_bypass_rules_and_routes(["198.51.100.10"], uplink, 8890)
        self.assertEqual(rcmds[0][:6], ["ip", "-4", "route", "replace", "198.51.100.10/32", "via"])
        self.assertEqual(rules[0], ["pref", "8890", "to", "198.51.100.10/32", "lookup", "main"])

        rule = config.validate_config({
            **cfg,
            "mangle_rules": [{
                "id": "r1",
                "enabled": True,
                "profile": "global",
                "chain": "OUTPUT",
                "protocol": "tcp",
                "dst_cidr": "10.99.0.0/24",
                "dport": "443,8443",
                "action": "MARK",
                "value": "0x200",
                "comment": "test",
            }],
        })["mangle_rules"][0]
        cmd = net.build_mangle_rule_iptables_cmd(rule)
        self.assertIn("multiport", cmd)
        self.assertIn("0x200", cmd)


class TestProviders(unittest.TestCase):
    def test_l2tp_plain_vs_ipsec_and_pptp_render(self) -> None:
        cfg = config.default_config()
        secrets = {
            "dc-primary": {"username": "u1", "password": "p1", "psk": "psk1"},
            "dc-dr": {},
            "office-nat": {"username": "u3", "password": "p3", "psk": ""},
        }
        ipsec_txt = l2tp.render_ipsec_conf(cfg, left_ip="192.0.2.50")
        self.assertIn("conn splitvpn-dc-primary", ipsec_txt)
        self.assertIn("left=192.0.2.50", ipsec_txt)
        self.assertNotIn("office-nat", ipsec_txt)  # ipsec_enabled=False

        ppp_opts = l2tp.render_ppp_options("dc-primary", cfg["profiles"]["dc-primary"], "u1", cfg["routing"])
        self.assertIn("nodefaultroute", ppp_opts)
        self.assertIn("ipparam dc-primary", ppp_opts)

        pptp_prof = {
            "server": "198.51.100.40",
            "unit": 14,
            "options": {"require_mppe": True, "refuse_eap": True},
        }
        pptp_peer = pptp.render_pptp_peer("corp-pptp", pptp_prof, "u4", cfg["routing"])
        self.assertIn("nodefaultroute", pptp_peer)
        self.assertIn("require-mppe-128", pptp_peer)
        self.assertIn('pty "pptp 198.51.100.40 --nolaunchpppd"', pptp_peer)

    def test_wireguard_conf_parser_and_strip_render(self) -> None:
        sample_wg = """
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.66.2/32, fd00::2/64
DNS = 1.1.1.1
MTU = 1380

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Endpoint = 203.0.113.55:51820
AllowedIPs = 0.0.0.0/0, 10.77.0.0/24
PersistentKeepalive = 20
"""
        parsed = wireguard.parse_wg_conf(sample_wg)
        self.assertEqual(parsed["server"], "203.0.113.55")
        self.assertEqual(parsed["options"]["endpoint_port"], 51820)
        self.assertEqual(parsed["options"]["address_cidr"], "10.66.66.2/32")
        self.assertEqual(parsed["primary_subnets"], ["10.77.0.0/24"])  # 0.0.0.0/0 stripped

        strip = wireguard.render_wg_strip_conf(
            {"options": parsed["options"]},
            parsed["secrets"],
            "203.0.113.55",
        )
        self.assertNotIn("DNS =", strip)
        self.assertIn("Endpoint = 203.0.113.55:51820", strip)

    def test_openvpn_sanitizer_strips_hijack_directives_keeps_certs(self) -> None:
        raw_ovpn = """client
dev tun
proto udp
remote vpn.example.org 1194
redirect-gateway def1 bypass-dhcp
dhcp-option DNS 8.8.8.8
route 0.0.0.0 0.0.0.0
auth-user-pass
up /etc/openvpn/update-resolv-conf
<ca>
-----BEGIN CERTIFICATE-----
MOCKCA
-----END CERTIFICATE-----
</ca>
"""
        parsed = openvpn.parse_and_sanitize_ovpn(raw_ovpn)
        self.assertEqual(parsed["server"], "vpn.example.org")
        self.assertEqual(parsed["options"]["port"], 1194)
        self.assertTrue(parsed["options"]["use_user_pass"])
        san = parsed["sanitized_ovpn"]
        self.assertIn("# stripped-by-splitvpn: redirect-gateway", san)
        self.assertIn("# stripped-by-splitvpn: dhcp-option DNS 8.8.8.8", san)
        self.assertIn("MOCKCA", san)


class TestDepsLoggerWatchdogAndCtl(unittest.TestCase):
    def test_deps_os_detection_and_non_debian_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            os_rel = Path(td) / "os-release"
            os_rel.write_text('ID=arch\nPRETTY_NAME="Arch Linux"\n', encoding="utf-8")
            os_info = deps.detect_os_family(os_rel)
            self.assertFalse(os_info["is_debian_ubuntu"])

            with mock.patch("splitvpn.deps.detect_os_family", return_value=os_info):
                res = deps.install_protocol_deps("wireguard")
                self.assertFalse(res["ok"])
                self.assertIn("Debian/Ubuntu", res["error"])
                self.assertIn("wireguard-tools", res["manual_command"])

    def test_logger_redacts_secrets_and_filters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "splitvpn.log"
            ev_path = Path(td) / "events.jsonl"
            with (
                mock.patch.object(logger, "LOG_FILE", log_path),
                mock.patch.object(logger, "EVENTS_FILE", ev_path),
                mock.patch.object(logger, "_fallback_user_log", return_value=log_path),
            ):
                logger.log_entry(
                    "ERROR",
                    "cmd",
                    'PSK "SuperSecret99" failed for PrivateKey = AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF=',
                    profile="dc-primary",
                    command=["ipsec", "up", "splitvpn-dc-primary"],
                    returncode=1,
                )
                logger.log_entry("INFO", "watchdog", "Network switched", profile="system")
                recs = logger.read_logs(level_filter="ERRORS")
                self.assertEqual(len(recs), 1)
                self.assertIn("***", recs[0]["message"])
                self.assertNotIn("SuperSecret99", recs[0]["message"])
                self.assertNotIn("AbCdEfGh", recs[0]["message"])

                recs_wd = logger.read_logs(category_filter="watchdog")
                self.assertEqual(len(recs_wd), 1)
                self.assertEqual(recs_wd[0]["message"], "Network switched")

    def test_watchdog_handles_network_switch(self) -> None:
        cfg = config.default_config()
        lan1 = [proxy_detect.LocalLanSubnet("192.168.1.0/24", "wlp2s0", "192.168.1.10")]
        lan2 = [proxy_detect.LocalLanSubnet("10.50.0.0/24", "eth0", "10.50.0.10")]
        env1 = {
            "uplink": net.UplinkRoute("192.168.1.1", "wlp2s0", "192.168.1.10"),
            "local_lans": lan1,
            "proxy": {"interfaces": ["Meta"], "min_rule_pref": 9000},
        }
        env2 = {
            "uplink": net.UplinkRoute("10.50.0.1", "eth0", "10.50.0.10"),
            "local_lans": lan2,
            "proxy": {"interfaces": ["Meta"], "min_rule_pref": 9000},
        }
        state: dict = {}
        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.reconcile_startup_state") as m_rec,
            mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["dc-primary"]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env1),
            mock.patch("splitvpn.watchdog.is_profile_alive", return_value=(True, "10.250.0.2", "10.250.0.1")),
        ):
            watchdog.run_watchdog_once(state)
            m_rec.assert_called_once_with(cfg)

        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["dc-primary"]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env2),
            mock.patch("splitvpn.watchdog.disconnect_target") as m_disc,
            mock.patch("splitvpn.watchdog.connect_target", return_value={"dc-primary": {"ok": True}}) as m_conn,
            mock.patch("splitvpn.watchdog.emit_event") as m_ev,
        ):
            watchdog.run_watchdog_once(state)
            m_disc.assert_called_once_with("dc-primary", record_desired=False)
            m_conn.assert_called_once_with("dc-primary", record_desired=False)
            m_ev.assert_called()

    def test_watchdog_recovers_missing_desired_immediately_on_startup(self) -> None:
        cfg = config.default_config()
        env = {
            "uplink": net.UplinkRoute("192.168.1.1", "wlp2s0", "192.168.1.10"),
            "local_lans": [],
            "proxy": {"interfaces": [], "min_rule_pref": None},
        }
        state: dict = {}
        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.reconcile_startup_state"),
            mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["dc-primary"]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env),
            mock.patch("splitvpn.watchdog.is_profile_alive", return_value=(False, None, None)),
            mock.patch("splitvpn.watchdog.connect_target", return_value={"dc-primary": {"ok": True}}) as m_conn,
            mock.patch("splitvpn.watchdog.emit_event"),
        ):
            watchdog.run_watchdog_once(state)
            m_conn.assert_called_once_with("dc-primary", record_desired=False)

    def test_engine_startup_reconcile_adopts_live_and_cleans_stale_pid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = Path(td)
            stale_pid = rt / "ovpn-old.pid"
            stale_pid.write_text("99999999\n", encoding="utf-8")
            cfg = config.default_config()
            with (
                mock.patch.object(engine, "RUNTIME_DIR", rt),
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(engine, "is_profile_alive", side_effect=lambda n, p: (n == "dc-primary", "10.250.0.2" if n == "dc-primary" else None, None)),
                mock.patch.object(engine, "get_desired_profiles", return_value=[]),
                mock.patch.object(engine, "_update_desired_profiles") as m_des,
                mock.patch.object(engine, "sync_routes_locked", return_value={"active": {"dc-primary": {"iface": "ppp10"}}}) as m_sync,
            ):
                out = engine.reconcile_startup_state(cfg)
                self.assertEqual(out["adopted"], ["dc-primary"])
                m_des.assert_called_once_with(add=["dc-primary"])
                m_sync.assert_called_once_with(cfg)
                self.assertFalse(stale_pid.exists())

    def test_tray_reports_active_status_and_pixmap_when_disconnected(self) -> None:
        import gi
        gi.require_version("GLib", "2.0")
        from gi.repository import GLib

        fake_st = {
            "active_count": 0,
            "tray": {"enabled": True, "show_notifications": False},
            "proxy": {"active": False, "overlays": []},
            "priorities": {"bypass": 8890},
            "profiles": {
                "dc-primary": {
                    "label": "DC Primary",
                    "protocol": "l2tp",
                    "enabled": True,
                    "connected": False,
                    "local_ip": None,
                    "primary_subnets": ["10.10.0.0/24"],
                    "server": "198.51.100.10",
                    "last_error": None,
                }
            },
            "quick_cross_routes": [],
        }
        with mock.patch("splitvpn.tray.get_status", return_value=fake_st):
            loop = GLib.MainLoop()
            svc = tray.SplitVpnTrayService(loop)
            status_v = svc._on_sni_get_prop(None, "", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "Status")
            icon_v = svc._on_sni_get_prop(None, "", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "IconName")
            pixmap_v = svc._on_sni_get_prop(None, "", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "IconPixmap")
            self.assertEqual(status_v.unpack(), "Active")
            self.assertTrue(icon_v.unpack().endswith("splitvpn-disconnected.svg"))
            self.assertGreaterEqual(len(pixmap_v.unpack()), 1)

    def test_ctl_rejects_shell_injection_targets(self) -> None:
        self.assertEqual(ctl.main_ctl(["up", "../bad"]), 1)
        self.assertEqual(ctl.main_ctl(["set-cross", "dc-primary;id", "x", "1"]), 1)


class TestPrivacyAndReleaseHygiene(unittest.TestCase):
    def test_no_personal_or_private_infra_identifiers_in_repo(self) -> None:
        import hashlib
        import re

        # One-way SHA-256 16-hex prefixes so ZERO restricted strings appear even inside tests
        forbidden_digests = {
            "8bd8b63d5cc9b960",
            "247f6edcbc7eeacf",
            "25da36bdeed44fff",
            "98ad125abc2b69f3",
            "39c3f692abd7d8d9",
            "2c1f78cc88808ef6",
            "ca3a0cadd233a92c",
            "f3264ed700dd24dc",
            "a06e83684d01f973",
            "72ab994fa2eb426c",
            "e7bb1726d720e6fb",
        }
        forbidden_substrings = [
            "10." + "41.",
            "10." + "42.",
            "192.168." + "41.",
            "192.168." + "42.",
            "192.168." + "20.",
            "192.168." + "88.",
            "192.168." + "10.",
            "192.168." + "11.",
        ]
        exts = {".py", ".js", ".json", ".md", ".sh", ".toml", ".css", ".policy", ".rules", ".desktop", ".service", ".conf", ""}
        hits: list[str] = []
        for path in ROOT_DIR.rglob("*"):
            if path.is_dir() or "__pycache__" in path.parts or ".git" in path.parts:
                continue
            if path.suffix not in exts:
                continue
            txt = path.read_text(encoding="utf-8", errors="replace").lower()
            for tok in re.findall(r"[a-z0-9!.@_-]{4,}", txt):
                if hashlib.sha256(tok.encode()).hexdigest()[:16] in forbidden_digests:
                    hits.append(f"{path.relative_to(ROOT_DIR)} matched token digest")
                if len(tok) <= 40:
                    for i in range(len(tok)):
                        for j in range(i + 4, min(len(tok), i + 14) + 1):
                            if hashlib.sha256(tok[i:j].encode()).hexdigest()[:16] in forbidden_digests:
                                hits.append(f"{path.relative_to(ROOT_DIR)} matched subtoken digest")
                                break
            for sub in forbidden_substrings:
                if sub in txt:
                    hits.append(f"{path.relative_to(ROOT_DIR)} contains {sub}")
        self.assertEqual(hits, [], f"Privacy leak(s) detected: {hits}")


class TestHelpAndMarkupHygiene(unittest.TestCase):
    def test_all_gui_help_keys_exist_and_buttons_have_no_escaped_amp(self) -> None:
        import re
        from splitvpn import help_texts

        gui_src = (ROOT_DIR / "splitvpn" / "gui.py").read_text(encoding="utf-8")
        used_keys = set(re.findall(r'help_key\s*=\s*"([^"]+)"', gui_src))
        used_keys.update(re.findall(r'_attach_help\([^,]+,\s*"([^"]+)"', gui_src))
        self.assertTrue(used_keys, "No help keys found in gui.py")
        missing = sorted(k for k in used_keys if k not in help_texts.FIELD_HELP)
        self.assertEqual(missing, [], f"Missing help_texts definitions: {missing}")

        for k, entry in help_texts.FIELD_HELP.items():
            self.assertEqual(len(entry), 3, f"Invalid help tuple for {k}")
            self.assertTrue(all(isinstance(x, str) and x.strip() for x in entry), f"Empty field help for {k}")

        self.assertGreaterEqual(len(help_texts.SETTINGS_GUIDE_SECTIONS), 4)
        bad_buttons = re.findall(r'Gtk\.Button\([^)]*&amp;[^)]*\)', gui_src)
        self.assertEqual(bad_buttons, [], f"Gtk.Button label contains literal &amp;: {bad_buttons}")
        double_esc = re.findall(r'_esc\([^)]*&amp;[^)]*\)', gui_src)
        self.assertEqual(double_esc, [], f"Double-escaped _esc(...&amp;...): {double_esc}")


class TestConfigExportAndImport(unittest.TestCase):
    def test_build_export_bundle_and_parse_all_formats(self) -> None:
        cfg = config.default_config()
        secrets = {"dc-primary": {"username": "ops", "password": "secret-pw", "psk": "secret-psk"}}

        no_sec = config.build_export_bundle(cfg, secrets=secrets, include_secrets=False)
        self.assertEqual(no_sec["format"], "splitvpn-bundle")
        self.assertFalse(no_sec["includes_secrets"])
        self.assertNotIn("secrets", no_sec)
        self.assertFalse(no_sec["config"]["profiles"]["dc-primary"]["credentials_configured"])

        with_sec = config.build_export_bundle(cfg, secrets=secrets, include_secrets=True)
        self.assertTrue(with_sec["includes_secrets"])
        self.assertEqual(with_sec["secrets"]["dc-primary"]["password"], "secret-pw")

        for raw, exp_fmt, exp_sec in (
            (no_sec, "splitvpn-bundle", False),
            (with_sec, "splitvpn-bundle", True),
            ({"config": cfg, "secrets": secrets}, "payload", True),
            (cfg, "raw-config", False),
        ):
            parsed_cfg, parsed_sec, meta = config.parse_import_bundle(raw)
            self.assertEqual(meta["format"], exp_fmt)
            self.assertEqual(meta["includes_secrets"], exp_sec)
            self.assertIn("dc-primary", parsed_cfg["profiles"])
            self.assertEqual(parsed_sec is not None, exp_sec)

        with self.assertRaises(ValueError):
            config.parse_import_bundle({"format": "other-tool", "config": cfg})

    def test_merge_mode_resolves_interface_collision_and_keeps_existing(self) -> None:
        cur = config.default_config()
        cur_sec = {"dc-primary": {"password": "keep-me"}}

        imp = copy.deepcopy(config.default_config())
        # Keep only one brand-new profile colliding on protocol=l2tp & unit=10 (ppp10)
        new_prof = copy.deepcopy(imp["profiles"]["dc-primary"])
        new_prof["label"] = "Team Staging"
        new_prof["cross_routes"] = []
        imp["profiles"] = {"team-staging": new_prof}
        imp["routing"]["primary_metric"] = 150

        merged_cfg, merged_sec = config.merge_configs_for_import(
            cur,
            imp,
            current_secrets=cur_sec,
            imported_secrets={"team-staging": {"password": "team-pw"}},
            mode="merge",
        )
        self.assertIn("dc-primary", merged_cfg["profiles"])
        self.assertIn("team-staging", merged_cfg["profiles"])
        self.assertNotEqual(merged_cfg["profiles"]["team-staging"]["unit"], cur["profiles"]["dc-primary"]["unit"])
        # Existing global settings stay preserved in merge mode
        self.assertEqual(merged_cfg["routing"]["primary_metric"], cur["routing"]["primary_metric"])
        self.assertEqual(merged_sec["dc-primary"]["password"], "keep-me")
        self.assertEqual(merged_sec["team-staging"]["password"], "team-pw")

    def test_engine_import_creates_backups_and_persists_replace_and_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td) / "etc"
            rdir = Path(td) / "run"
            cdir.mkdir()
            rdir.mkdir()
            cfile = cdir / "config.json"
            sfile = cdir / "secrets.json"

            cur_cfg = config.default_config()
            config.save_config(cur_cfg, cfile)
            config.save_secrets({"dc-primary": {"username": "ops", "password": "old"}}, list(cur_cfg["profiles"]), sfile)

            imp_cfg = copy.deepcopy(cur_cfg)
            added = copy.deepcopy(imp_cfg["profiles"]["dc-dr"])
            added["label"] = "Extra Peer"
            added["unit"] = 25
            imp_cfg["profiles"] = {"extra-peer": added}
            bundle = config.build_export_bundle(
                imp_cfg,
                secrets={"extra-peer": {"wg_private_key": "A" * 43 + "="}},
                include_secrets=True,
            )

            with (
                mock.patch.object(config, "CONFIG_DIR", cdir),
                mock.patch.object(config, "CONFIG_FILE", cfile),
                mock.patch.object(config, "SECRETS_FILE", sfile),
                mock.patch.object(engine, "CONFIG_DIR", cdir),
                mock.patch.object(engine, "CONFIG_FILE", cfile),
                mock.patch.object(engine, "SECRETS_FILE", sfile),
                mock.patch.object(engine, "RUNTIME_DIR", rdir),
                mock.patch.object(engine, "CTRL_LOCK_FILE", rdir / "ctrl.lock"),
                mock.patch.object(engine, "load_config", side_effect=lambda: config.load_config(cfile)),
                mock.patch.object(engine, "load_secrets", side_effect=lambda profile_names=None: config.load_secrets(sfile, profile_names=profile_names)),
                mock.patch.object(engine, "save_config", side_effect=lambda cfg: config.save_config(cfg, cfile)),
                mock.patch.object(engine, "save_secrets", side_effect=lambda sec, names: config.save_secrets(sec, names, sfile)),
                mock.patch.object(engine, "detect_environment", return_value={"uplink": None, "local_lans": [], "rules_text": "", "proxy": {"active": False, "interfaces": [], "overlays": [], "min_rule_pref": None}}),
                mock.patch.object(engine, "get_desired_profiles", return_value=[]),
                mock.patch.object(engine, "sync_routes_locked", return_value={}),
                mock.patch.object(engine.l2tp, "sync_system_configs"),
                mock.patch.object(engine.openvpn, "sync_system_configs"),
                mock.patch.object(engine.pptp, "sync_system_configs"),
            ):
                res_merge = engine.import_config_bundle(bundle, mode="merge")
                self.assertTrue(res_merge["ok"])
                self.assertIn("dc-primary", res_merge["config"]["profiles"])
                self.assertIn("extra-peer", res_merge["config"]["profiles"])
                self.assertTrue((cdir / "config.json.bak").exists())
                self.assertTrue((cdir / "secrets.json.bak").exists())
                self.assertEqual((cdir / "secrets.json.bak").stat().st_mode & 0o777, 0o600)

                saved_sec = config.load_secrets(sfile, list(res_merge["config"]["profiles"]))
                self.assertEqual(saved_sec["dc-primary"]["password"], "old")
                self.assertEqual(saved_sec["extra-peer"]["wg_private_key"], "A" * 43 + "=")

                res_rep = engine.import_config_bundle(bundle, mode="replace")
                self.assertEqual(list(res_rep["config"]["profiles"].keys()), ["extra-peer"])

    def test_cli_export_writes_expected_file_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_public = Path(td) / "public.json"
            out_secret = Path(td) / "backup.json"
            fake_bundle_pub = config.build_export_bundle(config.default_config(), include_secrets=False)
            fake_bundle_sec = config.build_export_bundle(
                config.default_config(),
                secrets={"dc-primary": {"password": "pw"}},
                include_secrets=True,
            )

            with (
                mock.patch("os.geteuid", return_value=1000),
                mock.patch("splitvpn.cli.export_config_bundle", return_value=fake_bundle_pub),
            ):
                rc = cli.main(["config", "export", str(out_public)])
                self.assertEqual(rc, 0)
                self.assertEqual(out_public.stat().st_mode & 0o777, 0o644)
                self.assertFalse(json.loads(out_public.read_text())["includes_secrets"])

            mock_proc = mock.MagicMock(returncode=0, stdout=json.dumps(fake_bundle_sec), stderr="")
            with (
                mock.patch("os.geteuid", return_value=1000),
                mock.patch("subprocess.run", return_value=mock_proc),
            ):
                rc = cli.main(["config", "export", str(out_secret), "--include-secrets"])
                self.assertEqual(rc, 0)
                self.assertEqual(out_secret.stat().st_mode & 0o777, 0o600)
                self.assertTrue(json.loads(out_secret.read_text())["includes_secrets"])

                out_backup = Path(td) / "full-backup.json"
                rc_bak = cli.main(["config", "backup", str(out_backup)])
                self.assertEqual(rc_bak, 0)
                self.assertEqual(out_backup.stat().st_mode & 0o777, 0o600)
                self.assertTrue(json.loads(out_backup.read_text())["includes_secrets"])


class TestAutostartAndDesktopShortcut(unittest.TestCase):
    def test_desktop_shortcut_and_user_autostart_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            desk_dir = root / "Desktop"
            as_dir = root / "autostart"

            with mock.patch("splitvpn.desktop._mark_gio_trusted") as m_gio:
                res_on = desktop.set_desktop_shortcut(True, desktop_dir=desk_dir)
                sc_path = Path(res_on["path"])
                self.assertTrue(sc_path.exists())
                self.assertEqual(sc_path.stat().st_mode & 0o777, 0o755)
                self.assertIn("Exec=/usr/local/bin/splitvpn-gui", sc_path.read_text(encoding="utf-8"))
                m_gio.assert_called_once_with(sc_path)
                self.assertTrue(desktop.is_desktop_shortcut_installed(desk_dir))

            res_off = desktop.set_desktop_shortcut(False, desktop_dir=desk_dir)
            self.assertFalse(Path(res_off["path"]).exists())
            self.assertFalse(desktop.is_desktop_shortcut_installed(desk_dir))

            res_as_off = desktop.set_user_autostart(False, autostart_dir=as_dir)
            as_path = Path(res_as_off["path"])
            txt_off = as_path.read_text(encoding="utf-8")
            self.assertIn("Hidden=true", txt_off)
            self.assertIn("X-GNOME-Autostart-enabled=false", txt_off)
            self.assertFalse(desktop.is_user_autostart_enabled(as_dir))

            desktop.set_user_autostart(True, autostart_dir=as_dir)
            txt_on = as_path.read_text(encoding="utf-8")
            self.assertIn("Hidden=false", txt_on)
            self.assertIn("--autostart --replace", txt_on)
            self.assertTrue(desktop.is_user_autostart_enabled(as_dir))

    def test_tray_autostart_flag_respects_config_disabled(self) -> None:
        cfg = config.default_config()
        cfg["tray"]["autostart"] = False
        with mock.patch("splitvpn.tray.load_config", return_value=cfg):
            rc = tray.main(["--autostart"])
            self.assertEqual(rc, 0)

    def test_watchdog_autoconnect_on_boot_runs_once(self) -> None:
        cfg = config.default_config()
        cfg["watchdog"]["autoconnect_on_boot"] = True
        env = {
            "uplink": net.UplinkRoute("192.168.1.1", "wlp2s0", "192.168.1.10"),
            "local_lans": [],
            "proxy": {"interfaces": [], "min_rule_pref": None},
        }
        state: dict = {}
        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.reconcile_startup_state"),
            mock.patch("splitvpn.watchdog.get_desired_profiles", side_effect=[[], [], []]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env),
            mock.patch("splitvpn.watchdog.connect_target", return_value={"dc-primary": {"ok": True}}) as m_conn,
        ):
            watchdog.run_watchdog_once(state)
            self.assertTrue(state["boot_autoconnect_done"])
            m_conn.assert_called_once_with("all", record_desired=True)

        # Subsequent cycles with desired empty (user manually disconnected) must NOT reconnect again
        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=[]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env),
            mock.patch("splitvpn.watchdog.connect_target") as m_conn2,
        ):
            watchdog.run_watchdog_once(state)
            m_conn2.assert_not_called()

    def test_ensure_tray_running_respects_enabled_and_restarts_after_exit(self) -> None:
        cfg_on = config.default_config()
        cfg_on["tray"]["enabled"] = True
        cfg_off = config.default_config()
        cfg_off["tray"]["enabled"] = False

        with (
            mock.patch("splitvpn.desktop.load_config", return_value=cfg_on),
            mock.patch("splitvpn.desktop.is_tray_running", return_value=False),
            mock.patch("subprocess.Popen") as m_popen,
        ):
            self.assertTrue(desktop.ensure_tray_running(replace=False))
            m_popen.assert_called_once()

        with (
            mock.patch("splitvpn.desktop.load_config", return_value=cfg_on),
            mock.patch("splitvpn.desktop.is_tray_running", return_value=True),
            mock.patch("subprocess.Popen") as m_popen,
        ):
            self.assertFalse(desktop.ensure_tray_running(replace=False))
            m_popen.assert_not_called()

        with (
            mock.patch("splitvpn.desktop.load_config", return_value=cfg_off),
            mock.patch("subprocess.Popen") as m_popen,
        ):
            self.assertFalse(desktop.ensure_tray_running(replace=False))
            m_popen.assert_not_called()

    def test_extension_uses_directory_monitors_and_cross_section(self) -> None:
        ext_path = ROOT_DIR / "gnome-extension" / "splitvpn@local.extension" / "extension.js"
        txt = ext_path.read_text(encoding="utf-8")
        self.assertIn("monitor_directory", txt)
        self.assertIn("open-state-changed", txt)
        self.assertIn("Cross: ${cr.label}", txt)


if __name__ == "__main__":
    unittest.main()
