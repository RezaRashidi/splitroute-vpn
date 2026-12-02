"""Plain-L2TP UDP source-port randomization config, CLI, netfilter & engine tests."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import cli, config, engine, net
from splitvpn.engine import lifecycle
from splitvpn.engine.l2tp_nat import apply_active_l2tp_sport_nat, prepare_connect_l2tp_nat


class TestPlainL2tpRandomSport(IsolatedLogsTestCase):
    def test_schema_predicate_and_iptables_rule(self) -> None:
        cfg = config.default_config()
        self.assertFalse(cfg["profiles"]["dc-primary"]["options"]["randomize_source_port"])
        self.assertFalse(cfg["profiles"]["office-nat"]["options"]["randomize_source_port"])

        cfg["profiles"]["office-nat"]["options"]["randomize_source_port"] = True
        cfg["profiles"]["dc-primary"]["options"]["randomize_source_port"] = True
        validated = config.validate_config(cfg)

        plain_prof = validated["profiles"]["office-nat"]
        ipsec_prof = validated["profiles"]["dc-primary"]
        self.assertTrue(net.is_plain_l2tp_random_sport(plain_prof))
        self.assertFalse(net.is_plain_l2tp_random_sport(ipsec_prof))

        cmd = net.build_l2tp_sport_nat_cmd("office-nat", "198.51.100.30", "eth0")
        self.assertEqual(cmd[:6], ["iptables", "-t", "nat", "-A", "SPLITVPN_NAT_POST", "-o"])
        self.assertIn("41000-60999", cmd)
        self.assertIn("--random", cmd)
        self.assertEqual(cmd[cmd.index("--sport") + 1], "1701")
        self.assertEqual(cmd[cmd.index("--dport") + 1], "1701")

    def test_prepare_connect_runs_before_handshake_and_sync_preserves_rule(self) -> None:
        cfg = config.default_config()
        cfg["profiles"]["office-nat"]["options"]["randomize_source_port"] = True
        uplink = net.UplinkRoute(gateway="192.0.2.1", dev="eth0", src="192.0.2.50")

        calls: list[list[str]] = []
        with (
            mock.patch("splitvpn.engine.l2tp_nat._ipt_probe", return_value=1),
            mock.patch("splitvpn.engine.l2tp_nat.shutil.which", return_value="/usr/sbin/conntrack"),
            mock.patch("splitvpn.engine.l2tp_nat.run_logged", side_effect=lambda cmd, **_k: calls.append(list(cmd))),
        ):
            prepare_connect_l2tp_nat(cfg, ["dc-primary", "office-nat"], uplink, {})
        self.assertIn(["iptables", "-t", "nat", "-N", "SPLITVPN_NAT_POST"], calls)
        self.assertIn(["iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", "SPLITVPN_NAT_POST"], calls)
        self.assertTrue(any("-A" in c and "--to-ports" in c and "198.51.100.30/32" in c for c in calls))
        self.assertTrue(any(c[0] == "conntrack" and "198.51.100.30" in c for c in calls))
        self.assertFalse(any("-F" in c for c in calls))

        sync_calls: list[list[str]] = []
        with (
            mock.patch("splitvpn.engine.l2tp_nat._ipt_probe", return_value=1),
            mock.patch("splitvpn.engine.l2tp_nat.run_logged", side_effect=lambda cmd, **_k: sync_calls.append(list(cmd))),
        ):
            apply_active_l2tp_sport_nat(cfg, {"office-nat": ("ppp12", "10.250.0.12")}, uplink, {})
        self.assertEqual(len(sync_calls), 1)
        self.assertIn("198.51.100.30/32", sync_calls[0])

    def test_connect_target_orders_nat_before_connect_and_sync_after(self) -> None:
        cfg = config.default_config()
        cfg["profiles"]["office-nat"]["options"]["randomize_source_port"] = True
        uplink = net.UplinkRoute(gateway="192.0.2.1", dev="eth0", src="192.0.2.50")
        order: list[str] = []

        with tempfile.TemporaryDirectory() as td:
            rt = Path(td)
            with (
                mock.patch.object(lifecycle, "_rt_dir", return_value=rt),
                mock.patch.object(lifecycle, "detect_environment", return_value={"uplink": uplink, "local_lans": [], "priorities": {"bypass": 8890}}),
                mock.patch.object(engine, "load_config", return_value=cfg),
                mock.patch.object(engine, "load_secrets", return_value={"office-nat": {}}),
                mock.patch.object(lifecycle, "_update_desired_profiles"),
                mock.patch.object(lifecycle, "_setup_connect_bypass", return_value={"198.51.100.30": "198.51.100.30"}),
                mock.patch.object(lifecycle, "prepare_connect_l2tp_nat", side_effect=lambda *_a: order.append("nat")),
                mock.patch.object(lifecycle, "_connect_single_profile", side_effect=lambda *_a: order.append("connect") or {"ok": False}),
                mock.patch.object(lifecycle, "sync_routes_locked", side_effect=lambda *_a, **_k: order.append("sync")),
                mock.patch("pathlib.Path.exists", return_value=True),
            ):
                res = lifecycle.connect_target("office-nat")
        self.assertFalse(res["office-nat"]["ok"])
        self.assertEqual(order, ["nat", "connect", "sync"])

    def test_cli_set_l2tp_random_sport(self) -> None:
        captured: dict = {}
        with (
            mock.patch("splitvpn.cli.cmd_profile_set.load_config", return_value=config.default_config()),
            mock.patch("splitvpn.cli.cmd_profile_set._apply_payload", side_effect=lambda p, _r: captured.update(p) or 0),
        ):
            rc = cli.main(["config", "set", "office-nat", "--ipsec", "off", "--l2tp-random-sport", "on"])
        self.assertEqual(rc, 0)
        opts = captured["config"]["profiles"]["office-nat"]["options"]
        self.assertFalse(opts["ipsec_enabled"])
        self.assertTrue(opts["randomize_source_port"])
