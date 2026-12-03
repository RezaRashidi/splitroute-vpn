"""Unlimited configurable tunnel subnets and cross-route auto-toggle lifecycle tests."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import cli, config, engine, net
class TestSubnetsAndCrossLifecycle(IsolatedLogsTestCase):
    def test_unlimited_subnets_validation_routing_and_cli_sync(self) -> None:
        cfg = config.default_config()
        cfg["profiles"]["dc-dr"]["subnets"] = [
            {"enabled": True, "cidr": "10.20.0.0/24", "role": "primary", "metric": None},
            {"enabled": True, "cidr": "10.21.0.0/24", "role": "primary", "metric": 75},
            {"enabled": False, "cidr": "10.22.0.0/24", "role": "primary", "metric": None},
            {"enabled": True, "cidr": "10.23.0.0/24", "role": "extra", "metric": 150},
        ]
        val = config.validate_config(cfg)
        dr = val["profiles"]["dc-dr"]
        self.assertEqual(len(dr["subnets"]), 4)
        self.assertEqual(dr["primary_subnets"], ["10.20.0.0/24", "10.21.0.0/24"])
        self.assertEqual(dr["extra_subnets"], ["10.23.0.0/24"])

        routes, _ = net.compute_profile_routes(val, "dc-dr")
        self.assertEqual(routes, [("10.21.0.0/24", 75), ("10.20.0.0/24", 100), ("10.23.0.0/24", 150)])

        val["profiles"]["dc-primary"]["cross_routes"][0]["enabled"] = True
        p_routes, _ = net.compute_profile_routes(val, "dc-primary")
        self.assertIn(("10.20.0.0/24", 200), p_routes)
        self.assertIn(("10.21.0.0/24", 200), p_routes)
        self.assertNotIn(("10.22.0.0/24", 200), p_routes)
        self.assertNotIn(("10.23.0.0/24", 200), p_routes)

        captured: dict = {}
        with (
            mock.patch("splitvpn.cli.cmd_profile_set.load_config", return_value=val),
            mock.patch("splitvpn.cli.cmd_profile_set._apply_payload", side_effect=lambda p, _r: captured.update(p) or 0),
        ):
            self.assertEqual(cli.main(["config", "set", "dc-dr", "--subnets", "10.30.0.0/24,10.31.0.0/24", "--extra-subnets", "10.32.0.0/24"]), 0)
        self.assertEqual(len(captured["config"]["profiles"]["dc-dr"]["subnets"]), 3)
    def test_cross_route_auto_toggles_with_target_state_and_manual_mute(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfile, rdir = Path(td) / "config.json", Path(td) / "run"
            rdir.mkdir()
            cfg = config.validate_config(config.default_config())
            config.save_config(cfg, cfile)
            live: set[str] = {"dc-primary", "dc-dr"}
            applied: list[str] = []

            def _fake_alive(name: str, _prof: dict) -> tuple[bool, str | None, None]:
                return (True, "10.250.0.10", None) if name in live else (False, None, None)
            def _fake_apply(_cfg: dict, name: str, *_a) -> list:
                for cidr, _m in net.compute_profile_routes(_cfg, name)[0]:
                    applied.append(f"{name}:{cidr}")
                return []

            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(config, "CONFIG_FILE", cfile),
                mock.patch.object(engine, "CONFIG_FILE", cfile),
                mock.patch("splitvpn.engine.state._rt_dir", return_value=rdir),
                mock.patch("splitvpn.engine.bypass._rt_dir", return_value=rdir),
                mock.patch("splitvpn.engine.routes_sync._rt_dir", return_value=rdir),
                mock.patch("splitvpn.engine.cross._rt_dir", return_value=rdir),
                mock.patch("splitvpn.engine.runtime_state._rt_dir", return_value=rdir),
                mock.patch.object(engine, "load_config", side_effect=lambda: config.load_config(cfile)),
                mock.patch.object(engine, "save_config", side_effect=lambda c: config.save_config(c, cfile)),
                mock.patch.object(engine, "is_profile_alive", side_effect=_fake_alive),
                mock.patch.object(engine, "detect_environment", return_value={"uplink": None, "local_lans": [], "rules_text": "", "proxy": {}, "priorities": {"bypass": 8890, "nat": 8900, "subnet": 8910}}),
                mock.patch("splitvpn.engine.routes_sync._sync_iptables_chains"),
                mock.patch("splitvpn.engine.routes_sync._flush_managed_tables"),
                mock.patch("splitvpn.engine.routes_sync._reconcile_ip_rules"),
                mock.patch("splitvpn.engine.routes_sync.apply_active_profile_routes", side_effect=_fake_apply),
                mock.patch("splitvpn.engine.routes_sync.run_logged", return_value=mock.MagicMock(returncode=0, stdout="")),
            ):
                engine.sync_routes_locked()
                self.assertFalse(config.load_config(cfile)["profiles"]["dc-primary"]["cross_routes"][0]["enabled"])
                self.assertNotIn("dc-primary:10.20.0.0/24", applied)

                live.discard("dc-dr")
                applied.clear()
                engine.sync_routes_locked()
                self.assertTrue(config.load_config(cfile)["profiles"]["dc-primary"]["cross_routes"][0]["enabled"])
                self.assertIn("dc-primary:10.20.0.0/24", applied)

                engine.set_cross_route_enabled("dc-primary", "x-dc-dr", False)
                self.assertFalse(config.load_config(cfile)["profiles"]["dc-primary"]["cross_routes"][0]["enabled"])
                engine.sync_routes_locked()
                self.assertFalse(config.load_config(cfile)["profiles"]["dc-primary"]["cross_routes"][0]["enabled"])

                live.add("dc-dr")
                engine.sync_routes_locked()
                self.assertFalse(config.load_config(cfile)["profiles"]["dc-primary"]["cross_routes"][0]["enabled"])
                live.discard("dc-dr")
                engine.sync_routes_locked()
                self.assertTrue(config.load_config(cfile)["profiles"]["dc-primary"]["cross_routes"][0]["enabled"])
