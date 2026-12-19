"""Profile description schema validation, status exposure, and CLI flag tests."""

from __future__ import annotations

import argparse
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, engine
from splitvpn.cli import cmd_profile_set


class TestProfileDescription(IsolatedLogsTestCase):
    def test_validate_and_status_expose_description(self) -> None:
        cfg = config.default_config()
        cfg["profiles"]["dc-primary"]["description"] = "Primary datacenter tunnel\r\nfor fallback access"
        validated = config.validate_config(cfg)
        self.assertEqual(validated["profiles"]["dc-primary"]["description"], "Primary datacenter tunnel for fallback access")
        self.assertEqual(validated["profiles"]["dc-dr"]["description"], "")

        fake_env = {"uplink": None, "local_lans": [], "rules_text": "", "proxy": {}, "priorities": {"bypass": 8890, "nat": 8900, "subnet": 8910}}
        with (
            mock.patch.object(engine, "load_config", return_value=validated),
            mock.patch.object(engine, "detect_environment", return_value=fake_env),
            mock.patch.object(engine, "is_profile_alive", return_value=(False, None, None)),
        ):
            st = engine.get_status(light=True)
        self.assertEqual(st["profiles"]["dc-primary"]["description"], "Primary datacenter tunnel for fallback access")

    def test_cli_config_set_updates_description(self) -> None:
        cfg = config.validate_config(config.default_config())
        captured: dict = {}
        args = argparse.Namespace(
            profile="dc-primary", label=None, description="Use when DC subnet is unreachable",
            protocol=None, server=None, unit=None, user=None, password=None, psk=None,
            ipsec=None, l2tp_random_sport=None, subnets=None, extra_subnets=None,
            enabled=None, default_connect=None, nat_enabled=None, nat_from=None,
            nat_to=None, nat_mark=None, nat_table=None, nat_masq=None, clear_nat=False,
            wg_conf=None, ovpn_file=None,
        )
        with (
            mock.patch.object(cmd_profile_set, "load_config", return_value=cfg),
            mock.patch.object(cmd_profile_set, "_apply_payload", side_effect=lambda p, _r: (captured.update(p), 0)[1]),
        ):
            rc = cmd_profile_set.handle_config_set(args, True)
        self.assertEqual(rc, 0)
        self.assertEqual(captured["config"]["profiles"]["dc-primary"]["description"], "Use when DC subnet is unreachable")
