"""Config validation, reserved table, and legacy v1 migration tests."""

from __future__ import annotations

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config


class TestConfigAndMigration(IsolatedLogsTestCase):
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
                "primary_metric": 100, "cross_metric": 200, "mtu": 1400, "mru": 1400,
                "clamp_mss": True, "bypass_clash_servers": True,
                "bypass_rule_pref": 8890, "nat_rule_pref": 8900, "subnet_rule_pref": 8910,
            },
            "profiles": {
                "edge-a": {
                    "label": "Edge A", "enabled": True, "server_ip": "198.51.100.11",
                    "username": "user-a", "unit": 10, "ipsec_enabled": True,
                    "primary_subnets": ["10.10.0.0/24"], "cross_profiles": ["edge-b"],
                },
                "edge-b": {
                    "label": "Edge B", "enabled": True, "server_ip": "198.51.100.22",
                    "username": "user-b", "unit": 11, "ipsec_enabled": False,
                    "primary_subnets": ["10.20.0.0/24"], "cross_target": "edge-a",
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
