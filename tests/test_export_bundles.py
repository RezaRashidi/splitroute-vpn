"""Config export bundle and profile merge unit tests."""

from __future__ import annotations

import copy

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config


class TestExportBundlesAndMerge(IsolatedLogsTestCase):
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
        new_prof = copy.deepcopy(imp["profiles"]["dc-primary"])
        new_prof["label"] = "Team Staging"
        new_prof["cross_routes"] = []
        imp["profiles"] = {"team-staging": new_prof}
        imp["routing"]["primary_metric"] = 150

        merged_cfg, merged_sec = config.merge_configs_for_import(
            cur, imp, current_secrets=cur_sec,
            imported_secrets={"team-staging": {"password": "team-pw"}}, mode="merge",
        )
        self.assertIn("dc-primary", merged_cfg["profiles"])
        self.assertIn("team-staging", merged_cfg["profiles"])
        self.assertNotEqual(merged_cfg["profiles"]["team-staging"]["unit"], cur["profiles"]["dc-primary"]["unit"])
        self.assertEqual(merged_cfg["routing"]["primary_metric"], cur["routing"]["primary_metric"])
        self.assertEqual(merged_sec["dc-primary"]["password"], "keep-me")
        self.assertEqual(merged_sec["team-staging"]["password"], "team-pw")
