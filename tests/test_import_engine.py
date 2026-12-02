"""Engine bundle import persistence and .bak rollback tests."""

from __future__ import annotations

import copy
import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, engine


class TestEngineImport(IsolatedLogsTestCase):
    def test_engine_import_creates_backups_and_persists_replace_and_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cdir, rdir = Path(td) / "etc", Path(td) / "run"
            cdir.mkdir()
            rdir.mkdir()
            cfile, sfile = cdir / "config.json", cdir / "secrets.json"

            cur_cfg = config.default_config()
            config.save_config(cur_cfg, cfile)
            config.save_secrets({"dc-primary": {"username": "ops", "password": "old"}}, list(cur_cfg["profiles"]), sfile)

            imp_cfg = copy.deepcopy(cur_cfg)
            added = copy.deepcopy(imp_cfg["profiles"]["dc-dr"])
            added["label"] = "Extra Peer"
            added["unit"] = 25
            imp_cfg["profiles"] = {"extra-peer": added}
            bundle = config.build_export_bundle(imp_cfg, secrets={"extra-peer": {"wg_private_key": "A" * 43 + "="}}, include_secrets=True)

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
