"""CLI export & backup permission tests."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import cli, config


class TestCliExport(IsolatedLogsTestCase):
    def test_cli_export_writes_expected_file_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_public, out_secret = Path(td) / "public.json", Path(td) / "backup.json"
            fake_pub = config.build_export_bundle(config.default_config(), include_secrets=False)
            fake_sec = config.build_export_bundle(config.default_config(), secrets={"dc-primary": {"password": "pw"}}, include_secrets=True)

            with (
                mock.patch("os.geteuid", return_value=1000),
                mock.patch("splitvpn.cli.export_config_bundle", return_value=fake_pub),
            ):
                self.assertEqual(cli.main(["config", "export", str(out_public)]), 0)
                self.assertEqual(out_public.stat().st_mode & 0o777, 0o644)
                self.assertFalse(json.loads(out_public.read_text())["includes_secrets"])

            mock_proc = mock.MagicMock(returncode=0, stdout=json.dumps(fake_sec), stderr="")
            with (
                mock.patch("os.geteuid", return_value=1000),
                mock.patch("subprocess.run", return_value=mock_proc),
            ):
                self.assertEqual(cli.main(["config", "export", str(out_secret), "--include-secrets"]), 0)
                self.assertEqual(out_secret.stat().st_mode & 0o777, 0o600)
                self.assertTrue(json.loads(out_secret.read_text())["includes_secrets"])

                out_backup = Path(td) / "full-backup.json"
                self.assertEqual(cli.main(["config", "backup", str(out_backup)]), 0)
                self.assertEqual(out_backup.stat().st_mode & 0o777, 0o600)
                self.assertTrue(json.loads(out_backup.read_text())["includes_secrets"])
