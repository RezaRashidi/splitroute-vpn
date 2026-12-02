"""Dependency OS detection, logger redaction, and Polkit input safety tests."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import ctl, deps, logger


class TestDepsLoggerAndCtl(IsolatedLogsTestCase):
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
                    "ERROR", "cmd",
                    'PSK "SuperSecret99" failed for PrivateKey = AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF=',
                    profile="dc-primary", command=["ipsec", "up", "splitvpn-dc-primary"], returncode=1,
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

    def test_ctl_rejects_shell_injection_targets(self) -> None:
        self.assertEqual(ctl.main_ctl(["up", "../bad"]), 1)
        self.assertEqual(ctl.main_ctl(["set-cross", "dc-primary;id", "x", "1"]), 1)
