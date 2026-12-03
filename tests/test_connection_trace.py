"""Connection step tracer, retry tracking, and provider failure instrumentation tests."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, engine
from splitvpn.engine import trace
from splitvpn.providers import l2tp_ctrl


class TestConnectionTrace(IsolatedLogsTestCase):
    def test_trace_lifecycle_retries_watchdog_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfile, rdir = Path(td) / "config.json", Path(td) / "run"
            rdir.mkdir()
            cfg = config.validate_config(config.default_config())
            config.save_config(cfg, cfile)
            prof = cfg["profiles"]["office-nat"]

            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(config, "CONFIG_FILE", cfile),
                mock.patch.object(engine, "CONFIG_FILE", cfile),
                mock.patch.object(engine, "RUNTIME_DIR", rdir),
                mock.patch.object(engine, "load_config", return_value=cfg),
                mock.patch.object(engine, "detect_environment", return_value={"uplink": None, "local_lans": [], "rules_text": "", "proxy": {}, "priorities": {"bypass": 8890, "nat": 8900, "subnet": 8910}}),
                mock.patch.object(engine, "is_profile_alive", return_value=(False, None, None)),
            ):
                trace.init_connect_trace("office-nat", prof)
                trace.update_connect_step("office-nat", "preflight", "ok", "Ready")
                trace.update_connect_step("office-nat", "bypass", "ok", "eth0 -> 198.51.100.30")
                trace.update_connect_step("office-nat", "handshake", "ok", "xl2tpd sent")
                trace.update_connect_step("office-nat", "iface", "retry", "Retrying...", retry_note="xl2tpd retry 1")
                trace.update_connect_step("office-nat", "iface", "failed", "Timed out waiting for ppp12")
                trace.finalize_connect_trace("office-nat", False, "Timed out waiting for ppp12")

                tr = engine.get_status()["profiles"]["office-nat"]["trace"]
                self.assertEqual(tr["state"], "failed")
                self.assertEqual(tr["failed_step"], "iface")
                self.assertEqual(tr["failed_label"], "PPP Link")
                self.assertEqual(tr["retries"], 1)
                self.assertIn("xl2tpd retry 1", tr["retry_notes"])

                trace.mark_watchdog_retry("office-nat", 2, 5)
                trace.init_connect_trace("office-nat", prof)
                trace.finalize_connect_trace("office-nat", True, "ppp12 active")
                tr_ok = engine.get_status()["profiles"]["office-nat"]["trace"]
                self.assertEqual(tr_ok["state"], "connected")
                self.assertEqual(tr_ok["wd_attempt"], 2)
                self.assertTrue(any("Watchdog reconnect attempt 2/5" in n for n in tr_ok["retry_notes"]))

                trace.mark_trace_disconnected("office-nat")
                self.assertIsNone(engine.get_status()["profiles"]["office-nat"]["trace"])

    def test_l2tp_provider_emits_retry_and_failed_step_on_timeout(self) -> None:
        cfg = config.validate_config(config.default_config())
        prof = cfg["profiles"]["office-nat"]
        calls: list[tuple] = []

        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td)
            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(engine, "RUNTIME_DIR", rdir),
                mock.patch.object(l2tp_ctrl, "_ensure_service"),
                mock.patch.object(l2tp_ctrl, "_xl2tpd_cmd", side_effect=lambda a, n: calls.append((a, n))),
                mock.patch.object(l2tp_ctrl, "get_iface_addr", return_value=(None, None)),
                mock.patch("splitvpn.providers.l2tp_ctrl.time.sleep"),
                mock.patch("splitvpn.providers.l2tp_ctrl.time.monotonic", side_effect=[0.0, 1.0, 10.0, 21.0]),
            ):
                trace.init_connect_trace("office-nat", prof)
                res = l2tp_ctrl.connect("office-nat", prof, {"username": "u", "password": "p"}, cfg)
                self.assertFalse(res["ok"])
                tr = trace._load_json_dict(rdir / "runtime-state.json")["traces"]["office-nat"]
        self.assertEqual(tr["failed_step"], "iface")
        self.assertEqual(tr["retries"], 1)
        self.assertEqual([c[0] for c in calls], ["connect-lac", "connect-lac", "disconnect-lac"])

    def test_stage_captures_commands_logs_errors_and_tooltip(self) -> None:
        from splitvpn.logger import run_logged
        from splitvpn.gui.pipeline_detail import format_stage_tooltip

        with tempfile.TemporaryDirectory() as td:
            rdir, cfg = Path(td), config.validate_config(config.default_config())
            with mock.patch("os.geteuid", return_value=0), mock.patch.object(engine, "RUNTIME_DIR", rdir):
                trace.init_connect_trace("office-nat", cfg["profiles"]["office-nat"])
                trace.update_connect_step("office-nat", "handshake", "running", "Dialing...")
                run_logged(["python3", "-c", "print('hello stage')"], check=False, profile="office-nat", category="l2tp")
                trace.update_connect_step("office-nat", "handshake", "failed", "Auth rejected")
                tr = trace._load_json_dict(rdir / "runtime-state.json")["traces"]["office-nat"]
        st = tr["steps"][2]
        self.assertEqual(st["error"], "Auth rejected")
        self.assertTrue(any("hello stage" in (item.get("out") or "") for item in st["logs"]))
        tip = format_stage_tooltip("office-nat", {"label": "Office"}, st)
        self.assertIn("Auth rejected", tip)
        self.assertIn("Cmd: $ python3", tip)
