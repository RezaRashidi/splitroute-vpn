"""Watchdog system sleep, delayed wake, cross-network resume, and clock jump tests."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, engine, net, proxy_detect, watchdog


class TestWatchdogSleep(IsolatedLogsTestCase):
    def test_sleep_pauses_and_delayed_wake_on_new_network_reconnects(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td)
            cfg = config.validate_config(config.default_config())
            env1 = {"uplink": net.UplinkRoute("192.168.1.1", "wlp2s0", "192.168.1.10"), "local_lans": [proxy_detect.LocalLanSubnet("192.168.1.0/24", "wlp2s0", "192.168.1.10")], "proxy": {"interfaces": [], "min_rule_pref": None}}
            env_off = {"uplink": None, "local_lans": [], "proxy": {"interfaces": [], "min_rule_pref": None}}
            env2 = {"uplink": net.UplinkRoute("10.50.0.1", "enx0", "10.50.0.22"), "local_lans": [proxy_detect.LocalLanSubnet("10.50.0.0/24", "enx0", "10.50.0.22")], "proxy": {"interfaces": [], "min_rule_pref": None}}
            state: dict = {}

            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(engine, "RUNTIME_DIR", rdir),
                mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
                mock.patch("splitvpn.watchdog.detect_environment", return_value=env1),
                mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["office-nat"]),
                mock.patch("splitvpn.watchdog.is_profile_alive", return_value=(True, "198.51.100.2", "198.51.100.1")),
                mock.patch("splitvpn.watchdog.disconnect_target", return_value={"office-nat": {"ok": True}}) as m_disc,
                mock.patch("splitvpn.watchdog.emit_event") as m_ev,
            ):
                watchdog.handle_sleep_event(state)
                self.assertTrue(state["sleeping"])
                m_disc.assert_called_once_with("all", record_desired=False)
                self.assertEqual(engine.get_power_state()["phase"], "sleeping")
                self.assertTrue(any(c.args[0] == "sleep" for c in m_ev.call_args_list))

            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(engine, "RUNTIME_DIR", rdir),
                mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
                mock.patch("splitvpn.watchdog.detect_environment", return_value=env_off),
                mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["office-nat"]),
                mock.patch("splitvpn.watchdog.connect_target") as m_conn_wait,
            ):
                watchdog.handle_wake_event(state, slept_sec=125.0)
                self.assertFalse(state["sleeping"])
                self.assertTrue(state["pending_wake"])
                m_conn_wait.assert_not_called()
                self.assertEqual(engine.get_power_state()["phase"], "waking_wait_net")

            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(engine, "RUNTIME_DIR", rdir),
                mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
                mock.patch("splitvpn.watchdog.detect_environment", return_value=env2),
                mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["office-nat"]),
                mock.patch("splitvpn.watchdog.is_profile_alive", return_value=(False, None, None)),
                mock.patch("splitvpn.watchdog.connect_target", return_value={"office-nat": {"ok": True}}) as m_conn2,
                mock.patch("splitvpn.watchdog.emit_event") as m_ev2,
            ):
                watchdog.run_watchdog_once(state)
                self.assertFalse(state["pending_wake"])
                m_conn2.assert_called_once_with("office-nat", record_desired=False)
                pwr = engine.get_power_state()
                self.assertEqual(pwr["phase"], "awake")
                self.assertEqual(pwr["wake_network"], "changed")
                self.assertIn("wlp2s0 (192.168.1.10) -> enx0 (10.50.0.22)", pwr["note"])
                self.assertTrue(any(c.args[0] == "wake" for c in m_ev2.call_args_list))

    def test_clock_jump_fallback_recovers_on_same_network(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td)
            cfg = config.validate_config(config.default_config())
            env = {"uplink": net.UplinkRoute("192.168.1.1", "wlp2s0", "192.168.1.10"), "local_lans": [], "proxy": {"interfaces": [], "min_rule_pref": None}}
            state = {"uplink_sig": ("wlp2s0", "192.168.1.1", "192.168.1.10", ()), "last_clock_offset": 100.0}

            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(engine, "RUNTIME_DIR", rdir),
                mock.patch("splitvpn.watchdog.cycle._clock_offset", return_value=145.0),
                mock.patch("splitvpn.watchdog.sleep_handlers._clock_offset", return_value=145.0),
                mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
                mock.patch("splitvpn.watchdog.detect_environment", return_value=env),
                mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["dc-dr", "office-nat"]),
                mock.patch("splitvpn.watchdog.is_profile_alive", side_effect=[(True, "198.51.100.2", None), (True, "198.51.100.3", None)]),
                mock.patch("splitvpn.watchdog.disconnect_target", return_value={}) as m_disc,
                mock.patch("splitvpn.watchdog.connect_target", return_value={"office-nat": {"ok": True}}) as m_conn,
                mock.patch("splitvpn.watchdog.sync_routes_locked") as m_sync,
                mock.patch("splitvpn.watchdog.emit_event"),
            ):
                watchdog.run_watchdog_once(state)
                m_disc.assert_called_once_with("office-nat", record_desired=False)
                m_conn.assert_called_once_with("office-nat", record_desired=False)
                m_sync.assert_called_once_with(cfg)
                self.assertEqual(engine.get_power_state()["wake_network"], "same")
