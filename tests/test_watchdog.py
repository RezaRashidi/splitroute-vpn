"""Watchdog network switch, drop recovery, and boot auto-connect tests."""

from __future__ import annotations

from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, net, proxy_detect, watchdog


class TestWatchdog(IsolatedLogsTestCase):
    def test_watchdog_handles_network_switch(self) -> None:
        cfg = config.default_config()
        lan1 = [proxy_detect.LocalLanSubnet("192.168.1.0/24", "wlp2s0", "192.168.1.10")]
        lan2 = [proxy_detect.LocalLanSubnet("10.50.0.0/24", "eth0", "10.50.0.10")]
        env1 = {"uplink": net.UplinkRoute("192.168.1.1", "wlp2s0", "192.168.1.10"), "local_lans": lan1, "proxy": {"interfaces": ["Meta"], "min_rule_pref": 9000}}
        env2 = {"uplink": net.UplinkRoute("10.50.0.1", "eth0", "10.50.0.10"), "local_lans": lan2, "proxy": {"interfaces": ["Meta"], "min_rule_pref": 9000}}
        state: dict = {}
        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.reconcile_startup_state") as m_rec,
            mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["dc-primary"]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env1),
            mock.patch("splitvpn.watchdog.is_profile_alive", return_value=(True, "10.250.0.2", "10.250.0.1")),
        ):
            watchdog.run_watchdog_once(state)
            m_rec.assert_called_once_with(cfg)

        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["dc-primary"]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env2),
            mock.patch("splitvpn.watchdog.disconnect_target") as m_disc,
            mock.patch("splitvpn.watchdog.connect_target", return_value={"dc-primary": {"ok": True}}) as m_conn,
            mock.patch("splitvpn.watchdog.emit_event") as m_ev,
        ):
            watchdog.run_watchdog_once(state)
            m_disc.assert_called_once_with("dc-primary", record_desired=False)
            m_conn.assert_called_once_with("dc-primary", record_desired=False)
            m_ev.assert_called()

    def test_watchdog_recovers_missing_desired_immediately_on_startup(self) -> None:
        cfg = config.default_config()
        env = {"uplink": net.UplinkRoute("192.168.1.1", "wlp2s0", "192.168.1.10"), "local_lans": [], "proxy": {"interfaces": [], "min_rule_pref": None}}
        state: dict = {}
        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.reconcile_startup_state"),
            mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=["dc-primary"]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env),
            mock.patch("splitvpn.watchdog.is_profile_alive", return_value=(False, None, None)),
            mock.patch("splitvpn.watchdog.connect_target", return_value={"dc-primary": {"ok": True}}) as m_conn,
            mock.patch("splitvpn.watchdog.emit_event"),
        ):
            watchdog.run_watchdog_once(state)
            m_conn.assert_called_once_with("dc-primary", record_desired=False)

    def test_watchdog_autoconnect_on_boot_runs_once(self) -> None:
        cfg = config.default_config()
        cfg["watchdog"]["autoconnect_on_boot"] = True
        env = {"uplink": net.UplinkRoute("192.168.1.1", "wlp2s0", "192.168.1.10"), "local_lans": [], "proxy": {"interfaces": [], "min_rule_pref": None}}
        state: dict = {}
        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.reconcile_startup_state"),
            mock.patch("splitvpn.watchdog.get_desired_profiles", side_effect=[[], [], []]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env),
            mock.patch("splitvpn.watchdog.connect_target", return_value={"dc-primary": {"ok": True}}) as m_conn,
        ):
            watchdog.run_watchdog_once(state)
            self.assertTrue(state["boot_autoconnect_done"])
            m_conn.assert_called_once_with("all", record_desired=True)

        with (
            mock.patch("splitvpn.watchdog.load_config", return_value=cfg),
            mock.patch("splitvpn.watchdog.get_desired_profiles", return_value=[]),
            mock.patch("splitvpn.watchdog.detect_environment", return_value=env),
            mock.patch("splitvpn.watchdog.connect_target") as m_conn2,
        ):
            watchdog.run_watchdog_once(state)
            m_conn2.assert_not_called()
