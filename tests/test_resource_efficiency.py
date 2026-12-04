"""Low-power, zero-fork ioctl, light status, tray debounce, and watchdog idle tests."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, engine, net
from splitvpn.tray import dbus_setup
from splitvpn.watchdog import idle


class TestResourceEfficiency(IsolatedLogsTestCase):
    def test_read_iface_ipv4_uses_zero_subprocesses_on_loopback(self) -> None:
        with mock.patch("subprocess.run", side_effect=AssertionError("must not fork")):
            local, peer = net.read_iface_ipv4("lo")
        self.assertEqual(local, "127.0.0.1")
        self.assertIsNone(peer)
        self.assertEqual(net.read_iface_ipv4("nonexistent-if99"), (None, None))

    def test_light_status_skips_deps_and_route_table_subprocesses(self) -> None:
        cfg = config.validate_config(config.default_config())
        fake_env = {"uplink": None, "local_lans": [], "rules_text": "", "proxy": {}, "priorities": {"bypass": 8890, "nat": 8900, "subnet": 8910}}
        with (
            mock.patch.object(engine, "load_config", return_value=cfg),
            mock.patch.object(engine, "detect_environment", return_value=fake_env),
            mock.patch.object(engine, "is_profile_alive", return_value=(True, "198.51.100.2", "198.51.100.1")),
            mock.patch("splitvpn.engine.status.check_all_deps", side_effect=AssertionError("deps skipped in light mode")),
            mock.patch("splitvpn.engine.status.run_logged", side_effect=AssertionError("route subprocess skipped in light mode")),
        ):
            st = engine.get_status(light=True)
        self.assertEqual(st["active_count"], len(cfg["profiles"]))
        self.assertEqual(st["deps"], {})

    def test_watchdog_idle_skips_when_healthy_and_wakes_on_drop_or_sweep(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfile, rdir = Path(td) / "config.json", Path(td) / "run"
            rdir.mkdir()
            cfg = config.validate_config(config.default_config())
            config.save_config(cfg, cfile)
            state = {"uplink_sig": ("eth0", "198.51.100.1", "198.51.100.2", ()), "last_clock_offset": 50.0, "retries": {}}
            with (
                mock.patch("splitvpn.watchdog.idle.CONFIG_FILE", cfile),
                mock.patch.object(engine, "RUNTIME_DIR", rdir),
                mock.patch("splitvpn.watchdog.idle.load_config", return_value=cfg),
                mock.patch("splitvpn.watchdog.idle.get_desired_profiles", return_value=["dc-primary"]),
                mock.patch("splitvpn.watchdog.idle._clock_offset", return_value=50.5),
            ):
                idle.mark_full_cycle(state, 100.0)
                with mock.patch("splitvpn.watchdog.idle.is_profile_alive", return_value=(True, "198.51.100.9", None)):
                    self.assertTrue(idle.can_skip_idle_cycle(state, 120.0))
                    self.assertFalse(idle.can_skip_idle_cycle(state, 165.0))
                with mock.patch("splitvpn.watchdog.idle.is_profile_alive", return_value=(False, None, None)):
                    self.assertFalse(idle.can_skip_idle_cycle(state, 120.0))

    def test_tray_monitor_filters_tmp_and_debounces_burst(self) -> None:
        calls: list[int] = []
        scheduled: list[tuple[int, object]] = []
        fake_mon = mock.MagicMock()
        handlers: list[object] = []
        fake_mon.connect.side_effect = lambda _s, cb: handlers.append(cb)
        with (
            mock.patch("splitvpn.tray.dbus_setup.Gio.File.new_for_path") as m_file,
            mock.patch("splitvpn.tray.dbus_setup.GLib.timeout_add", side_effect=lambda ms, fn: (scheduled.append((ms, fn)), len(scheduled))[1]),
            mock.patch("splitvpn.tray.dbus_setup.GLib.source_remove") as m_rem,
        ):
            m_file.return_value.monitor_directory.return_value = fake_mon
            dbus_setup.setup_state_monitors(lambda: calls.append(1))
            cb = handlers[0]
            g_tmp, g_ok = mock.MagicMock(), mock.MagicMock()
            g_tmp.get_basename.return_value = "runtime-state.tmp"
            g_ok.get_basename.return_value = "state-stamp"
            cb(None, g_tmp)
            self.assertEqual(scheduled, [])
            cb(None, g_ok)
            cb(None, g_ok)
            self.assertEqual(m_rem.call_count, 1)
            scheduled[-1][1]()
            self.assertEqual(calls, [1])

    def test_live_monitor_uses_in_place_pipeline_update_when_only_trace_changes(self) -> None:
        from splitvpn.gui.live_monitor import _core_snapshot
        st1 = {"active_count": 1, "profiles": {"a": {"connected": True, "local_ip": "198.51.100.2", "last_error": None, "enabled": True, "nat_active": False, "subnet_conflicts": [], "trace": {"state": "running"}}}, "quick_cross_routes": [], "proxy": {}, "uplink": {"src": "192.0.2.2"}, "sleep": {"phase": "awake", "note": ""}}
        st2 = {**st1, "profiles": {"a": {**st1["profiles"]["a"], "trace": {"state": "connected"}}}}
        st3 = {**st1, "active_count": 2}
        self.assertEqual(_core_snapshot(st1), _core_snapshot(st2))
        self.assertNotEqual(_core_snapshot(st1), _core_snapshot(st3))
