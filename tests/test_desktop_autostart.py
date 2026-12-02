"""Desktop shortcut, XDG autostart, and tray lifecycle tests."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, desktop, tray


class TestDesktopAndAutostart(IsolatedLogsTestCase):
    def test_desktop_shortcut_and_user_autostart_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            desk_dir, as_dir = root / "Desktop", root / "autostart"

            with mock.patch("splitvpn.desktop._mark_gio_trusted") as m_gio:
                res_on = desktop.set_desktop_shortcut(True, desktop_dir=desk_dir)
                sc_path = Path(res_on["path"])
                self.assertTrue(sc_path.exists())
                self.assertEqual(sc_path.stat().st_mode & 0o777, 0o755)
                self.assertIn("Exec=/usr/local/bin/splitvpn-gui", sc_path.read_text(encoding="utf-8"))
                m_gio.assert_called_once_with(sc_path)
                self.assertTrue(desktop.is_desktop_shortcut_installed(desk_dir))

            res_off = desktop.set_desktop_shortcut(False, desktop_dir=desk_dir)
            self.assertFalse(Path(res_off["path"]).exists())
            self.assertFalse(desktop.is_desktop_shortcut_installed(desk_dir))

            res_as_off = desktop.set_user_autostart(False, autostart_dir=as_dir)
            txt_off = Path(res_as_off["path"]).read_text(encoding="utf-8")
            self.assertIn("Hidden=true", txt_off)
            self.assertIn("X-GNOME-Autostart-enabled=false", txt_off)
            self.assertFalse(desktop.is_user_autostart_enabled(as_dir))

            desktop.set_user_autostart(True, autostart_dir=as_dir)
            txt_on = Path(res_as_off["path"]).read_text(encoding="utf-8")
            self.assertIn("Hidden=false", txt_on)
            self.assertIn("--autostart --replace", txt_on)
            self.assertTrue(desktop.is_user_autostart_enabled(as_dir))

    def test_tray_autostart_flag_respects_config_disabled(self) -> None:
        cfg = config.default_config()
        cfg["tray"]["autostart"] = False
        with mock.patch("splitvpn.tray.load_config", return_value=cfg):
            self.assertEqual(tray.main(["--autostart"]), 0)

    def test_ensure_tray_running_respects_enabled_and_restarts_after_exit(self) -> None:
        cfg_on, cfg_off = config.default_config(), config.default_config()
        cfg_on["tray"]["enabled"], cfg_off["tray"]["enabled"] = True, False

        with (
            mock.patch("splitvpn.desktop.load_config", return_value=cfg_on),
            mock.patch("splitvpn.desktop.is_tray_running", return_value=False),
            mock.patch("subprocess.Popen") as m_popen,
        ):
            self.assertTrue(desktop.ensure_tray_running(replace=False))
            m_popen.assert_called_once()

        with (
            mock.patch("splitvpn.desktop.load_config", return_value=cfg_on),
            mock.patch("splitvpn.desktop.is_tray_running", return_value=True),
            mock.patch("subprocess.Popen") as m_popen,
        ):
            self.assertFalse(desktop.ensure_tray_running(replace=False))
            m_popen.assert_not_called()

        with (
            mock.patch("splitvpn.desktop.load_config", return_value=cfg_off),
            mock.patch("subprocess.Popen") as m_popen,
        ):
            self.assertFalse(desktop.ensure_tray_running(replace=False))
            m_popen.assert_not_called()
