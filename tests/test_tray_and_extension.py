"""System tray SNI status/pixmap and GNOME Shell extension integration tests."""

from __future__ import annotations

from unittest import mock

from tests.log_isolation import ROOT_DIR, IsolatedLogsTestCase
from splitvpn import tray


class TestTrayAndExtension(IsolatedLogsTestCase):
    def test_tray_reports_active_status_and_pixmap_when_disconnected(self) -> None:
        import gi
        gi.require_version("GLib", "2.0")
        from gi.repository import GLib

        fake_st = {
            "active_count": 0,
            "tray": {"enabled": True, "show_notifications": False},
            "proxy": {"active": False, "overlays": []},
            "priorities": {"bypass": 8890},
            "profiles": {
                "dc-primary": {
                    "label": "DC Primary", "protocol": "l2tp", "enabled": True, "connected": False,
                    "local_ip": None, "primary_subnets": ["10.10.0.0/24"], "server": "198.51.100.10", "last_error": None,
                }
            },
            "quick_cross_routes": [],
        }
        with mock.patch("splitvpn.tray.get_status", return_value=fake_st):
            svc = tray.SplitVpnTrayService(GLib.MainLoop())
            status_v = svc._on_sni_get_prop(None, "", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "Status")
            icon_v = svc._on_sni_get_prop(None, "", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "IconName")
            pixmap_v = svc._on_sni_get_prop(None, "", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "IconPixmap")
            self.assertEqual(status_v.unpack(), "Active")
            self.assertTrue(icon_v.unpack().endswith("splitvpn-disconnected.svg"))
            self.assertGreaterEqual(len(pixmap_v.unpack()), 1)

    def test_extension_uses_directory_monitors_and_cross_section(self) -> None:
        ext_dir = ROOT_DIR / "gnome-extension" / "splitvpn@local.extension"
        txt = "\n".join(p.read_text(encoding="utf-8") for p in sorted(ext_dir.glob("*.js")))
        self.assertIn("monitor_directory", txt)
        self.assertIn("open-state-changed", txt)
        self.assertIn("Cross: ${cr.label}", txt)
