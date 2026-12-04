"""System tray SNI status/pixmap and GNOME Shell extension integration tests."""

from __future__ import annotations

from unittest import mock
import gi
gi.require_version("GLib", "2.0")
from gi.repository import GLib

from tests.log_isolation import ROOT_DIR, IsolatedLogsTestCase
from splitvpn import tray


class TestTrayAndExtension(IsolatedLogsTestCase):
    def test_tray_reports_active_status_and_pixmap_when_disconnected(self) -> None:
        fake_st = {
            "active_count": 0, "tray": {"enabled": True, "show_notifications": False},
            "proxy": {"active": False, "overlays": []}, "priorities": {"bypass": 8890},
            "profiles": {"dc-primary": {"label": "DC Primary", "protocol": "l2tp", "enabled": True, "connected": False, "local_ip": None, "primary_subnets": ["10.10.0.0/24"], "server": "198.51.100.10", "last_error": None}},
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

    def test_notification_includes_default_action_and_click_opens_gui(self) -> None:
        from splitvpn.tray import dbus_setup, icons

        icons._SENT_NOTIFS.clear()
        bus = mock.MagicMock()
        bus.call_sync.return_value = GLib.Variant("(u)", (77,))
        with mock.patch("splitvpn.tray.icons.Gio.bus_get_sync", return_value=bus):
            nid = icons.send_desktop_notification("Disconnected", "Tunnel dropped")
        self.assertEqual(nid, 77)
        self.assertIn(77, icons._SENT_NOTIFS)
        notify_args = bus.call_sync.call_args.args[4].unpack()
        self.assertEqual(notify_args[5], ["default", "Open SplitRoute VPN"])
        self.assertEqual(notify_args[6]["desktop-entry"], icons.DESKTOP_ENTRY_ID)

        svc = mock.MagicMock()
        svc._bus = mock.MagicMock()
        dbus_setup.register_dbus_objects(svc)
        action_cb = next(c.args[6] for c in svc._bus.signal_subscribe.call_args_list if c.args[2] == "ActionInvoked")
        with mock.patch("splitvpn.tray.dbus_setup.GLib.idle_add", side_effect=lambda fn: fn()):
            action_cb(None, "", "/org/freedesktop/Notifications", "org.freedesktop.Notifications", "ActionInvoked", GLib.Variant("(us)", (77, "default")))
        svc._launch_gui.assert_called_once()
        self.assertNotIn(77, icons._SENT_NOTIFS)

    def test_sni_left_click_opens_gui_and_extension_hooks_primary_click(self) -> None:
        from splitvpn.tray import sni_status

        st = {"tray": {"left_click_action": "open_gui", "middle_click_action": "toggle_all"}, "active_count": 0, "profiles": {}}
        self.assertFalse(sni_status.sni_property_variant(st, "ItemIsMenu").unpack())
        st["tray"]["left_click_action"] = "open_menu"
        self.assertTrue(sni_status.sni_property_variant(st, "ItemIsMenu").unpack())
        st["tray"]["left_click_action"] = "open_gui"

        with (
            mock.patch("splitvpn.tray.get_status", return_value=st),
            mock.patch("splitvpn.tray.service.Gio.bus_get_sync", return_value=mock.MagicMock()),
            mock.patch("splitvpn.tray.service.register_dbus_objects"),
            mock.patch("splitvpn.tray.service.register_watcher"),
            mock.patch("splitvpn.tray.service.setup_state_monitors", return_value=[]),
            mock.patch("splitvpn.tray.service.launch_gui") as m_gui,
        ):
            svc = tray.SplitVpnTrayService(GLib.MainLoop())
            inv = mock.MagicMock()
            svc._on_sni_call(None, "", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "ProvideXdgActivationToken", GLib.Variant("(s)", ("tok-1",)), inv)
            svc._on_sni_call(None, "", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "Activate", GLib.Variant("(ii)", (10, 10)), inv)
            m_gui.assert_called_once_with("tok-1")
            m_gui.reset_mock()
            svc._on_sni_call(None, "", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "ContextMenu", GLib.Variant("(ii)", (10, 10)), inv)
            m_gui.assert_not_called()

        ext_dir = ROOT_DIR / "gnome-extension" / "splitvpn@local.extension"
        js_txt = (ext_dir / "trayClick.js").read_text(encoding="utf-8")
        self.assertIn("Clutter.BUTTON_PRIMARY", js_txt)
        self.assertIn("captured-event", js_txt)
        self.assertIn("Clutter.EVENT_STOP", js_txt)
        self.assertIn("createTrayClickPatcher", (ext_dir / "extension.js").read_text(encoding="utf-8"))
