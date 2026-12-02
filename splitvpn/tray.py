"""Desktop-agnostic System Tray Icon (native StatusNotifierItem + DBusMenu) & Notifications."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gio", "2.0")
gi.require_version("GLib", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from .config import RUNTIME_DIR, STATE_STAMP_FILE, load_config
from .engine import get_status
from .logger import EVENTS_FILE

CTL_BIN = "/usr/local/bin/splitvpn-ctl"
GUI_BIN = "/usr/local/bin/splitvpn-gui"
HICOLOR_STATUS_DIR = Path("/usr/share/icons/hicolor/scalable/status")
LOCAL_ICONS_DIRS = [
    Path("/opt/splitvpn/icons"),
    Path(__file__).resolve().parent.parent / "icons",
]

SNI_XML = """
<node>
  <interface name="org.kde.StatusNotifierItem">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="WindowId" type="i" access="read"/>
    <property name="IconThemePath" type="s" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconPixmap" type="a(iiay)" access="read"/>
    <property name="OverlayIconName" type="s" access="read"/>
    <property name="OverlayIconPixmap" type="a(iiay)" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="AttentionIconPixmap" type="a(iiay)" access="read"/>
    <property name="AttentionMovieName" type="s" access="read"/>
    <method name="ContextMenu">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="Activate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="ProvideXdgActivationToken">
      <arg name="token" type="s" direction="in"/>
    </method>
    <method name="SecondaryActivate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="XAyatanaSecondaryActivate">
      <arg name="timestamp" type="u" direction="in"/>
    </method>
    <method name="Scroll">
      <arg name="delta" type="i" direction="in"/>
      <arg name="orientation" type="s" direction="in"/>
    </method>
    <signal name="NewTitle"/>
    <signal name="NewIcon"/>
    <signal name="NewAttentionIcon"/>
    <signal name="NewStatus">
      <arg name="status" type="s"/>
    </signal>
  </interface>
</node>
"""

DBUSMENU_XML = """
<node>
  <interface name="com.canonical.dbusmenu">
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
    <method name="GetLayout">
      <arg type="i" name="parentId" direction="in"/>
      <arg type="i" name="recursionDepth" direction="in"/>
      <arg type="as" name="propertyNames" direction="in"/>
      <arg type="u" name="revision" direction="out"/>
      <arg type="(ia{sv}av)" name="layout" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg type="ai" name="ids" direction="in"/>
      <arg type="as" name="propertyNames" direction="in"/>
      <arg type="a(ia{sv})" name="properties" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg type="i" name="id" direction="in"/>
      <arg type="s" name="name" direction="in"/>
      <arg type="v" name="value" direction="out"/>
    </method>
    <method name="Event">
      <arg type="i" name="id" direction="in"/>
      <arg type="s" name="eventId" direction="in"/>
      <arg type="v" name="data" direction="in"/>
      <arg type="u" name="timestamp" direction="in"/>
    </method>
    <method name="EventGroup">
      <arg type="a(isvu)" name="events" direction="in"/>
      <arg type="ai" name="idErrors" direction="out"/>
    </method>
    <method name="AboutToShow">
      <arg type="i" name="id" direction="in"/>
      <arg type="b" name="needUpdate" direction="out"/>
    </method>
    <method name="AboutToShowGroup">
      <arg type="ai" name="ids" direction="in"/>
      <arg type="ai" name="updatesNeeded" direction="out"/>
      <arg type="ai" name="idErrors" direction="out"/>
    </method>
    <signal name="LayoutUpdated">
      <arg type="u" name="revision" direction="out"/>
      <arg type="i" name="parent" direction="out"/>
    </signal>
  </interface>
</node>
"""


_PIXMAP_CACHE: dict[str, list[tuple[int, int, bytes]]] = {}


def _svg_to_argb_pixmaps(svg_path: Path) -> list[tuple[int, int, bytes]]:
    """Render an SVG file into network-byte-order ARGB pixmaps (24px & 32px) cached in RAM."""
    key = str(svg_path)
    if key in _PIXMAP_CACHE:
        return _PIXMAP_CACHE[key]
    pixmaps: list[tuple[int, int, bytes]] = []
    if not svg_path.exists():
        return pixmaps
    try:
        gi.require_version("GdkPixbuf", "2.0")
        from gi.repository import GdkPixbuf  # noqa: E402

        for size in (24, 32):
            pb = GdkPixbuf.Pixbuf.new_from_file_at_size(key, size, size)
            if not pb or not pb.get_has_alpha():
                continue
            rgba = pb.get_pixels()
            argb = bytearray(len(rgba))
            # Convert RGBA -> network-order ARGB expected by org.kde.StatusNotifierItem IconPixmap
            argb[0::4] = rgba[3::4]
            argb[1::4] = rgba[0::4]
            argb[2::4] = rgba[1::4]
            argb[3::4] = rgba[2::4]
            pixmaps.append((pb.get_width(), pb.get_height(), bytes(argb)))
    except Exception:
        pixmaps = []
    _PIXMAP_CACHE[key] = pixmaps
    return pixmaps


def _resolve_icon_spec(icon_name: str) -> tuple[str, str, list[tuple[int, int, bytes]]]:
    """Return (IconThemePath, IconName_or_SVG_path, ARGB_Pixmaps) for GNOME/KDE/XFCE/Waybar."""
    for d in (HICOLOR_STATUS_DIR, *LOCAL_ICONS_DIRS):
        candidate = d / f"{icon_name}.svg"
        if candidate.exists():
            return "", str(candidate), _svg_to_argb_pixmaps(candidate)
    return "", "network-vpn-symbolic", []


def send_desktop_notification(title: str, body: str, icon: str = "splitvpn") -> None:
    """Send a cross-desktop notification over org.freedesktop.Notifications."""
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        bus.call_sync(
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
            "Notify",
            GLib.Variant(
                "(susssasa{sv}i)",
                ("SplitRoute VPN", 0, icon, title, body, [], {}, 4500),
            ),
            None,
            Gio.DBusCallFlags.NONE,
            2000,
            None,
        )
    except Exception:
        pass


class SplitVpnTrayService:
    """StatusNotifierItem + DBusMenu tray daemon with configurable left/middle/right clicks."""

    def __init__(self, loop: GLib.MainLoop) -> None:
        self._loop = loop
        self._bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        self._sni_info = Gio.DBusNodeInfo.new_for_xml(SNI_XML)
        self._menu_info = Gio.DBusNodeInfo.new_for_xml(DBUSMENU_XML)
        self._revision = 1
        self._status: dict[str, Any] = get_status()
        self._menu_items: list[tuple[int, dict[str, GLib.Variant], Any]] = []
        self._last_snapshot: str = ""
        self._last_event_ts = time.time()
        self._monitors: list[Gio.FileMonitor] = []

        self._bus.register_object(
            "/StatusNotifierItem",
            self._sni_info.interfaces[0],
            self._on_sni_call,
            self._on_sni_get_prop,
            None,
        )
        self._bus.register_object(
            "/MenuBar",
            self._menu_info.interfaces[0],
            self._on_menu_call,
            self._on_menu_get_prop,
            None,
        )

        self._bus.signal_subscribe(
            "org.freedesktop.DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
            "/org/freedesktop/DBus",
            "org.kde.StatusNotifierWatcher",
            Gio.DBusSignalFlags.NONE,
            lambda *_a: self._register_watcher(),
        )
        self._rebuild_menu()
        self._register_watcher()
        self._setup_monitors()
        GLib.timeout_add_seconds(5, self._periodic_refresh)

    def _register_watcher(self) -> None:
        try:
            unique_name = self._bus.get_unique_name()
            self._bus.call(
                "org.kde.StatusNotifierWatcher",
                "/StatusNotifierWatcher",
                "org.kde.StatusNotifierWatcher",
                "RegisterStatusNotifierItem",
                GLib.Variant("(s)", (unique_name,)),
                None,
                Gio.DBusCallFlags.NONE,
                2000,
                None,
                None,
            )
        except Exception:
            pass

    def _setup_monitors(self) -> None:
        for path in (RUNTIME_DIR, Path("/etc/splitvpn")):
            try:
                if path.exists():
                    mon = Gio.File.new_for_path(str(path)).monitor_directory(Gio.FileMonitorFlags.NONE, None)
                    mon.connect("changed", lambda *_a: GLib.idle_add(self.refresh))
                    self._monitors.append(mon)
            except Exception:
                pass

    def _periodic_refresh(self) -> bool:
        self.refresh()
        return GLib.SOURCE_CONTINUE

    def refresh(self) -> bool:
        try:
            self._status = get_status()
            snap = json.dumps({
                "active": self._status.get("active_count", 0),
                "tray": self._status.get("tray", {}),
                "profiles": {
                    k: (p.get("connected"), p.get("local_ip"), p.get("last_error"), p.get("enabled"))
                    for k, p in self._status.get("profiles", {}).items()
                },
                "cross": [(c.get("profile"), c.get("id"), c.get("enabled")) for c in self._status.get("quick_cross_routes", [])],
                "proxy": self._status.get("proxy", {}).get("active"),
            }, sort_keys=True)
            if snap != self._last_snapshot:
                self._last_snapshot = snap
                self._rebuild_menu()
                self._emit_sni_updates()
            self._poll_events()
        except Exception:
            pass
        return False

    def _poll_events(self) -> None:
        if not self._status.get("tray", {}).get("show_notifications", True):
            return
        if not EVENTS_FILE.exists():
            return
        try:
            for line in EVENTS_FILE.read_text(encoding="utf-8", errors="replace").splitlines()[-20:]:
                if not line.strip():
                    continue
                ev = json.loads(line)
                ts = float(ev.get("ts", 0))
                if ts > self._last_event_ts:
                    self._last_event_ts = ts
                    send_desktop_notification(ev.get("title", "SplitRoute VPN"), ev.get("body", ""))
        except Exception:
            pass

    def _sni_status_and_icon(self) -> tuple[str, str, str, str, list[tuple[int, int, bytes]]]:
        """Return (SNI Status, IconThemePath, IconName, Title, Pixmaps). Never Passive while enabled."""
        st = self._status
        if not st.get("tray", {}).get("enabled", True):
            theme, icon, px = _resolve_icon_spec("splitvpn-disconnected")
            return "Passive", theme, icon, "SplitRoute VPN: Hidden", px
        active = int(st.get("active_count", 0))
        has_err = any(p.get("last_error") for p in st.get("profiles", {}).values())
        if active > 0:
            up_names = ", ".join(p["label"] for p in st["profiles"].values() if p["connected"])
            theme, icon, px = _resolve_icon_spec("splitvpn-connected")
            return ("NeedsAttention" if has_err else "Active"), theme, icon, f"SplitRoute VPN: {up_names}", px
        if has_err:
            theme, icon, px = _resolve_icon_spec("splitvpn-error")
            return "NeedsAttention", theme, icon, "SplitRoute VPN: Attention needed", px
        theme, icon, px = _resolve_icon_spec("splitvpn-disconnected")
        return "Active", theme, icon, "SplitRoute VPN: Disconnected", px

    def _emit_sni_updates(self) -> None:
        self._revision += 1
        sni_status, theme_path, icon_name, title, pixmaps = self._sni_status_and_icon()
        for sig in ("NewIcon", "NewTitle"):
            self._bus.emit_signal(None, "/StatusNotifierItem", "org.kde.StatusNotifierItem", sig, None)
        self._bus.emit_signal(
            None,
            "/StatusNotifierItem",
            "org.kde.StatusNotifierItem",
            "NewStatus",
            GLib.Variant("(s)", (sni_status,)),
        )
        self._bus.emit_signal(
            None,
            "/StatusNotifierItem",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            GLib.Variant(
                "(sa{sv}as)",
                (
                    "org.kde.StatusNotifierItem",
                    {
                        "Status": GLib.Variant("s", sni_status),
                        "IconName": GLib.Variant("s", icon_name),
                        "IconPixmap": GLib.Variant("a(iiay)", pixmaps),
                        "IconThemePath": GLib.Variant("s", theme_path),
                        "Title": GLib.Variant("s", title),
                    },
                    [],
                ),
            ),
        )
        self._bus.emit_signal(
            None,
            "/MenuBar",
            "com.canonical.dbusmenu",
            "LayoutUpdated",
            GLib.Variant("(ui)", (self._revision, 0)),
        )

    def _run_ctl_bg(self, args: list[str]) -> None:
        def _worker() -> None:
            cmd = [CTL_BIN, *args] if os.geteuid() == 0 else ["pkexec", CTL_BIN, *args]
            subprocess.run(cmd, capture_output=True, text=True, check=False)
            GLib.idle_add(self.refresh)

        threading.Thread(target=_worker, daemon=True).start()

    def _launch_gui(self) -> None:
        try:
            argv = [GUI_BIN] if Path(GUI_BIN).exists() else [sys.executable, "-m", "splitvpn.gui"]
            Gio.Subprocess.new(argv, Gio.SubprocessFlags.NONE)
        except Exception:
            pass

    def _execute_action(self, action_name: str, profile_name: str = "") -> None:
        if action_name == "open_gui":
            self._launch_gui()
        elif action_name == "toggle_all":
            self._run_ctl_bg(["toggle", "all"])
        elif action_name == "toggle_profile" and profile_name:
            self._run_ctl_bg(["toggle", profile_name])
        elif action_name == "verify":
            self._launch_gui()
        elif action_name == "open_menu":
            pass

    def _rebuild_menu(self) -> None:
        items: list[tuple[int, dict[str, GLib.Variant], Any]] = []
        next_id = 1

        def _add(label: str, cb: Any = None, *, enabled: bool = True, toggle_state: int | None = None, sep: bool = False) -> None:
            nonlocal next_id
            props: dict[str, GLib.Variant] = {}
            if sep:
                props["type"] = GLib.Variant("s", "separator")
            else:
                props["label"] = GLib.Variant("s", label)
                props["enabled"] = GLib.Variant("b", enabled)
                props["visible"] = GLib.Variant("b", True)
                if toggle_state is not None:
                    props["toggle-type"] = GLib.Variant("s", "checkmark")
                    props["toggle-state"] = GLib.Variant("i", toggle_state)
            items.append((next_id, props, cb))
            next_id += 1

        st = self._status
        proxy = st.get("proxy", {})
        if proxy.get("active"):
            p_names = ", ".join(o["name"] for o in proxy.get("overlays", [])) or "TUN"
            _add(f"Proxy Bypass: {p_names} (pref {st['priorities']['bypass']})", enabled=False)
        else:
            _add("Proxy Bypass: Direct / No TUN active", enabled=False)
        _add("", sep=True)

        for name, p in st.get("profiles", {}).items():
            tag = f"{p['local_ip']}" if p["connected"] else (p["primary_subnets"][0] if p["primary_subnets"] else p["server"])
            lbl = f"{p['label']} ({p['protocol'].upper()} • {tag})"
            _add(
                lbl,
                lambda n=name, up=p["connected"]: self._run_ctl_bg(["down" if up else "up", n]),
                enabled=bool(p["enabled"]),
                toggle_state=1 if p["connected"] else 0,
            )

        quick = st.get("quick_cross_routes", [])
        if quick:
            _add("", sep=True)
            for cr in quick:
                _add(
                    f"Cross: {cr['label']}",
                    lambda pn=cr["profile"], cid=cr["id"], en=cr["enabled"]: self._run_ctl_bg(
                        ["set-cross", pn, cid, "0" if en else "1"]
                    ),
                    toggle_state=1 if cr["enabled"] else 0,
                )

        _add("", sep=True)
        any_up = int(st.get("active_count", 0)) > 0
        _add("Disconnect All" if any_up else "Connect All", lambda: self._run_ctl_bg(["down" if any_up else "up", "all"]))
        _add("Open SplitRoute GUI...", self._launch_gui)
        _add("Quit Tray Icon", self._loop.quit)
        self._menu_items = items

    def _on_sni_get_prop(self, _conn: Any, _sender: str, _path: str, _iface: str, prop: str) -> GLib.Variant | None:
        sni_status, theme_path, icon_name, title, pixmaps = self._sni_status_and_icon()
        _, attn_icon, attn_px = _resolve_icon_spec("splitvpn-error")
        mapping = {
            "Category": GLib.Variant("s", "SystemServices"),
            "Id": GLib.Variant("s", "splitvpn-tray"),
            "Title": GLib.Variant("s", title),
            "Status": GLib.Variant("s", sni_status),
            "WindowId": GLib.Variant("i", 0),
            "IconThemePath": GLib.Variant("s", theme_path),
            "Menu": GLib.Variant("o", "/MenuBar"),
            "ItemIsMenu": GLib.Variant("b", False),
            "IconName": GLib.Variant("s", icon_name),
            "IconPixmap": GLib.Variant("a(iiay)", pixmaps),
            "OverlayIconName": GLib.Variant("s", ""),
            "OverlayIconPixmap": GLib.Variant("a(iiay)", []),
            "AttentionIconName": GLib.Variant("s", attn_icon),
            "AttentionIconPixmap": GLib.Variant("a(iiay)", attn_px),
            "AttentionMovieName": GLib.Variant("s", ""),
        }
        return mapping.get(prop)

    def _on_sni_call(self, _conn: Any, _sender: str, _path: str, _iface: str, method: str, params: GLib.Variant, inv: Gio.DBusMethodInvocation) -> None:
        tray_cfg = self._status.get("tray", {})
        if method == "Activate":
            self._execute_action(tray_cfg.get("left_click_action", "open_gui"), tray_cfg.get("left_click_profile", ""))
        elif method in ("SecondaryActivate", "XAyatanaSecondaryActivate"):
            self._execute_action(tray_cfg.get("middle_click_action", "toggle_all"), tray_cfg.get("left_click_profile", ""))
        elif method == "ContextMenu":
            self._emit_sni_updates()
        inv.return_value(None)

    def _on_menu_get_prop(self, _conn: Any, _sender: str, _path: str, _iface: str, prop: str) -> GLib.Variant | None:
        mapping = {
            "Version": GLib.Variant("u", 3),
            "TextDirection": GLib.Variant("s", "ltr"),
            "Status": GLib.Variant("s", "normal"),
            "IconThemePath": GLib.Variant("as", []),
        }
        return mapping.get(prop)

    def _layout_tuple(self, item_id: int) -> GLib.Variant:
        if item_id == 0:
            children = [
                GLib.Variant("(ia{sv}av)", (mid, props, []))
                for mid, props, _cb in self._menu_items
            ]
            return GLib.Variant("(ia{sv}av)", (0, {"children-display": GLib.Variant("s", "submenu")}, children))
        for mid, props, _cb in self._menu_items:
            if mid == item_id:
                return GLib.Variant("(ia{sv}av)", (mid, props, []))
        return GLib.Variant("(ia{sv}av)", (item_id, {}, []))

    def _on_menu_call(self, _conn: Any, _sender: str, _path: str, _iface: str, method: str, params: GLib.Variant, inv: Gio.DBusMethodInvocation) -> None:
        if method == "GetLayout":
            parent_id, _depth, _props = params.unpack()
            inv.return_value(GLib.Variant.new_tuple(GLib.Variant("u", self._revision), self._layout_tuple(parent_id)))
            return
        if method == "GetGroupProperties":
            ids, _props = params.unpack()
            out = [(mid, props) for mid, props, _cb in self._menu_items if not ids or mid in ids]
            inv.return_value(GLib.Variant("(a(ia{sv}))", (out,)))
            return
        if method == "GetProperty":
            item_id, prop_name = params.unpack()
            for mid, props, _cb in self._menu_items:
                if mid == item_id and prop_name in props:
                    inv.return_value(GLib.Variant("(v)", (props[prop_name],)))
                    return
            inv.return_value(GLib.Variant("(v)", (GLib.Variant("s", ""),)))
            return
        if method == "Event":
            item_id, ev_id, _data, _ts = params.unpack()
            if ev_id == "clicked":
                for mid, _props, cb in self._menu_items:
                    if mid == item_id and callable(cb):
                        GLib.idle_add(cb)
                        break
            inv.return_value(None)
            return
        if method == "EventGroup":
            events = params.unpack()[0]
            for item_id, ev_id, _data, _ts in events:
                if ev_id == "clicked":
                    for mid, _props, cb in self._menu_items:
                        if mid == item_id and callable(cb):
                            GLib.idle_add(cb)
                            break
            inv.return_value(GLib.Variant("(ai)", ([],)))
            return
        if method == "AboutToShow":
            self.refresh()
            inv.return_value(GLib.Variant("(b)", (True,)))
            return
        if method == "AboutToShowGroup":
            self.refresh()
            ids = params.unpack()[0]
            inv.return_value(GLib.Variant("(aiai)", (ids, [])))
            return
        inv.return_value(None)


def _tray_pid_file() -> Path:
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        return Path(xdg) / "splitvpn-tray.pid"
    return Path.home() / ".cache" / "splitvpn-tray.pid"


def main(argv: list[str] | None = None) -> int:
    args = list(argv) if argv is not None else list(sys.argv[1:])
    if "--autostart" in args:
        try:
            tr_cfg = load_config().get("tray", {})
            if not tr_cfg.get("enabled", True) or not tr_cfg.get("autostart", True):
                return 0
        except Exception:
            pass
    replace = "--replace" in args
    pid_file = _tray_pid_file()
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    if pid_file.exists():
        try:
            old_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if old_pid > 0 and old_pid != os.getpid():
                if replace:
                    os.kill(old_pid, signal.SIGTERM)
                    time.sleep(0.3)
                else:
                    os.kill(old_pid, 0)
                    return 0
        except (ValueError, ProcessLookupError, PermissionError, OSError):
            pass
    pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")

    loop = GLib.MainLoop()
    _svc = SplitVpnTrayService(loop)
    try:
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, lambda: (loop.quit(), False)[1])
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGINT, lambda: (loop.quit(), False)[1])
    except Exception:
        pass
    try:
        loop.run()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if pid_file.exists() and pid_file.read_text(encoding="utf-8").strip() == str(os.getpid()):
                pid_file.unlink(missing_ok=True)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
