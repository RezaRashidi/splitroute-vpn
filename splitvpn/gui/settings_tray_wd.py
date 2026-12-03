"""Settings tab Watchdog, Tray, Autostart & Desktop Shortcut groups."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from ..desktop import is_desktop_shortcut_installed, resolve_desktop_dir
from .constants import TRAY_ACTION_LABELS
from .priv import _esc
from .widgets import _attach_help, _combo_row, _spin_row, _switch_row


def build_watchdog_group(wd: dict[str, Any], ed: dict[str, Any]) -> Adw.PreferencesGroup:
    wd_grp = Adw.PreferencesGroup(title="Watchdog &amp; Unstable Network Recovery")
    ed["wd_enabled"] = _switch_row("Enable Background Watchdog", "Monitors `ip monitor route link` and tunnel state", wd["enabled"], help_key="wd_enabled")
    ed["wd_boot"] = _switch_row("Auto-Connect Default Tunnels on Boot", "Automatically starts profiles marked 'Connect with All On' at system startup", wd.get("autoconnect_on_boot", False), help_key="wd_boot")
    ed["wd_switch"] = _switch_row("Auto-Reconnect on Network Switch", "Rebuilds uplink bypass &amp; reconnects active VPNs on Wi-Fi/Ethernet switch", wd["reconnect_on_switch"], help_key="wd_switch")
    ed["wd_drop"] = _switch_row("Auto-Reconnect on Tunnel Drop", "", wd["reconnect_on_drop"], help_key="wd_drop")
    ed["wd_sleep_mon"] = _switch_row("Monitor System Sleep & Wake", "Tracks systemd-logind suspend/resume & kernel sleep jumps", wd.get("sleep_monitor", True), help_key="wd_sleep_mon")
    ed["wd_sleep_disc"] = _switch_row("Pause Active VPNs Before Sleep", "Gracefully closes L2TP/OpenVPN/PPTP sessions while keeping desired state", wd.get("disconnect_on_sleep", True), help_key="wd_sleep_disc")
    ed["wd_wake_reconn"] = _switch_row("Auto-Reconnect on System Wake", "Recovers tunnels after wake (handles both same & new networks)", wd.get("reconnect_on_wake", True), help_key="wd_wake_reconn")
    ed["wd_notify"] = _switch_row("Notify User on Network Events", "Send desktop alerts during reconnect / switch / drops", wd["notify_events"], help_key="wd_notify")
    ed["wd_interval"] = _spin_row("Check Interval (sec)", "", wd["check_interval_sec"], 3, 300, help_key="wd_interval")
    ed["wd_retries"] = _spin_row("Max Reconnect Attempts", "", wd["max_retries"], 1, 50, help_key="wd_retries")
    for k in ("wd_enabled", "wd_boot", "wd_switch", "wd_drop", "wd_sleep_mon", "wd_sleep_disc", "wd_wake_reconn", "wd_notify", "wd_interval", "wd_retries"):
        wd_grp.add(ed[k])
    return wd_grp


def build_tray_group(win: Any, tr: dict[str, Any], ed: dict[str, Any]) -> Adw.PreferencesGroup:
    tr_grp = Adw.PreferencesGroup(
        title=_esc("Autostart, System Tray Icon & Desktop Shortcut"),
        description="Native StatusNotifierItem (works on GNOME, KDE, XFCE, Waybar, Cinnamon)",
    )
    ed["tray_enabled"] = _switch_row("Enable System Tray Icon", "", tr["enabled"], help_key="tray_enabled")
    ed["tray_autostart"] = _switch_row("Autostart Tray on Desktop Login", "", tr["autostart"], help_key="tray_autostart")
    ed["tray_notify"] = _switch_row("Show Desktop Notifications", "", tr["show_notifications"], help_key="tray_notify")
    ed["tray_left"], ed["tray_left_keys"] = _combo_row("Left-Click Action", "", TRAY_ACTION_LABELS, tr["left_click_action"], help_key="tray_left")
    prof_choices = [("", "(None / Auto)")] + [(k, v["label"]) for k, v in win.cfg["profiles"].items()]
    ed["tray_prof"], ed["tray_prof_keys"] = _combo_row("Left-Click Target Profile", "Used when Left-Click Action is Toggle Target Profile", prof_choices, tr.get("left_click_profile", ""), help_key="tray_prof")
    ed["tray_mid"], ed["tray_mid_keys"] = _combo_row("Middle-Click Action", "", TRAY_ACTION_LABELS, tr["middle_click_action"], help_key="tray_mid")

    desk_dir = resolve_desktop_dir()
    desk_row = Adw.ActionRow(title=_esc("Desktop Application Shortcut"), subtitle=_esc(f"Show clickable SplitRoute VPN launcher on Desktop ({desk_dir})"))
    _attach_help(desk_row, "desktop_shortcut")
    desk_sw = Gtk.Switch(active=is_desktop_shortcut_installed(desk_dir), valign=Gtk.Align.CENTER)
    desk_sw.connect("state-set", win._on_desktop_shortcut_toggled)
    desk_row.add_suffix(desk_sw)
    ed["desktop_shortcut_sw"] = desk_sw

    restart_row = Adw.ActionRow(title="Restart Tray Process", subtitle="Apply updated icon or click bindings immediately")
    _attach_help(restart_row, "tray_restart")
    restart_btn = Gtk.Button(label="Restart Tray", valign=Gtk.Align.CENTER)
    restart_btn.connect("clicked", win._on_restart_tray)
    restart_row.add_suffix(restart_btn)

    for r in (ed["tray_enabled"], ed["tray_autostart"], ed["tray_notify"], ed["tray_left"], ed["tray_prof"], ed["tray_mid"], desk_row, restart_row):
        tr_grp.add(r)
    return tr_grp
