"""Settings tab Protocol Dependencies, Global Mangle Rules, and Save Footer."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from .priv import _esc


def build_deps_and_mangle_footer(win: Any, ed: dict[str, Any]) -> tuple[Adw.PreferencesGroup, Adw.PreferencesGroup, Gtk.Box]:
    deps = win.status.get("deps", {})
    os_info = deps.get("os", {})
    dep_grp = Adw.PreferencesGroup(title="Protocol Packages &amp; Dependencies")
    dep_grp.set_description(_esc(
        f"OS: {os_info.get('pretty_name', 'Unknown')} | "
        + ("On-demand apt installer ready" if os_info.get("is_debian_ubuntu") else "Non-Debian OS: manual package installation required")
    ))
    for key, info in deps.get("protocols", {}).items():
        ok = info.get("installed", False)
        sub = f"Installed ({', '.join(info.get('binaries', []))})" if ok else f"Missing: {', '.join(info.get('missing_binaries', []))} | Packages: {', '.join(info.get('apt_packages', []))}"
        row = Adw.ActionRow(title=_esc(info.get("label", key)), subtitle=_esc(sub))
        row.add_prefix(Gtk.Image.new_from_icon_name("emblem-ok-symbolic" if ok else "software-update-available-symbolic"))
        btn = Gtk.Button(label="Installed" if ok else "Install", valign=Gtk.Align.CENTER)
        btn.set_sensitive(not ok)
        if not ok:
            btn.add_css_class("suggested-action")
            btn.connect("clicked", lambda _b, k=key: win._install_deps_action(k))
        row.add_suffix(btn)
        dep_grp.add(row)

    gmg_grp = Adw.PreferencesGroup(title="Global Mangle &amp; Netfilter Rules")
    add_gmg_btn = Gtk.Button(label="+ Add Global Rule")
    add_gmg_btn.connect("clicked", lambda _b: win._on_add_mangle_rule(profile_scoped=False))
    gmg_grp.set_header_suffix(add_gmg_btn)
    ed["global_mangle_rows"] = []
    for idx, mr in enumerate(win.cfg.get("mangle_rules", [])):
        exp, m_ed = win._build_mangle_editor_row(mr, lambda i=idx: win._on_remove_mangle_rule(i, profile_scoped=False))
        gmg_grp.add(exp)
        ed["global_mangle_rows"].append(m_ed)

    foot = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10, halign=Gtk.Align.END)
    save_btn = Gtk.Button(label="Save & Apply Settings")
    save_btn.add_css_class("suggested-action")
    save_btn.connect("clicked", lambda _b: win._on_save_and_apply())
    foot.append(save_btn)
    return dep_grp, gmg_grp, foot


def collect_settings_editor(win: Any) -> None:
    ed = win._settings_editors
    if not ed:
        return
    win.cfg["routing"] = {
        "primary_metric": int(ed["primary_metric"].get_value()),
        "cross_metric": int(ed["cross_metric"].get_value()),
        "mtu": int(ed["mtu"].get_value()),
        "mru": int(ed["mru"].get_value()),
        "clamp_mss": ed["clamp_mss"].get_active(),
        "bypass_proxy_servers": ed["bypass_proxy_servers"].get_active(),
        "auto_proxy_priority": ed["auto_proxy_priority"].get_active(),
        "bypass_rule_pref": int(ed["bypass_rule_pref"].get_value()),
        "nat_rule_pref": int(ed["nat_rule_pref"].get_value()),
        "subnet_rule_pref": int(ed["subnet_rule_pref"].get_value()),
        "bypass_extra_cidrs": [t.strip() for t in ed["bypass_extra_cidrs"].get_text().replace("\n", ",").split(",") if t.strip()],
        "subnet_guard_enabled": ed["subnet_guard_enabled"].get_active(),
        "subnet_guard_block_overlap": ed["subnet_guard_block_overlap"].get_active(),
    }
    win.cfg["watchdog"] = {
        "enabled": ed["wd_enabled"].get_active(),
        "autoconnect_on_boot": ed["wd_boot"].get_active(),
        "reconnect_on_switch": ed["wd_switch"].get_active(),
        "reconnect_on_drop": ed["wd_drop"].get_active(),
        "sleep_monitor": ed["wd_sleep_mon"].get_active(),
        "disconnect_on_sleep": ed["wd_sleep_disc"].get_active(),
        "reconnect_on_wake": ed["wd_wake_reconn"].get_active(),
        "notify_events": ed["wd_notify"].get_active(),
        "check_interval_sec": int(ed["wd_interval"].get_value()),
        "max_retries": int(ed["wd_retries"].get_value()),
    }
    win.cfg["tray"] = {
        "enabled": ed["tray_enabled"].get_active(),
        "autostart": ed["tray_autostart"].get_active(),
        "show_notifications": ed["tray_notify"].get_active(),
        "left_click_action": ed["tray_left_keys"][ed["tray_left"].get_selected()],
        "left_click_profile": ed["tray_prof_keys"][ed["tray_prof"].get_selected()],
        "middle_click_action": ed["tray_mid_keys"][ed["tray_mid"].get_selected()],
    }
    win.cfg["mangle_rules"] = [win._read_mangle_editor(m_ed, "global") for m_ed in ed["global_mangle_rows"]]
