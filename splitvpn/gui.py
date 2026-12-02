"""GTK4 + Libadwaita 4-tab GUI for SplitRoute VPN (Control, Profiles, Logs, Settings)."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import threading
from datetime import date
from pathlib import Path
from typing import Any, Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from . import APP_ID, APP_NAME, __version__
from .config import (
    CONFIG_FILE,
    DEFAULT_ESP,
    DEFAULT_IKE,
    L4_PROTOCOLS,
    MANGLE_ACTIONS,
    MANGLE_CHAINS,
    NAT_ACTIONS,
    NAT_CHAINS_BY_ACTION,
    PROFILE_NAME_RE,
    PROTOCOLS_SUPPORTED,
    TRAY_CLICK_ACTIONS,
    atomic_write_text,
    build_export_bundle,
    load_config,
    parse_import_bundle,
    validate_config,
)
from .desktop import (
    ensure_tray_running,
    is_desktop_shortcut_installed,
    resolve_desktop_dir,
    set_desktop_shortcut,
    set_user_autostart,
    stop_tray_process,
)
from .engine import get_status, verify_routing
from .help_texts import FIELD_HELP, SETTINGS_GUIDE_SECTIONS
from .logger import format_log_record, log_entry, read_logs
from .providers.openvpn import parse_and_sanitize_ovpn
from .providers.wireguard import parse_wg_conf

CTL_BIN = "/usr/local/bin/splitvpn-ctl"
ADMIN_BIN = "/usr/local/bin/splitvpn-admin"
LOG_CATEGORIES = [
    "all",
    "cmd",
    "route",
    "iptables",
    "watchdog",
    "subnet_guard",
    "deps",
    "config",
    "provider",
    "hook",
    "event",
    "tray",
]
TRAY_ACTION_LABELS = [
    ("open_gui", "Open Manager Window"),
    ("toggle_all", "Toggle All Default Tunnels"),
    ("toggle_profile", "Toggle Target Profile"),
    ("open_menu", "Open Tray Menu"),
    ("verify", "Run Routing Verification"),
]


def _esc(text: Any) -> str:
    return GLib.markup_escape_text(str(text if text is not None else ""))


def _run_privileged_bg(
    cmd: list[str],
    *,
    stdin_text: str | None = None,
    on_done: Callable[[subprocess.CompletedProcess[str] | Exception], None],
) -> None:
    """Execute privileged helper in worker thread and dispatch result to GLib main loop."""
    full_cmd = cmd if os.geteuid() == 0 else ["pkexec", *cmd]

    def _worker() -> None:
        try:
            res = subprocess.run(
                full_cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=320,
            )
            GLib.idle_add(on_done, res)
        except Exception as exc:
            GLib.idle_add(on_done, exc)

    threading.Thread(target=_worker, daemon=True).start()


def _build_help_popover(help_key: str) -> Gtk.Popover:
    """Create a plain-language help & scenario popover for a form field."""
    title, summary, scenario = FIELD_HELP[help_key]
    pop = Gtk.Popover()
    pop.set_autohide(True)
    pop.set_has_arrow(True)

    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
    for prop, val in (("margin_top", 12), ("margin_bottom", 12), ("margin_start", 14), ("margin_end", 14)):
        setattr(box, prop, val)

    head = Gtk.Label(xalign=0, wrap=True, max_width_chars=44)
    head.set_markup(f"<b>{_esc(title)}</b>")
    box.append(head)

    body = Gtk.Label(label=summary, xalign=0, wrap=True, max_width_chars=44)
    body.set_use_markup(False)
    box.append(body)

    if scenario:
        sep = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
        box.append(sep)
        tip = Gtk.Label(label=scenario, xalign=0, wrap=True, max_width_chars=44)
        tip.set_use_markup(False)
        tip.add_css_class("dim-label")
        tip.add_css_class("caption")
        box.append(tip)

    pop.set_child(box)
    return pop


def _attach_help(row: Any, help_key: str | None) -> Any:
    """Attach a clickable `?` help icon popover to any Libadwaita preference row."""
    if not help_key or help_key not in FIELD_HELP:
        return row
    btn = Gtk.MenuButton(
        icon_name="help-about-symbolic",
        valign=Gtk.Align.CENTER,
        tooltip_text=f"Help: {FIELD_HELP[help_key][0]}",
    )
    btn.add_css_class("flat")
    btn.add_css_class("circular")
    btn.set_popover(_build_help_popover(help_key))
    row.add_suffix(btn)
    return row


def _spin_row(
    title: str,
    subtitle: str,
    val: int,
    lo: int,
    hi: int,
    step: int = 1,
    help_key: str | None = None,
) -> Adw.SpinRow:
    adj = Gtk.Adjustment(value=float(val), lower=float(lo), upper=float(hi), step_increment=float(step), page_increment=float(step * 10))
    row = Adw.SpinRow(adjustment=adj, climb_rate=1.0, digits=0)
    row.set_title(_esc(title))
    if subtitle:
        row.set_subtitle(_esc(subtitle))
    return _attach_help(row, help_key)


def _combo_row(
    title: str,
    subtitle: str,
    items: list[tuple[str, str]],
    selected: str,
    help_key: str | None = None,
) -> tuple[Adw.ComboRow, list[str]]:
    row = Adw.ComboRow()
    row.set_title(_esc(title))
    if subtitle:
        row.set_subtitle(_esc(subtitle))
    model = Gtk.StringList()
    keys: list[str] = []
    sel_idx = 0
    for idx, (k, label) in enumerate(items):
        keys.append(k)
        model.append(label)
        if k == selected:
            sel_idx = idx
    row.set_model(model)
    row.set_selected(sel_idx)
    _attach_help(row, help_key)
    return row, keys


def _entry_row(
    title: str,
    text: str = "",
    *,
    password: bool = False,
    help_key: str | None = None,
) -> Adw.EntryRow:
    row = Adw.PasswordEntryRow() if password else Adw.EntryRow()
    row.set_title(_esc(title))
    if text:
        row.set_text(str(text))
    return _attach_help(row, help_key)


def _switch_row(
    title: str,
    subtitle: str,
    active: bool,
    help_key: str | None = None,
) -> Adw.SwitchRow:
    row = Adw.SwitchRow()
    row.set_title(_esc(title))
    if subtitle:
        row.set_subtitle(_esc(subtitle))
    row.set_active(bool(active))
    return _attach_help(row, help_key)


def _clear_box(box: Gtk.Box) -> None:
    child = box.get_first_child()
    while child is not None:
        nxt = child.get_next_sibling()
        box.remove(child)
        child = nxt


def _split_csv(text: str) -> list[str]:
    return [tok.strip() for tok in text.replace("\n", ",").split(",") if tok.strip()]


class SplitVpnWindow(Adw.ApplicationWindow):
    """Main 4-tab window for SplitRoute VPN."""

    def __init__(self, app: Adw.Application, initial_tab: str = "control") -> None:
        super().__init__(application=app, title=f"{APP_NAME} v{__version__}")
        self.set_default_size(1020, 760)
        self.set_icon_name(APP_ID)

        self.cfg: dict[str, Any] = load_config()
        self.status: dict[str, Any] = get_status()
        self.secret_drafts: dict[str, dict[str, str]] = {}
        self.selected_profile: str = next(iter(self.cfg["profiles"].keys()))
        self._busy_toggle = False
        self._profile_editors: dict[str, Any] = {}
        self._settings_editors: dict[str, Any] = {}
        self._page_scrolls: dict[str, Gtk.ScrolledWindow] = {}
        self._log_auto_timer_id: int | None = None

        self.toast_overlay = Adw.ToastOverlay()
        toolbar_view = Adw.ToolbarView()

        header = Adw.HeaderBar()
        self.view_stack = Adw.ViewStack()
        self.view_switcher = Adw.ViewSwitcher()
        self.view_switcher.set_stack(self.view_stack)
        self.view_switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(self.view_switcher)

        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh Status")
        refresh_btn.connect("clicked", lambda _b: self.refresh_all())
        help_btn = Gtk.Button(icon_name="help-about-symbolic", tooltip_text="Open Plain-Language Help & Scenarios Guide")
        help_btn.connect("clicked", self._on_open_guide)
        header.pack_end(refresh_btn)
        header.pack_end(help_btn)

        toolbar_view.add_top_bar(header)
        toolbar_view.set_content(self.view_stack)
        self.toast_overlay.set_child(toolbar_view)
        self.set_content(self.toast_overlay)

        self.control_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        self.profiles_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        self.logs_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.settings_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)

        self._add_scrolled_page("control", "Control", "network-vpn-symbolic", self.control_box)
        self._add_scrolled_page("profiles", "Profiles", "preferences-other-symbolic", self.profiles_box)
        self._add_page("logs", "Logs", "utilities-terminal-symbolic", self.logs_box)
        self._add_scrolled_page("settings", "Settings", "emblem-system-symbolic", self.settings_box)

        self._build_logs_tab()
        self.rebuild_control_tab()
        self.rebuild_profiles_tab()
        self.rebuild_settings_tab()

        if initial_tab in ("control", "profiles", "logs", "settings"):
            self.view_stack.set_visible_child_name(initial_tab)
        self.view_stack.connect("notify::visible-child-name", self._on_tab_changed)
        self.connect("close-request", self._on_close_request)

    def _add_scrolled_page(self, name: str, title: str, icon: str, child_box: Gtk.Box) -> None:
        for prop, val in (("margin_top", 16), ("margin_bottom", 24), ("margin_start", 18), ("margin_end", 18)):
            setattr(child_box, prop, val)
        clamp = Adw.Clamp(maximum_size=920)
        clamp.set_child(child_box)
        scroll = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
        scroll.set_child(clamp)
        self._page_scrolls[name] = scroll
        page = self.view_stack.add_titled_with_icon(scroll, name, title, icon)
        page.set_name(name)

    def _add_page(self, name: str, title: str, icon: str, child_box: Gtk.Box) -> None:
        for prop, val in (("margin_top", 14), ("margin_bottom", 14), ("margin_start", 16), ("margin_end", 16)):
            setattr(child_box, prop, val)
        page = self.view_stack.add_titled_with_icon(child_box, name, title, icon)
        page.set_name(name)

    def _toast(self, msg: str, timeout: int = 4) -> None:
        toast = Adw.Toast(title=str(msg), timeout=timeout)
        self.toast_overlay.add_toast(toast)

    def _show_error_dialog(self, heading: str, body: str) -> None:
        dlg = Adw.AlertDialog(heading=heading, body=body)
        dlg.add_response("ok", "OK")
        dlg.present(self)

    def _on_tab_changed(self, stack: Adw.ViewStack, _pspec: Any) -> None:
        if stack.get_visible_child_name() == "logs":
            self.refresh_logs_view()

    def _on_open_guide(self, _btn: Gtk.Button) -> None:
        self.view_stack.set_visible_child_name("settings")
        if hasattr(self, "_guide_rows") and self._guide_rows:
            self._guide_rows[0].set_expanded(True)

    def _rebuild_preserving_scroll(
        self,
        page_name: str,
        rebuild_fn: Callable[[], None],
        after_rebuild: Callable[[], None] | None = None,
    ) -> None:
        """Rebuild a scrollable tab while keeping the vertical scroll offset intact."""
        scroll = self._page_scrolls.get(page_name)
        saved_y = scroll.get_vadjustment().get_value() if scroll else 0.0
        rebuild_fn()
        if after_rebuild:
            after_rebuild()
        if not scroll or saved_y <= 0:
            return

        def _restore() -> bool:
            vadj = scroll.get_vadjustment()
            upper_lim = max(0.0, vadj.get_upper() - vadj.get_page_size())
            vadj.set_value(min(saved_y, upper_lim))
            return GLib.SOURCE_REMOVE

        GLib.idle_add(_restore)
        GLib.timeout_add(35, _restore)

    def _expand_last_editor_row(self, editors: dict[str, Any], key: str) -> None:
        items = editors.get(key) or []
        if items and items[-1].get("row") is not None:
            items[-1]["row"].set_expanded(True)

    def _on_close_request(self, _win: Gtk.Window) -> bool:
        if self._log_auto_timer_id is not None:
            GLib.source_remove(self._log_auto_timer_id)
            self._log_auto_timer_id = None
        return False

    def refresh_all(self, *, reload_cfg: bool = False) -> None:
        if reload_cfg:
            self.cfg = load_config()
            if self.selected_profile not in self.cfg["profiles"]:
                self.selected_profile = next(iter(self.cfg["profiles"].keys()))
        self.status = get_status()
        if hasattr(self, "log_prof_dd"):
            cur_model = self.log_prof_dd.get_model()
            cur_sel = cur_model.get_string(self.log_prof_dd.get_selected()) if cur_model else "ALL"
            new_items = ["ALL", "system", *list(self.cfg["profiles"].keys())]
            self.log_prof_dd.set_model(Gtk.StringList.new(new_items))
            if cur_sel in new_items:
                self.log_prof_dd.set_selected(new_items.index(cur_sel))
        self.rebuild_control_tab()
        self.rebuild_profiles_tab()
        self.rebuild_settings_tab()
        self.refresh_logs_view()

    # ------------------------------------------------------------------
    # Tab 1: Control
    # ------------------------------------------------------------------
    def rebuild_control_tab(self) -> None:
        _clear_box(self.control_box)
        st = self.status
        proxy = st.get("proxy", {})
        prios = st.get("priorities", {})
        lans = st.get("local_lans", [])
        deps_protos = st.get("deps", {}).get("protocols", {})

        # Environment & Proxy Group
        env_grp = Adw.PreferencesGroup(title="System Environment &amp; Safety Guard")
        env_grp.set_description("Auto-detected proxy overlays, dynamic ip rule priorities, and LAN Subnet Guard")

        if proxy.get("active"):
            ov_txt = "; ".join(
                f"{o['name']} ({','.join(o.get('interfaces', [])) or '-'}, table {','.join(o.get('tables', [])) or '-'}, pref {min(o['rule_prefs']) if o.get('rule_prefs') else '-'})"
                for o in proxy.get("overlays", [])
            )
            proxy_sub = f"Detected: {ov_txt} | Active rule prefs: bypass={prios.get('bypass')}, nat={prios.get('nat')}, subnet={prios.get('subnet')}"
        else:
            proxy_sub = f"No proxy TUN active | Rule prefs: bypass={prios.get('bypass')}, nat={prios.get('nat')}, subnet={prios.get('subnet')}"

        proxy_row = Adw.ActionRow(title="Proxy Coexistence Status", subtitle=_esc(proxy_sub))
        proxy_row.add_prefix(Gtk.Image.new_from_icon_name("security-high-symbolic" if proxy.get("active") else "network-wired-symbolic"))
        env_grp.add(proxy_row)

        lan_txt = ", ".join(f"{l['dev']}: {l['cidr']}" for l in lans) if lans else "None detected"
        guard_mode = "Blocking overlaps" if st["routing"].get("subnet_guard_block_overlap", True) else "Warn only"
        lan_row = Adw.ActionRow(
            title="Local LAN Subnets (Subnet Guard)",
            subtitle=_esc(f"{lan_txt} | Guard: {'Enabled (' + guard_mode + ')' if st['routing'].get('subnet_guard_enabled', True) else 'Disabled'}"),
        )
        lan_row.add_prefix(Gtk.Image.new_from_icon_name("network-workgroup-symbolic"))
        env_grp.add(lan_row)

        uplink = st.get("uplink")
        up_txt = f"dev {uplink['dev']} src {uplink['src']}" + (f" via {uplink['via']}" if uplink.get("via") else "") if uplink else "No physical default route found"
        up_row = Adw.ActionRow(title="Physical Uplink Bypass", subtitle=_esc(up_txt))
        up_row.add_prefix(Gtk.Image.new_from_icon_name("network-transmit-receive-symbolic"))
        env_grp.add(up_row)
        self.control_box.append(env_grp)

        # Tunnels Group
        tun_grp = Adw.PreferencesGroup(title="VPN Tunnels")
        hdr_btns = Gtk.Box(spacing=8)
        all_on_btn = Gtk.Button(label="All On")
        all_on_btn.add_css_class("suggested-action")
        all_on_btn.connect("clicked", lambda _b: self._ctl_action(["up", "all"], "All default tunnels activated"))
        all_off_btn = Gtk.Button(label="All Off")
        all_off_btn.add_css_class("destructive-action")
        all_off_btn.connect("clicked", lambda _b: self._ctl_action(["down", "all"], "All tunnels disconnected"))
        hdr_btns.append(all_on_btn)
        hdr_btns.append(all_off_btn)
        tun_grp.set_header_suffix(hdr_btns)

        for name, pst in st.get("profiles", {}).items():
            proto = pst["protocol"]
            title_txt = f"{pst['label']}  [{proto.upper()}]"
            parts = [f"iface: {pst['iface']}", f"server: {pst['server']}"]
            if pst["connected"]:
                parts.append(f"IP: {pst['local_ip']}")
                if pst.get("nat_active") and pst.get("nat_map"):
                    parts.append(f"NAT: {pst['nat_map']['to_cidr']}→{pst['nat_map']['from_cidr']}")
            else:
                parts.append(f"subnets: {', '.join(pst['primary_subnets']) or '-'}")
            if not deps_protos.get(proto, {}).get("installed", True):
                missing_pkgs = " ".join(deps_protos[proto]["apt_packages"])
                parts.append(f"⚠ Missing pkg ({missing_pkgs})")
            if pst.get("subnet_conflicts"):
                c_str = ", ".join(c["vpn_cidr"] for c in pst["subnet_conflicts"])
                parts.append(f"⚠ LAN overlap blocked: {c_str} (use 1:1 NAT)")
            if pst.get("last_error"):
                parts.append(f"Error: {pst['last_error']}")

            row = Adw.ActionRow(title=_esc(title_txt), subtitle=_esc(" | ".join(parts)))
            status_dot = Gtk.Image.new_from_icon_name(
                "emblem-ok-symbolic" if pst["connected"] else ("dialog-warning-symbolic" if pst.get("last_error") else "network-offline-symbolic")
            )
            row.add_prefix(status_dot)

            sw = Gtk.Switch(valign=Gtk.Align.CENTER)
            sw.set_active(bool(pst["connected"]))
            sw.set_sensitive(bool(pst["enabled"]))
            sw.connect("state-set", self._on_tunnel_switch, name)
            row.add_suffix(sw)
            tun_grp.add(row)
        self.control_box.append(tun_grp)

        # Quick Cross-Routes Group
        quick_cross = st.get("quick_cross_routes", [])
        if quick_cross:
            cr_grp = Adw.PreferencesGroup(title="Quick Cross-Routes")
            cr_grp.set_description("Toggle custom cross-routing rules directly without editing profiles")
            for qcr in quick_cross:
                targets = (
                    ", ".join(qcr["subnets"])
                    if qcr["subnets"]
                    else (f"{qcr['target_profile']} primary subnets" if qcr.get("target_profile") else "custom subnets")
                )
                row = Adw.ActionRow(
                    title=_esc(qcr["label"]),
                    subtitle=_esc(f"Target Tunnel (Exit): {qcr['profile_label']} ← {targets} (metric {qcr['metric']})"),
                )
                sw = Gtk.Switch(valign=Gtk.Align.CENTER)
                sw.set_active(bool(qcr["enabled"]))
                sw.connect("state-set", self._on_cross_switch, qcr["profile"], qcr["id"])
                row.add_suffix(sw)
                cr_grp.add(row)
            self.control_box.append(cr_grp)

        # Routing Verification Group
        self.verify_grp = Adw.PreferencesGroup(title="Live Routing Verification")
        vbtn = Gtk.Button(label="Run Verify")
        vbtn.connect("clicked", self._on_verify_clicked)
        self.verify_grp.set_header_suffix(vbtn)
        self._verify_rows: list[Gtk.Widget] = []
        hint_row = Adw.ActionRow(
            title="Inspect kernel forwarding decisions",
            subtitle="Click Run Verify to run live `ip route get` checks for servers, subnets, NAT &amp; proxy isolation",
        )
        self.verify_grp.add(hint_row)
        self._verify_rows.append(hint_row)
        self.control_box.append(self.verify_grp)

    def _on_tunnel_switch(self, sw: Gtk.Switch, state: bool, name: str) -> bool:
        if self._busy_toggle:
            return False
        self._ctl_action(["up" if state else "down", name], f"{name} {'connected' if state else 'disconnected'}")
        return True

    def _on_cross_switch(self, _sw: Gtk.Switch, state: bool, profile: str, cross_id: str) -> bool:
        if self._busy_toggle:
            return False
        self._ctl_action(
            ["set-cross", profile, cross_id, "1" if state else "0"],
            f"Cross-route {cross_id} {'enabled' if state else 'disabled'}",
        )
        return True

    def _ctl_action(self, args: list[str], ok_msg: str) -> None:
        self._busy_toggle = True

        def _done(res: Any) -> None:
            self._busy_toggle = False
            if isinstance(res, Exception):
                self._show_error_dialog("Control Error", str(res))
            elif res.returncode != 0:
                detail = (res.stderr or res.stdout or f"Exit code {res.returncode}").strip()
                self._show_error_dialog("Action Failed", detail)
            else:
                self._toast(ok_msg)
            self.refresh_all(reload_cfg=True)

        _run_privileged_bg([CTL_BIN, *args], on_done=_done)

    def _on_verify_clicked(self, _btn: Gtk.Button) -> None:
        def _worker() -> None:
            out = verify_routing()
            GLib.idle_add(self._render_verify_results, out)

        threading.Thread(target=_worker, daemon=True).start()

    def _render_verify_results(self, out: dict[str, Any]) -> None:
        for w in self._verify_rows:
            self.verify_grp.remove(w)
        self._verify_rows.clear()
        checks = out.get("checks", [])
        if not checks:
            r = Adw.ActionRow(title="No active tunnels to verify", subtitle="Connect at least one tunnel or inspect proxy path")
            self.verify_grp.add(r)
            self._verify_rows.append(r)
            return
        for chk in checks:
            prefix = "PASS" if chk["ok"] else "FAIL"
            row = Adw.ActionRow(
                title=_esc(f"[{prefix}] {chk['label']}"),
                subtitle=_esc(chk.get("output") or chk.get("command") or ""),
            )
            icon = Gtk.Image.new_from_icon_name("emblem-ok-symbolic" if chk["ok"] else "dialog-error-symbolic")
            row.add_prefix(icon)
            self.verify_grp.add(row)
            self._verify_rows.append(row)
        self._toast("Verification passed" if out.get("ok") else "Verification detected issues")

    # ------------------------------------------------------------------
    # Tab 2: Profiles
    # ------------------------------------------------------------------
    def _collect_profile_editor_into_cfg(self) -> None:
        """Persist current profile tab widget state into in-memory self.cfg before switching or saving."""
        ed = self._profile_editors
        if not ed or ed.get("profile_key") not in self.cfg["profiles"]:
            return
        key = ed["profile_key"]
        prof = self.cfg["profiles"][key]
        prof["label"] = ed["label"].get_text().strip() or prof["label"]
        prof["enabled"] = ed["enabled"].get_active()
        prof["default_connect"] = ed["default_connect"].get_active()
        rendered_proto = ed.get("rendered_protocol", prof["protocol"])
        selected_proto = ed["protocol_keys"][ed["protocol"].get_selected()]
        prof["server"] = ed["server"].get_text().strip()
        prof["username"] = ed["username"].get_text().strip()
        prof["unit"] = int(ed["unit"].get_value())
        prof["primary_subnets"] = _split_csv(ed["primary_subnets"].get_text())
        prof["extra_subnets"] = _split_csv(ed["extra_subnets"].get_text())

        sec = self.secret_drafts.setdefault(key, {})
        if prof["username"]:
            sec["username"] = prof["username"]

        if rendered_proto == "l2tp":
            prof["options"] = {
                "ipsec_enabled": ed["l2tp_ipsec"].get_active(),
                "ike": ed["l2tp_ike"].get_text().strip() or DEFAULT_IKE,
                "esp": ed["l2tp_esp"].get_text().strip() or DEFAULT_ESP,
            }
            if ed["l2tp_password"].get_text():
                sec["password"] = ed["l2tp_password"].get_text()
            if ed["l2tp_psk"].get_text():
                sec["psk"] = ed["l2tp_psk"].get_text()
        elif rendered_proto == "wireguard":
            prof["options"] = {
                "endpoint_port": int(ed["wg_port"].get_value()),
                "address_cidr": ed["wg_addr"].get_text().strip(),
                "peer_public_key": ed["wg_pub"].get_text().strip(),
                "persistent_keepalive": int(ed["wg_keepalive"].get_value()),
                "mtu": int(ed["wg_mtu"].get_value()),
            }
            if ed["wg_priv"].get_text():
                sec["wg_private_key"] = ed["wg_priv"].get_text().strip()
            if ed["wg_psk"].get_text():
                sec["wg_preshared_key"] = ed["wg_psk"].get_text().strip()
        elif rendered_proto == "openvpn":
            prof["options"] = {
                "port": int(ed["ovpn_port"].get_value()),
                "proto": ed["ovpn_proto_keys"][ed["ovpn_proto"].get_selected()],
                "use_user_pass": ed["ovpn_user_pass"].get_active(),
                "has_inline_config": bool(sec.get("ovpn_config") or ed["ovpn_text_buf"].get_text(
                    ed["ovpn_text_buf"].get_start_iter(), ed["ovpn_text_buf"].get_end_iter(), True
                ).strip() or prof["options"].get("has_inline_config")),
            }
            if ed["ovpn_password"].get_text():
                sec["password"] = ed["ovpn_password"].get_text()
            ovpn_raw = ed["ovpn_text_buf"].get_text(
                ed["ovpn_text_buf"].get_start_iter(), ed["ovpn_text_buf"].get_end_iter(), True
            ).strip()
            if ovpn_raw:
                parsed = parse_and_sanitize_ovpn(ovpn_raw)
                sec["ovpn_config"] = parsed["sanitized_ovpn"]
                prof["options"]["has_inline_config"] = True
        elif rendered_proto == "pptp":
            prof["options"] = {
                "require_mppe": ed["pptp_mppe"].get_active(),
                "refuse_eap": ed["pptp_refuse_eap"].get_active(),
            }
            if ed["pptp_password"].get_text():
                sec["password"] = ed["pptp_password"].get_text()

        prof["protocol"] = selected_proto
        if selected_proto != rendered_proto:
            prof["options"] = {}

        # Cross-routes
        cross_routes = []
        for cr_ed in ed["cross_rows"]:
            target = cr_ed["target_keys"][cr_ed["target"].get_selected()]
            subnets = _split_csv(cr_ed["subnets"].get_text())
            if target == key or (not target and not subnets):
                continue
            cross_routes.append({
                "id": cr_ed["id"],
                "enabled": cr_ed["enabled"].get_active(),
                "label": cr_ed["label"].get_text().strip() or (f"Route to {target}" if target else f"Custom route ({subnets[0]})"),
                "target_profile": target,
                "subnets": subnets,
                "metric": int(cr_ed["metric"].get_value()),
                "quick_toggle": cr_ed["quick"].get_active(),
            })
        prof["cross_routes"] = cross_routes

        # Custom routes
        custom_routes = []
        for r_ed in ed["custom_route_rows"]:
            cidr = r_ed["cidr"].get_text().strip()
            if not cidr:
                continue
            tbl_txt = r_ed["table"].get_text().strip() or "main"
            custom_routes.append({
                "enabled": r_ed["enabled"].get_active(),
                "cidr": cidr,
                "metric": int(r_ed["metric"].get_value()),
                "table": "main" if tbl_txt.lower() == "main" else int(tbl_txt),
                "via": r_ed["via"].get_text().strip() or None,
            })
        prof["custom_routes"] = custom_routes

        # 1:1 NAT Map
        if ed["nat_enabled"].get_active() or ed["nat_from"].get_text().strip():
            prof["nat_map"] = {
                "enabled": ed["nat_enabled"].get_active(),
                "from_cidr": ed["nat_from"].get_text().strip(),
                "to_cidr": ed["nat_to"].get_text().strip(),
                "fwmark": ed["nat_fwmark"].get_text().strip() or "0x110",
                "table_id": int(ed["nat_table"].get_value()),
                "masquerade": ed["nat_masq"].get_active(),
            }
        else:
            prof["nat_map"] = None

        prof["mangle_rules"] = [self._read_mangle_editor(m_ed, key) for m_ed in ed["mangle_rows"]]

    def _read_mangle_editor(self, m_ed: dict[str, Any], default_profile: str) -> dict[str, Any]:
        return {
            "id": m_ed["id"],
            "enabled": m_ed["enabled"].get_active(),
            "profile": default_profile,
            "action": m_ed["action_keys"][m_ed["action"].get_selected()],
            "chain": m_ed["chain_keys"][m_ed["chain"].get_selected()],
            "protocol": m_ed["proto_keys"][m_ed["proto"].get_selected()],
            "src_cidr": m_ed["src_cidr"].get_text().strip(),
            "dst_cidr": m_ed["dst_cidr"].get_text().strip(),
            "dport": m_ed["dport"].get_text().strip(),
            "value": m_ed["value"].get_text().strip(),
            "route_table_id": int(m_ed["route_table_id"].get_value()) or None,
            "route_cidr": m_ed["route_cidr"].get_text().strip(),
            "comment": m_ed["comment"].get_text().strip(),
        }

    def _build_mangle_editor_row(
        self,
        rule: dict[str, Any],
        on_remove: Callable[[], None],
    ) -> tuple[Adw.ExpanderRow, dict[str, Any]]:
        act = rule.get("action", "MARK")
        sub = f"{rule.get('chain', 'OUTPUT')} | {rule.get('protocol', 'all')} | value={rule.get('value', '')}"
        exp = Adw.ExpanderRow(title=_esc(f"[{act}] {rule.get('comment') or rule.get('id', 'rule')}"), subtitle=_esc(sub))
        en = _switch_row("Rule Enabled", "", rule.get("enabled", True), help_key="mr_enabled")
        exp.add_row(en)

        actions = sorted(MANGLE_ACTIONS | NAT_ACTIONS)
        act_row, act_keys = _combo_row("Action", "", [(a, a) for a in actions], act, help_key="mr_action")
        exp.add_row(act_row)

        chains = sorted(MANGLE_CHAINS)
        chain_row, chain_keys = _combo_row("Chain", "", [(c, c) for c in chains], rule.get("chain", "OUTPUT"), help_key="mr_chain")
        exp.add_row(chain_row)

        protos = sorted(L4_PROTOCOLS)
        proto_row, proto_keys = _combo_row("L4 Protocol", "", [(p, p) for p in protos], rule.get("protocol", "all"), help_key="mr_protocol")
        exp.add_row(proto_row)

        src_row = _entry_row("Source CIDR (optional)", rule.get("src_cidr", ""), help_key="mr_src_cidr")
        dst_row = _entry_row("Destination CIDR (optional)", rule.get("dst_cidr", ""), help_key="mr_dst_cidr")
        dport_row = _entry_row("Dest Ports (tcp/udp, e.g. 443 or 8000:8100)", rule.get("dport", ""), help_key="mr_dport")
        val_row = _entry_row("Target Value (fwmark/CIDR/IP/MSS/TTL/DSCP)", rule.get("value", ""), help_key="mr_value")
        rt_row = _spin_row("Policy Route Table ID (0=none, for MARK)", "", int(rule.get("route_table_id") or 0), 0, 60000, help_key="mr_route_table_id")
        rcidr_row = _entry_row("Policy Route CIDR (optional, with MARK table)", rule.get("route_cidr", ""), help_key="mr_route_cidr")
        cmt_row = _entry_row("Comment", rule.get("comment", ""), help_key="mr_comment")
        for r in (src_row, dst_row, dport_row, val_row, rt_row, rcidr_row, cmt_row):
            exp.add_row(r)

        del_row = Adw.ActionRow(title="Delete Rule")
        del_btn = Gtk.Button(label="Remove", valign=Gtk.Align.CENTER)
        del_btn.add_css_class("destructive-action")
        del_btn.connect("clicked", lambda _b: on_remove())
        del_row.add_suffix(del_btn)
        exp.add_row(del_row)

        ed = {
            "id": rule.get("id", "rule-1"),
            "row": exp,
            "enabled": en,
            "action": act_row,
            "action_keys": act_keys,
            "chain": chain_row,
            "chain_keys": chain_keys,
            "proto": proto_row,
            "proto_keys": proto_keys,
            "src_cidr": src_row,
            "dst_cidr": dst_row,
            "dport": dport_row,
            "value": val_row,
            "route_table_id": rt_row,
            "route_cidr": rcidr_row,
            "comment": cmt_row,
        }
        return exp, ed

    def rebuild_profiles_tab(self) -> None:
        _clear_box(self.profiles_box)
        self._profile_editors = {}

        profiles = self.cfg["profiles"]
        if self.selected_profile not in profiles:
            self.selected_profile = next(iter(profiles.keys()))

        # Profile Pill Selector (Strictly VPN profiles only — NO Global/Proxy entry here)
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        pills_scroll = Gtk.ScrolledWindow(hexpand=True)
        pills_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.NEVER)
        pills_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        for pkey, pdata in profiles.items():
            btn = Gtk.Button(label=f"{pdata['label']} ({pdata['protocol'].upper()})")
            if pkey == self.selected_profile:
                btn.add_css_class("suggested-action")
            else:
                btn.add_css_class("pill")
            btn.connect("clicked", self._on_select_profile, pkey)
            pills_box.append(btn)
        pills_scroll.set_child(pills_box)
        bar.append(pills_scroll)

        add_btn = Gtk.Button(label="+ Add Profile")
        add_btn.connect("clicked", self._on_add_profile_dialog)
        del_btn = Gtk.Button(label="Delete")
        del_btn.add_css_class("destructive-action")
        del_btn.set_sensitive(len(profiles) > 1)
        del_btn.connect("clicked", self._on_delete_profile)
        top_save_btn = Gtk.Button(label="Save & Apply")
        top_save_btn.add_css_class("suggested-action")
        top_save_btn.connect("clicked", lambda _b: self._on_save_and_apply())
        bar.append(add_btn)
        bar.append(del_btn)
        bar.append(top_save_btn)
        self.profiles_box.append(bar)

        pkey = self.selected_profile
        prof = profiles[pkey]
        proto = prof["protocol"]
        opts = prof.get("options", {})
        deps_protos = self.status.get("deps", {}).get("protocols", {})
        dep_info = deps_protos.get(proto, {"installed": True})

        # Missing dependency banner for this protocol
        if not dep_info.get("installed", True):
            banner = Adw.Banner(
                title=f"Missing packages for {proto.upper()}: {', '.join(dep_info.get('apt_packages', []))}",
                button_label=f"Install {proto.upper()} Package",
                revealed=True,
            )
            banner.connect("button-clicked", lambda _b, p=proto: self._install_deps_action(p))
            self.profiles_box.append(banner)

        # Basic & Protocol Group
        base_grp = Adw.PreferencesGroup(title=_esc(f"Profile: {pkey} ({proto.upper()})"))
        base_grp.set_description("Protocol, endpoint, credentials, and network interface unit")

        lbl_row = _entry_row("Display Label", prof["label"], help_key="prof_label")
        en_row = _switch_row("Profile Enabled", "", prof.get("enabled", True), help_key="prof_enabled")
        def_row = _switch_row("Connect with All On", "Include in bulk connect / autostart defaults", prof.get("default_connect", True), help_key="prof_default_connect")
        proto_row, proto_keys = _combo_row(
            "VPN Protocol",
            "Changing protocol refreshes protocol options below",
            [(p, p.upper()) for p in PROTOCOLS_SUPPORTED],
            proto,
            help_key="prof_protocol",
        )
        proto_row.connect("notify::selected", self._on_protocol_combo_changed)

        srv_row = _entry_row("Server Host / IPv4", prof["server"], help_key="prof_server")
        user_row = _entry_row("Username (leave empty if cert/key auth)", prof.get("username", ""), help_key="prof_username")
        unit_row = _spin_row("Interface Unit Number", f"Assigned interface will be {proto} / ppp/wg/ovpn{prof['unit']}", int(prof["unit"]), 0, 999, help_key="prof_unit")

        for r in (lbl_row, en_row, def_row, proto_row, srv_row, user_row, unit_row):
            base_grp.add(r)

        if proto in ("wireguard", "openvpn"):
            imp_row = Adw.ActionRow(
                title=_esc(f"Import {'WireGuard .conf' if proto == 'wireguard' else 'OpenVPN .ovpn'}"),
                subtitle="Automatically strips default-gateway hijack directives on import",
            )
            _attach_help(imp_row, "prof_import")
            imp_btn = Gtk.Button(label="Browse File...", valign=Gtk.Align.CENTER)
            imp_btn.connect("clicked", lambda _b, p=proto: self._on_import_profile_file(p))
            imp_row.add_suffix(imp_btn)
            base_grp.add(imp_row)

        self.profiles_box.append(base_grp)

        # Protocol-specific Group
        cred_hint = "Configured (leave blank to keep)" if prof.get("credentials_configured") else "Not yet saved"
        pgrp = Adw.PreferencesGroup(title=_esc(f"{proto.upper()} Settings & Secrets"))
        pgrp.set_description(_esc(f"Credential status: {cred_hint}"))
        ed: dict[str, Any] = {
            "profile_key": pkey,
            "rendered_protocol": proto,
            "label": lbl_row,
            "enabled": en_row,
            "default_connect": def_row,
            "protocol": proto_row,
            "protocol_keys": proto_keys,
            "server": srv_row,
            "username": user_row,
            "unit": unit_row,
        }

        draft = self.secret_drafts.get(pkey, {})
        if proto == "l2tp":
            ed["l2tp_password"] = _entry_row("PPP Password", draft.get("password", ""), password=True, help_key="l2tp_password")
            ed["l2tp_ipsec"] = _switch_row("Enable IPsec PSK", "Disable for plain L2TP without IPsec", opts.get("ipsec_enabled", True), help_key="l2tp_ipsec")
            ed["l2tp_psk"] = _entry_row("IPsec Pre-Shared Key (PSK)", draft.get("psk", ""), password=True, help_key="l2tp_psk")
            ed["l2tp_ike"] = _entry_row("IKE Algorithms", opts.get("ike", DEFAULT_IKE), help_key="l2tp_ike")
            ed["l2tp_esp"] = _entry_row("ESP Algorithms", opts.get("esp", DEFAULT_ESP), help_key="l2tp_esp")
            for r in (ed["l2tp_password"], ed["l2tp_ipsec"], ed["l2tp_psk"], ed["l2tp_ike"], ed["l2tp_esp"]):
                pgrp.add(r)
        elif proto == "wireguard":
            ed["wg_priv"] = _entry_row("Client PrivateKey", draft.get("wg_private_key", ""), password=True, help_key="wg_priv")
            ed["wg_psk"] = _entry_row("PresharedKey (optional)", draft.get("wg_preshared_key", ""), password=True, help_key="wg_psk")
            ed["wg_pub"] = _entry_row("Peer PublicKey", opts.get("peer_public_key", ""), help_key="wg_pub")
            ed["wg_port"] = _spin_row("Endpoint UDP Port", "", int(opts.get("endpoint_port", 51820)), 1, 65535, help_key="wg_port")
            ed["wg_addr"] = _entry_row("Local Tunnel Address CIDR (e.g. 10.66.66.2/32)", opts.get("address_cidr", ""), help_key="wg_addr")
            ed["wg_keepalive"] = _spin_row("PersistentKeepalive (sec)", "0 disables", int(opts.get("persistent_keepalive", 25)), 0, 3600, help_key="wg_keepalive")
            ed["wg_mtu"] = _spin_row("WireGuard MTU", "", int(opts.get("mtu", 1420)), 576, 1500, help_key="wg_mtu")
            for r in (ed["wg_priv"], ed["wg_psk"], ed["wg_pub"], ed["wg_port"], ed["wg_addr"], ed["wg_keepalive"], ed["wg_mtu"]):
                pgrp.add(r)
        elif proto == "openvpn":
            ed["ovpn_port"] = _spin_row("Remote Port", "", int(opts.get("port", 1194)), 1, 65535, help_key="ovpn_port")
            ed["ovpn_proto"], ed["ovpn_proto_keys"] = _combo_row(
                "Transport", "", [("udp", "UDP"), ("tcp", "TCP"), ("tcp-client", "TCP-Client")], opts.get("proto", "udp"), help_key="ovpn_proto"
            )
            ed["ovpn_user_pass"] = _switch_row("Require Username/Password", "", opts.get("use_user_pass", True), help_key="ovpn_user_pass")
            ed["ovpn_password"] = _entry_row("OpenVPN Password", draft.get("password", ""), password=True, help_key="ovpn_password")
            pgrp.add(ed["ovpn_port"])
            pgrp.add(ed["ovpn_proto"])
            pgrp.add(ed["ovpn_user_pass"])
            pgrp.add(ed["ovpn_password"])

            ovpn_exp = Adw.ExpanderRow(
                title="Inline .ovpn Content",
                subtitle="Paste .ovpn here or use Import above (leave empty to keep existing)",
            )
            _attach_help(ovpn_exp, "ovpn_inline")
            tv = Gtk.TextView(monospace=True, wrap_mode=Gtk.WrapMode.NONE)
            buf = tv.get_buffer()
            if draft.get("ovpn_config"):
                buf.set_text(draft["ovpn_config"])
            sc = Gtk.ScrolledWindow(min_content_height=160)
            sc.set_child(tv)
            ovpn_exp.add_row(sc)
            ed["ovpn_text_buf"] = buf
            pgrp.add(ovpn_exp)
        elif proto == "pptp":
            ed["pptp_password"] = _entry_row("PPTP Password", draft.get("password", ""), password=True, help_key="pptp_password")
            ed["pptp_mppe"] = _switch_row("Require MPPE-128 Encryption", "", opts.get("require_mppe", True), help_key="pptp_mppe")
            ed["pptp_refuse_eap"] = _switch_row("Refuse EAP (MSCHAPv2 focus)", "", opts.get("refuse_eap", True), help_key="pptp_refuse_eap")
            for r in (ed["pptp_password"], ed["pptp_mppe"], ed["pptp_refuse_eap"]):
                pgrp.add(r)

        self.profiles_box.append(pgrp)

        # Subnets Group
        sub_grp = Adw.PreferencesGroup(title="Tunnel Subnets")
        ed["primary_subnets"] = _entry_row("Primary Subnets (comma-separated CIDRs)", ", ".join(prof.get("primary_subnets", [])), help_key="primary_subnets")
        ed["extra_subnets"] = _entry_row("Extra Subnets (comma-separated CIDRs)", ", ".join(prof.get("extra_subnets", [])), help_key="extra_subnets")
        sub_grp.add(ed["primary_subnets"])
        sub_grp.add(ed["extra_subnets"])
        self.profiles_box.append(sub_grp)

        # Customizable Cross-Routes Group
        cr_grp = Adw.PreferencesGroup(title="Customizable Cross-Routes (Profile-Scoped)")
        cr_grp.set_description("Route other tunnels' traffic or custom subnets through this tunnel on demand")
        add_cr_btn = Gtk.Button(label="+ Add Cross-Route")
        add_cr_btn.connect("clicked", self._on_add_cross_route)
        cr_grp.set_header_suffix(add_cr_btn)

        other_profiles = [(k, f"{v['label']} ({k})") for k, v in profiles.items() if k != pkey]
        peer_choices = [("", "(Custom Subnets Only)"), *other_profiles]
        ed["cross_rows"] = []
        if not prof.get("cross_routes"):
            cr_grp.add(Adw.ActionRow(title="No cross-routes configured", subtitle="Click + Add Cross-Route to forward another profile or custom subnets through this tunnel"))
        for idx, cr in enumerate(prof.get("cross_routes", [])):
            src_desc = cr.get("target_profile") or (", ".join(cr.get("subnets", [])) or "Custom Subnets")
            cr_exp = Adw.ExpanderRow(
                title=_esc(cr.get("label") or src_desc),
                subtitle=_esc(f"Exit via {prof['label']} ← {src_desc} | Metric: {cr['metric']} | {'Quick Toggle' if cr.get('quick_toggle', True) else 'Hidden'}"),
            )
            cr_exit_row = Adw.ActionRow(
                title="Target Tunnel (Exit / Current Profile)",
                subtitle=_esc(f"{prof['label']} ({pkey})"),
            )
            cr_en = _switch_row("Cross-Route Active", "", cr.get("enabled", False), help_key="cr_enabled")
            cr_q = _switch_row("Show in Quick Toggles & Tray", "", cr.get("quick_toggle", True), help_key="cr_quick")
            cr_lbl = _entry_row("Label", cr.get("label", ""), help_key="cr_label")
            cr_tgt, cr_tgt_keys = _combo_row(
                "Source Profile to Route (optional)", "", peer_choices, cr.get("target_profile", ""), help_key="cr_target"
            )
            cr_subs = _entry_row("Custom Subnets (or override)", ", ".join(cr.get("subnets", [])), help_key="cr_subnets")
            cr_met = _spin_row("Metric", "", int(cr.get("metric", 200)), 1, 65535, help_key="cr_metric")
            del_cr_row = Adw.ActionRow(title="Remove Cross-Route")
            del_cr_btn = Gtk.Button(label="Remove", valign=Gtk.Align.CENTER)
            del_cr_btn.add_css_class("destructive-action")
            del_cr_btn.connect("clicked", lambda _b, i=idx: self._on_remove_cross_route(i))
            del_cr_row.add_suffix(del_cr_btn)
            for row in (cr_exit_row, cr_en, cr_q, cr_lbl, cr_tgt, cr_subs, cr_met, del_cr_row):
                cr_exp.add_row(row)
            cr_grp.add(cr_exp)
            ed["cross_rows"].append({
                "id": cr["id"],
                "row": cr_exp,
                "enabled": cr_en,
                "quick": cr_q,
                "label": cr_lbl,
                "target": cr_tgt,
                "target_keys": cr_tgt_keys,
                "subnets": cr_subs,
                "metric": cr_met,
            })
        self.profiles_box.append(cr_grp)

        # Custom Routes Group
        route_grp = Adw.PreferencesGroup(title="Custom Kernel Routes")
        add_rt_btn = Gtk.Button(label="+ Add Route")
        add_rt_btn.connect("clicked", self._on_add_custom_route)
        route_grp.set_header_suffix(add_rt_btn)
        ed["custom_route_rows"] = []
        for idx, cr in enumerate(prof.get("custom_routes", [])):
            rt_exp = Adw.ExpanderRow(
                title=_esc(cr.get("cidr", "")),
                subtitle=_esc(f"metric={cr.get('metric', 100)} table={cr.get('table', 'main')} via={cr.get('via') or '-'}"),
            )
            rt_en = _switch_row("Enabled", "", cr.get("enabled", True), help_key="rt_enabled")
            rt_cidr = _entry_row("CIDR", cr.get("cidr", ""), help_key="rt_cidr")
            rt_met = _spin_row("Metric", "", int(cr.get("metric", 100)), 1, 65535, help_key="rt_metric")
            rt_tbl = _entry_row("Routing Table (main or number)", str(cr.get("table", "main")), help_key="rt_table")
            rt_via = _entry_row("Next Hop IP (optional)", str(cr.get("via") or ""), help_key="rt_via")
            rm_rt_row = Adw.ActionRow(title="Remove Route")
            rm_rt_btn = Gtk.Button(label="Remove", valign=Gtk.Align.CENTER)
            rm_rt_btn.add_css_class("destructive-action")
            rm_rt_btn.connect("clicked", lambda _b, i=idx: self._on_remove_custom_route(i))
            rm_rt_row.add_suffix(rm_rt_btn)
            for r in (rt_en, rt_cidr, rt_met, rt_tbl, rt_via, rm_rt_row):
                rt_exp.add_row(r)
            route_grp.add(rt_exp)
            ed["custom_route_rows"].append({
                "row": rt_exp,
                "enabled": rt_en, "cidr": rt_cidr, "metric": rt_met, "table": rt_tbl, "via": rt_via
            })
        self.profiles_box.append(route_grp)

        # 1:1 NAT Map Group
        nat_map = prof.get("nat_map") or {}
        nat_grp = Adw.PreferencesGroup(title="1:1 NAT Map (Overlapping Subnet Safe Isolation)")
        nat_grp.set_description("Reach remote overlapping subnets via a distinct local alias CIDR without hijacking local LAN")
        ed["nat_enabled"] = _switch_row("Enable 1:1 NAT Map", "", bool(prof.get("nat_map") and nat_map.get("enabled", True)), help_key="nat_enabled")
        ed["nat_from"] = _entry_row("Remote Tunnel CIDR (from_cidr)", nat_map.get("from_cidr", ""), help_key="nat_from")
        ed["nat_to"] = _entry_row("Local Alias CIDR (to_cidr)", nat_map.get("to_cidr", ""), help_key="nat_to")
        ed["nat_fwmark"] = _entry_row("Fwmark (hex, e.g. 0x110)", nat_map.get("fwmark", "0x110"), help_key="nat_fwmark")
        ed["nat_table"] = _spin_row("Dedicated Routing Table ID", "", int(nat_map.get("table_id", 1100 + int(prof["unit"]))), 1, 60000, help_key="nat_table")
        ed["nat_masq"] = _switch_row("Masquerade SNAT on Tunnel Egress", "", nat_map.get("masquerade", True), help_key="nat_masq")
        for r in (ed["nat_enabled"], ed["nat_from"], ed["nat_to"], ed["nat_fwmark"], ed["nat_table"], ed["nat_masq"]):
            nat_grp.add(r)
        self.profiles_box.append(nat_grp)

        # Per-profile Mangle/NAT rules
        mg_grp = Adw.PreferencesGroup(title="Per-Profile Mangle &amp; Custom Netfilter Rules")
        add_mg_btn = Gtk.Button(label="+ Add Rule")
        add_mg_btn.connect("clicked", lambda _b: self._on_add_mangle_rule(profile_scoped=True))
        mg_grp.set_header_suffix(add_mg_btn)
        ed["mangle_rows"] = []
        for idx, mr in enumerate(prof.get("mangle_rules", [])):
            exp, m_ed = self._build_mangle_editor_row(mr, lambda i=idx: self._on_remove_mangle_rule(i, profile_scoped=True))
            mg_grp.add(exp)
            ed["mangle_rows"].append(m_ed)
        self.profiles_box.append(mg_grp)

        # Footer Save Bar
        foot = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10, halign=Gtk.Align.END)
        reload_btn = Gtk.Button(label="Discard / Reload")
        reload_btn.connect("clicked", lambda _b: self.refresh_all(reload_cfg=True))
        save_btn = Gtk.Button(label="Save & Apply All Configuration")
        save_btn.add_css_class("suggested-action")
        save_btn.connect("clicked", lambda _b: self._on_save_and_apply())
        foot.append(reload_btn)
        foot.append(save_btn)
        self.profiles_box.append(foot)

        self._profile_editors = ed

    def _on_select_profile(self, _btn: Gtk.Button, pkey: str) -> None:
        self._collect_profile_editor_into_cfg()
        self.selected_profile = pkey
        self.rebuild_profiles_tab()

    def _on_protocol_combo_changed(self, row: Adw.ComboRow, _pspec: Any) -> None:
        ed = self._profile_editors
        if not ed:
            return
        new_proto = ed["protocol_keys"][row.get_selected()]
        cur = ed.get("rendered_protocol", self.cfg["profiles"][ed["profile_key"]]["protocol"])
        if new_proto != cur:
            self._collect_profile_editor_into_cfg()
            self.rebuild_profiles_tab()

    def _on_add_profile_dialog(self, _btn: Gtk.Button) -> None:
        dlg = Adw.AlertDialog(heading="New VPN Profile", body="Enter a lowercase slug ID (letters, digits, hyphen/underscore).")
        entry = Gtk.Entry(placeholder_text="e.g. cloud-prod")
        dlg.set_extra_child(entry)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("create", "Create")
        dlg.set_response_appearance("create", Adw.ResponseAppearance.SUGGESTED)

        def _resp(_d: Adw.AlertDialog, resp_id: str) -> None:
            if resp_id != "create":
                return
            slug = entry.get_text().strip().lower()
            if not PROFILE_NAME_RE.match(slug) or slug in self.cfg["profiles"] or slug == "global":
                self._show_error_dialog("Invalid Name", f"Profile ID '{slug}' is invalid or already exists.")
                return
            used_units = {int(p["unit"]) for p in self.cfg["profiles"].values()}
            next_unit = 10
            while next_unit in used_units:
                next_unit += 1
            self._collect_profile_editor_into_cfg()
            self.cfg["profiles"][slug] = {
                "label": slug.replace("-", " ").title(),
                "protocol": "l2tp",
                "enabled": True,
                "default_connect": False,
                "server": "198.51.100.1",
                "username": "",
                "unit": next_unit,
                "primary_subnets": [],
                "extra_subnets": [],
                "cross_routes": [],
                "custom_routes": [],
                "nat_map": None,
                "mangle_rules": [],
                "options": {"ipsec_enabled": True, "ike": DEFAULT_IKE, "esp": DEFAULT_ESP},
                "credentials_configured": False,
            }
            self.selected_profile = slug
            self.rebuild_profiles_tab()

        dlg.connect("response", _resp)
        dlg.present(self)

    def _on_delete_profile(self, _btn: Gtk.Button) -> None:
        if len(self.cfg["profiles"]) <= 1:
            return
        pkey = self.selected_profile
        self.cfg["profiles"].pop(pkey, None)
        for p in self.cfg["profiles"].values():
            p["cross_routes"] = [cr for cr in p.get("cross_routes", []) if cr.get("target_profile") != pkey]
        self.selected_profile = next(iter(self.cfg["profiles"].keys()))
        self.rebuild_profiles_tab()

    def _on_import_profile_file(self, proto: str) -> None:
        dlg = Gtk.FileDialog(title=f"Select {proto.upper()} configuration file")

        def _opened(fd: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
            try:
                gfile = fd.open_finish(res)
            except Exception:
                return
            path = gfile.get_path()
            if not path:
                return
            try:
                raw = Path(path).read_text(encoding="utf-8", errors="replace")
                self._collect_profile_editor_into_cfg()
                pkey = self.selected_profile
                prof = self.cfg["profiles"][pkey]
                sec = self.secret_drafts.setdefault(pkey, {})
                if proto == "wireguard":
                    parsed = parse_wg_conf(raw)
                    if parsed["server"]:
                        prof["server"] = parsed["server"]
                    if parsed["primary_subnets"]:
                        prof["primary_subnets"] = parsed["primary_subnets"]
                    prof["options"].update(parsed["options"])
                    sec.update({k: v for k, v in parsed["secrets"].items() if v})
                else:
                    parsed = parse_and_sanitize_ovpn(raw)
                    if parsed["server"]:
                        prof["server"] = parsed["server"]
                    prof["options"].update(parsed["options"])
                    sec["ovpn_config"] = parsed["sanitized_ovpn"]
                self.rebuild_profiles_tab()
                self._toast(f"Imported {Path(path).name} safely")
            except Exception as exc:
                self._show_error_dialog("Import Failed", str(exc))

        dlg.open(self, None, _opened)

    def _on_add_cross_route(self, _btn: Any) -> None:
        self._collect_profile_editor_into_cfg()
        pkey = self.selected_profile
        profiles = self.cfg["profiles"]
        prof = profiles[pkey]
        other_profiles = [(k, f"{v['label']} ({k})") for k, v in profiles.items() if k != pkey]
        peer_choices = [("", "(Custom Subnets Only)"), *other_profiles]

        dlg = Adw.AlertDialog(
            heading="Add Cross-Route",
            body=f"Exit Tunnel (Target): {prof['label']} ({pkey}). Choose what traffic this tunnel should carry.",
        )
        form = Adw.PreferencesGroup()
        form.set_size_request(460, -1)

        exit_row = Adw.ActionRow(
            title="Target Tunnel (Current Profile)",
            subtitle=_esc(f"{prof['label']} ({pkey}) carries traffic for the source/subnets below"),
        )
        tgt_row, tgt_keys = _combo_row(
            "Route Subnets From Profile (optional)",
            "Pick another profile or keep Custom Subnets Only",
            peer_choices,
            other_profiles[0][0] if other_profiles else "",
            help_key="cr_target",
        )
        lbl_row = _entry_row("Label (required)", "", help_key="cr_label")
        subs_row = _entry_row("Custom Subnets (required if no profile selected)", "", help_key="cr_subnets")
        met_row = _spin_row("Metric", "", int(self.cfg["routing"]["cross_metric"]), 1, 65535, help_key="cr_metric")
        en_row = _switch_row("Activate Cross-Route", "", True, help_key="cr_enabled")
        quick_row = _switch_row("Show in Quick Toggles & Tray", "", True, help_key="cr_quick")
        for r in (exit_row, tgt_row, lbl_row, subs_row, met_row, en_row, quick_row):
            form.add(r)

        dlg.set_extra_child(form)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("add", "Add Cross-Route")
        dlg.set_response_appearance("add", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_response_enabled("add", False)

        def _sync_add_sensitive(*_args: Any) -> None:
            has_lbl = bool(lbl_row.get_text().strip())
            has_src = bool(tgt_keys[tgt_row.get_selected()]) or bool(_split_csv(subs_row.get_text()))
            dlg.set_response_enabled("add", has_lbl and has_src)

        lbl_row.connect("notify::text", _sync_add_sensitive)
        subs_row.connect("notify::text", _sync_add_sensitive)
        tgt_row.connect("notify::selected", _sync_add_sensitive)

        def _commit() -> bool:
            label_txt = lbl_row.get_text().strip()
            target = tgt_keys[tgt_row.get_selected()]
            custom_subs = _split_csv(subs_row.get_text())
            if not label_txt or (not target and not custom_subs):
                self._show_error_dialog("Missing Fields", "Enter a label and pick a source profile or custom subnet(s).")
                return False
            cur_prof = self.cfg["profiles"][pkey]
            existing_ids = {c["id"] for c in cur_prof.get("cross_routes", [])}
            idx = len(existing_ids) + 1
            base_slug = (target or "custom")[:16]
            rid = f"x-{base_slug}-{idx}"
            while rid in existing_ids:
                idx += 1
                rid = f"x-{base_slug}-{idx}"
            cur_prof.setdefault("cross_routes", []).append({
                "id": rid,
                "enabled": en_row.get_active(),
                "label": label_txt,
                "target_profile": target,
                "subnets": custom_subs,
                "metric": int(met_row.get_value()),
                "quick_toggle": quick_row.get_active(),
            })
            self._rebuild_preserving_scroll(
                "profiles",
                self.rebuild_profiles_tab,
                lambda: self._expand_last_editor_row(self._profile_editors, "cross_rows"),
            )
            return True

        dlg._test_commit = _commit  # Exposed cleanly for automated dialog verification
        dlg._test_fields = {
            "exit_row": exit_row,
            "label": lbl_row,
            "target": tgt_row,
            "target_keys": tgt_keys,
            "subnets": subs_row,
            "metric": met_row,
            "enabled": en_row,
            "quick": quick_row,
            "current_profile": pkey,
        }
        self._last_dialog = dlg

        def _resp(_d: Adw.AlertDialog, resp_id: str) -> None:
            if resp_id == "add" and _commit():
                self._on_save_and_apply()

        dlg._test_response = _resp
        dlg.connect("response", _resp)
        dlg.present(self)
        GLib.idle_add(lambda: lbl_row.grab_focus() and False)

    def _on_remove_cross_route(self, idx: int) -> None:
        self._collect_profile_editor_into_cfg()
        crs = self.cfg["profiles"][self.selected_profile].get("cross_routes", [])
        if 0 <= idx < len(crs):
            crs.pop(idx)
        self._rebuild_preserving_scroll("profiles", self.rebuild_profiles_tab)

    def _on_add_custom_route(self, _btn: Gtk.Button) -> None:
        self._collect_profile_editor_into_cfg()
        self.cfg["profiles"][self.selected_profile].setdefault("custom_routes", []).append({
            "enabled": True, "cidr": "10.99.0.0/24", "metric": 100, "table": "main", "via": None
        })
        self._rebuild_preserving_scroll(
            "profiles",
            self.rebuild_profiles_tab,
            lambda: self._expand_last_editor_row(self._profile_editors, "custom_route_rows"),
        )

    def _on_remove_custom_route(self, idx: int) -> None:
        self._collect_profile_editor_into_cfg()
        crs = self.cfg["profiles"][self.selected_profile].get("custom_routes", [])
        if 0 <= idx < len(crs):
            crs.pop(idx)
        self._rebuild_preserving_scroll("profiles", self.rebuild_profiles_tab)

    def _on_add_mangle_rule(self, *, profile_scoped: bool) -> None:
        self._collect_profile_editor_into_cfg()
        self._collect_settings_editor_into_cfg()
        new_rule = {
            "id": "rule-new",
            "enabled": True,
            "profile": self.selected_profile if profile_scoped else "global",
            "table": "mangle",
            "chain": "OUTPUT",
            "protocol": "all",
            "src_cidr": "",
            "dst_cidr": "",
            "dport": "",
            "action": "MARK",
            "value": "0x120",
            "route_table_id": None,
            "route_cidr": "",
            "comment": "Custom rule",
        }
        if profile_scoped:
            self.cfg["profiles"][self.selected_profile].setdefault("mangle_rules", []).append(new_rule)
            self._rebuild_preserving_scroll(
                "profiles",
                self.rebuild_profiles_tab,
                lambda: self._expand_last_editor_row(self._profile_editors, "mangle_rows"),
            )
        else:
            self.cfg.setdefault("mangle_rules", []).append(new_rule)
            self._rebuild_preserving_scroll(
                "settings",
                self.rebuild_settings_tab,
                lambda: self._expand_last_editor_row(self._settings_editors, "global_mangle_rows"),
            )

    def _on_remove_mangle_rule(self, idx: int, *, profile_scoped: bool) -> None:
        if profile_scoped:
            self._collect_profile_editor_into_cfg()
            lst = self.cfg["profiles"][self.selected_profile].get("mangle_rules", [])
            if 0 <= idx < len(lst):
                lst.pop(idx)
            self._rebuild_preserving_scroll("profiles", self.rebuild_profiles_tab)
        else:
            self._collect_settings_editor_into_cfg()
            lst = self.cfg.get("mangle_rules", [])
            if 0 <= idx < len(lst):
                lst.pop(idx)
            self._rebuild_preserving_scroll("settings", self.rebuild_settings_tab)

    # ------------------------------------------------------------------
    # Tab 3: Logs
    # ------------------------------------------------------------------
    def _build_logs_tab(self) -> None:
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)

        self.log_level_dd = Gtk.DropDown.new_from_strings(["ALL", "CMD", "INFO", "WARN", "ERROR"])
        self.log_cat_dd = Gtk.DropDown.new_from_strings([c.upper() for c in LOG_CATEGORIES])
        prof_items = ["ALL", "system", *list(self.cfg["profiles"].keys())]
        self.log_prof_dd = Gtk.DropDown.new_from_strings(prof_items)
        self.log_search = Gtk.SearchEntry(placeholder_text="Filter commands, IPs, errors...", hexpand=True)
        self.log_auto_sw = Gtk.CheckButton(label="Auto (3s)")

        refresh_btn = Gtk.Button(label="Refresh")
        refresh_btn.connect("clicked", lambda _b: self.refresh_logs_view())
        copy_btn = Gtk.Button(label="Copy")
        copy_btn.connect("clicked", self._on_copy_logs)

        for dd in (self.log_level_dd, self.log_cat_dd, self.log_prof_dd):
            dd.connect("notify::selected", lambda *_a: self.refresh_logs_view())
        self.log_search.connect("search-changed", lambda _e: self.refresh_logs_view())
        self.log_auto_sw.connect("toggled", self._on_log_auto_toggled)

        for w in (self.log_level_dd, self.log_cat_dd, self.log_prof_dd, self.log_search, self.log_auto_sw, refresh_btn, copy_btn):
            bar.append(w)
        self.logs_box.append(bar)

        self.log_tv = Gtk.TextView(editable=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.log_buf = self.log_tv.get_buffer()
        scroll = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
        scroll.set_child(self.log_tv)
        self.logs_box.append(scroll)

    def _on_log_auto_toggled(self, btn: Gtk.CheckButton) -> None:
        if btn.get_active() and self._log_auto_timer_id is None:
            self._log_auto_timer_id = GLib.timeout_add_seconds(3, self._auto_log_tick)
        elif not btn.get_active() and self._log_auto_timer_id is not None:
            GLib.source_remove(self._log_auto_timer_id)
            self._log_auto_timer_id = None

    def _auto_log_tick(self) -> bool:
        if self.view_stack.get_visible_child_name() == "logs":
            self.refresh_logs_view()
        return self.log_auto_sw.get_active()

    def refresh_logs_view(self) -> None:
        if not hasattr(self, "log_buf"):
            return
        lvl = ["ALL", "CMD", "INFO", "WARN", "ERROR"][self.log_level_dd.get_selected()]
        cat = LOG_CATEGORIES[self.log_cat_dd.get_selected()]
        prof_model = self.log_prof_dd.get_model()
        prof = prof_model.get_string(self.log_prof_dd.get_selected()) if prof_model else "ALL"
        recs = read_logs(
            lines=300,
            level_filter=None if lvl == "ALL" else lvl,
            category_filter=None if cat == "all" else cat,
            profile_filter=None if prof == "ALL" else prof,
            search=self.log_search.get_text().strip() or None,
        )
        txt = "\n".join(format_log_record(r) for r in recs) if recs else "(No log entries matching current filters)"
        self.log_buf.set_text(txt)

    def _on_copy_logs(self, _btn: Gtk.Button) -> None:
        txt = self.log_buf.get_text(self.log_buf.get_start_iter(), self.log_buf.get_end_iter(), True)
        Gdk.Display.get_default().get_clipboard().set(txt)
        self._toast("Logs copied to clipboard")

    # ------------------------------------------------------------------
    # Tab 4: Settings (Global Routing + Proxy + Watchdog + Tray + Deps)
    # ------------------------------------------------------------------
    def _collect_settings_editor_into_cfg(self) -> None:
        ed = self._settings_editors
        if not ed:
            return
        self.cfg["routing"] = {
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
            "bypass_extra_cidrs": _split_csv(ed["bypass_extra_cidrs"].get_text()),
            "subnet_guard_enabled": ed["subnet_guard_enabled"].get_active(),
            "subnet_guard_block_overlap": ed["subnet_guard_block_overlap"].get_active(),
        }
        self.cfg["watchdog"] = {
            "enabled": ed["wd_enabled"].get_active(),
            "autoconnect_on_boot": ed["wd_boot"].get_active(),
            "reconnect_on_switch": ed["wd_switch"].get_active(),
            "reconnect_on_drop": ed["wd_drop"].get_active(),
            "notify_events": ed["wd_notify"].get_active(),
            "check_interval_sec": int(ed["wd_interval"].get_value()),
            "max_retries": int(ed["wd_retries"].get_value()),
        }
        self.cfg["tray"] = {
            "enabled": ed["tray_enabled"].get_active(),
            "autostart": ed["tray_autostart"].get_active(),
            "show_notifications": ed["tray_notify"].get_active(),
            "left_click_action": ed["tray_left_keys"][ed["tray_left"].get_selected()],
            "left_click_profile": ed["tray_prof_keys"][ed["tray_prof"].get_selected()],
            "middle_click_action": ed["tray_mid_keys"][ed["tray_mid"].get_selected()],
        }
        self.cfg["mangle_rules"] = [self._read_mangle_editor(m_ed, "global") for m_ed in ed["global_mangle_rows"]]

    def rebuild_settings_tab(self) -> None:
        _clear_box(self.settings_box)
        rt = self.cfg["routing"]
        wd = self.cfg["watchdog"]
        tr = self.cfg["tray"]
        ed: dict[str, Any] = {}

        # Plain-Language Help & Scenario Guide
        guide_grp = Adw.PreferencesGroup(
            title=_esc("Help & Scenario Guide"),
            description=_esc("Click any guide below for plain-English explanations & examples, or click (?) beside any setting."),
        )
        self._guide_rows = []
        for g_title, g_sub, g_body in SETTINGS_GUIDE_SECTIONS:
            g_exp = Adw.ExpanderRow(title=_esc(g_title), subtitle=_esc(g_sub))
            g_lbl = Gtk.Label(label=g_body, xalign=0, wrap=True, selectable=True)
            g_lbl.set_use_markup(False)
            for prop, val in (("margin_top", 10), ("margin_bottom", 12), ("margin_start", 14), ("margin_end", 14)):
                setattr(g_lbl, prop, val)
            g_exp.add_row(g_lbl)
            guide_grp.add(g_exp)
            self._guide_rows.append(g_exp)
        self.settings_box.append(guide_grp)

        # Backup, Import & Export
        io_grp = Adw.PreferencesGroup(
            title=_esc("Configuration Backup, Import & Export"),
            description=_esc("Create full encrypted-disk backups (with passwords & private keys) or restore/merge JSON files."),
        )
        exp_row = Adw.ActionRow(
            title=_esc("Backup / Export Configuration"),
            subtitle=_esc("Saves full config + credentials/keys (mode 0600); optionally turn secrets off for sharing"),
        )
        _attach_help(exp_row, "config_export")
        exp_btn = Gtk.Button(label="Backup / Export...", valign=Gtk.Align.CENTER)
        exp_btn.connect("clicked", self._on_export_config_dialog)
        exp_row.add_suffix(exp_btn)

        imp_row = Adw.ActionRow(
            title=_esc("Import Configuration"),
            subtitle=_esc("Restore a backup or merge team profiles from JSON (auto-saves .bak)"),
        )
        _attach_help(imp_row, "config_import")
        imp_btn = Gtk.Button(label="Import...", valign=Gtk.Align.CENTER)
        imp_btn.connect("clicked", self._on_import_config_dialog)
        imp_row.add_suffix(imp_btn)

        io_grp.add(exp_row)
        io_grp.add(imp_row)
        self.settings_box.append(io_grp)

        # Global Routing & Proxy Coexistence
        rt_grp = Adw.PreferencesGroup(title="Global Routing, Proxy Auto-Priority &amp; Subnet Guard")
        ed["primary_metric"] = _spin_row("Primary Route Metric", "Default tunnel subnet metric", rt["primary_metric"], 1, 65534, help_key="primary_metric")
        ed["cross_metric"] = _spin_row("Cross-Route Default Metric", "Must be higher than Primary Metric", rt["cross_metric"], 2, 65535, help_key="cross_metric")
        ed["mtu"] = _spin_row("PPP/Tunnel MTU", "", rt["mtu"], 576, 1500, help_key="mtu")
        ed["mru"] = _spin_row("PPP MRU", "", rt["mru"], 576, 1500, help_key="mru")
        ed["clamp_mss"] = _switch_row("Clamp TCP MSS to PMTU", "Fixes stalled TLS/SSH over VPN encapsulation", rt["clamp_mss"], help_key="clamp_mss")
        ed["bypass_proxy_servers"] = _switch_row("Bypass Tunnel Endpoints Around Proxy", "Forces VPN endpoint IPs over physical uplink", rt["bypass_proxy_servers"], help_key="bypass_proxy_servers")
        ed["bypass_extra_cidrs"] = _entry_row("Extra Bypass CIDRs (comma-separated)", ", ".join(rt.get("bypass_extra_cidrs", [])), help_key="bypass_extra_cidrs")
        ed["auto_proxy_priority"] = _switch_row("Auto-Position Rules Above Proxy", "Automatically calculates rule prefs strictly above detected proxy TUNs", rt["auto_proxy_priority"], help_key="auto_proxy_priority")
        ed["bypass_rule_pref"] = _spin_row("Manual Bypass Rule Priority", "", rt["bypass_rule_pref"], 221, 32700, help_key="bypass_rule_pref")
        ed["nat_rule_pref"] = _spin_row("Manual NAT Mark Rule Priority", "", rt["nat_rule_pref"], 221, 32700, help_key="nat_rule_pref")
        ed["subnet_rule_pref"] = _spin_row("Manual Subnet Rule Priority", "", rt["subnet_rule_pref"], 221, 32700, help_key="subnet_rule_pref")
        ed["subnet_guard_enabled"] = _switch_row("Enable Local LAN Subnet Guard", "Detects host Wi-Fi/Ethernet subnets automatically", rt["subnet_guard_enabled"], help_key="subnet_guard_enabled")
        ed["subnet_guard_block_overlap"] = _switch_row("Block Overlapping VPN Routes", "Protects local LAN reachability and recommends 1:1 NAT Map", rt["subnet_guard_block_overlap"], help_key="subnet_guard_block_overlap")

        for k in (
            "primary_metric", "cross_metric", "mtu", "mru", "clamp_mss", "bypass_proxy_servers",
            "bypass_extra_cidrs", "auto_proxy_priority", "bypass_rule_pref", "nat_rule_pref",
            "subnet_rule_pref", "subnet_guard_enabled", "subnet_guard_block_overlap",
        ):
            rt_grp.add(ed[k])
        self.settings_box.append(rt_grp)

        # Watchdog Group
        wd_grp = Adw.PreferencesGroup(title="Watchdog &amp; Unstable Network Recovery")
        ed["wd_enabled"] = _switch_row("Enable Background Watchdog", "Monitors `ip monitor route link` and tunnel state", wd["enabled"], help_key="wd_enabled")
        ed["wd_boot"] = _switch_row("Auto-Connect Default Tunnels on Boot", "Automatically starts profiles marked 'Connect with All On' at system startup", wd.get("autoconnect_on_boot", False), help_key="wd_boot")
        ed["wd_switch"] = _switch_row("Auto-Reconnect on Network Switch", "Rebuilds uplink bypass &amp; reconnects active VPNs on Wi-Fi/Ethernet switch", wd["reconnect_on_switch"], help_key="wd_switch")
        ed["wd_drop"] = _switch_row("Auto-Reconnect on Tunnel Drop", "", wd["reconnect_on_drop"], help_key="wd_drop")
        ed["wd_notify"] = _switch_row("Notify User on Network Events", "Send desktop alerts during reconnect / switch / drops", wd["notify_events"], help_key="wd_notify")
        ed["wd_interval"] = _spin_row("Check Interval (sec)", "", wd["check_interval_sec"], 3, 300, help_key="wd_interval")
        ed["wd_retries"] = _spin_row("Max Reconnect Attempts", "", wd["max_retries"], 1, 50, help_key="wd_retries")
        for k in ("wd_enabled", "wd_boot", "wd_switch", "wd_drop", "wd_notify", "wd_interval", "wd_retries"):
            wd_grp.add(ed[k])
        self.settings_box.append(wd_grp)

        # System Tray, Autostart & Desktop Shortcut Group
        tr_grp = Adw.PreferencesGroup(title=_esc("Autostart, System Tray Icon & Desktop Shortcut"))
        tr_grp.set_description("Native StatusNotifierItem (works on GNOME, KDE, XFCE, Waybar, Cinnamon)")
        ed["tray_enabled"] = _switch_row("Enable System Tray Icon", "", tr["enabled"], help_key="tray_enabled")
        ed["tray_autostart"] = _switch_row("Autostart Tray on Desktop Login", "", tr["autostart"], help_key="tray_autostart")
        ed["tray_notify"] = _switch_row("Show Desktop Notifications", "", tr["show_notifications"], help_key="tray_notify")
        ed["tray_left"], ed["tray_left_keys"] = _combo_row("Left-Click Action", "", TRAY_ACTION_LABELS, tr["left_click_action"], help_key="tray_left")
        prof_choices = [("", "(None / Auto)")] + [(k, v["label"]) for k, v in self.cfg["profiles"].items()]
        ed["tray_prof"], ed["tray_prof_keys"] = _combo_row(
            "Left-Click Target Profile", "Used when Left-Click Action is Toggle Target Profile", prof_choices, tr.get("left_click_profile", ""), help_key="tray_prof"
        )
        ed["tray_mid"], ed["tray_mid_keys"] = _combo_row("Middle-Click Action", "", TRAY_ACTION_LABELS, tr["middle_click_action"], help_key="tray_mid")

        desk_dir = resolve_desktop_dir()
        desk_row = Adw.ActionRow(
            title=_esc("Desktop Application Shortcut"),
            subtitle=_esc(f"Show clickable SplitRoute VPN launcher on Desktop ({desk_dir})"),
        )
        _attach_help(desk_row, "desktop_shortcut")
        desk_sw = Gtk.Switch(active=is_desktop_shortcut_installed(desk_dir), valign=Gtk.Align.CENTER)
        desk_sw.connect("state-set", self._on_desktop_shortcut_toggled)
        desk_row.add_suffix(desk_sw)
        ed["desktop_shortcut_sw"] = desk_sw

        restart_tray_row = Adw.ActionRow(title="Restart Tray Process", subtitle="Apply updated icon or click bindings immediately")
        _attach_help(restart_tray_row, "tray_restart")
        restart_tray_btn = Gtk.Button(label="Restart Tray", valign=Gtk.Align.CENTER)
        restart_tray_btn.connect("clicked", self._on_restart_tray)
        restart_tray_row.add_suffix(restart_tray_btn)

        for r in (ed["tray_enabled"], ed["tray_autostart"], ed["tray_notify"], ed["tray_left"], ed["tray_prof"], ed["tray_mid"], desk_row, restart_tray_row):
            tr_grp.add(r)
        self.settings_box.append(tr_grp)

        # Protocol Package Manager (Debian/Ubuntu)
        deps = self.status.get("deps", {})
        os_info = deps.get("os", {})
        dep_grp = Adw.PreferencesGroup(title="Protocol Packages &amp; Dependencies")
        dep_grp.set_description(_esc(
            f"OS: {os_info.get('pretty_name', 'Unknown')} | "
            + ("On-demand apt installer ready" if os_info.get("is_debian_ubuntu") else "Non-Debian OS: manual package installation required")
        ))
        for key, info in deps.get("protocols", {}).items():
            ok = info.get("installed", False)
            sub = (
                f"Installed ({', '.join(info.get('binaries', []))})"
                if ok
                else f"Missing: {', '.join(info.get('missing_binaries', []))} | Packages: {', '.join(info.get('apt_packages', []))}"
            )
            row = Adw.ActionRow(title=_esc(info.get("label", key)), subtitle=_esc(sub))
            row.add_prefix(Gtk.Image.new_from_icon_name("emblem-ok-symbolic" if ok else "software-update-available-symbolic"))
            btn = Gtk.Button(label="Installed" if ok else "Install", valign=Gtk.Align.CENTER)
            btn.set_sensitive(not ok)
            if not ok:
                btn.add_css_class("suggested-action")
                btn.connect("clicked", lambda _b, k=key: self._install_deps_action(k))
            row.add_suffix(btn)
            dep_grp.add(row)
        self.settings_box.append(dep_grp)

        # Global Mangle Rules
        gmg_grp = Adw.PreferencesGroup(title="Global Mangle &amp; Netfilter Rules")
        add_gmg_btn = Gtk.Button(label="+ Add Global Rule")
        add_gmg_btn.connect("clicked", lambda _b: self._on_add_mangle_rule(profile_scoped=False))
        gmg_grp.set_header_suffix(add_gmg_btn)
        ed["global_mangle_rows"] = []
        for idx, mr in enumerate(self.cfg.get("mangle_rules", [])):
            exp, m_ed = self._build_mangle_editor_row(mr, lambda i=idx: self._on_remove_mangle_rule(i, profile_scoped=False))
            gmg_grp.add(exp)
            ed["global_mangle_rows"].append(m_ed)
        self.settings_box.append(gmg_grp)

        # Save Button
        foot = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10, halign=Gtk.Align.END)
        save_btn = Gtk.Button(label="Save & Apply Settings")
        save_btn.add_css_class("suggested-action")
        save_btn.connect("clicked", lambda _b: self._on_save_and_apply())
        foot.append(save_btn)
        self.settings_box.append(foot)

        self._settings_editors = ed

    def _on_desktop_shortcut_toggled(self, sw: Gtk.Switch, state: bool) -> bool:
        try:
            res = set_desktop_shortcut(state)
            sw.set_state(state)
            self._toast("Desktop shortcut created" if state else "Desktop shortcut removed")
            log_entry("INFO", "tray", f"Desktop shortcut {'created' if state else 'removed'}: {res['path']}")
        except Exception as exc:
            self._show_error_dialog("Desktop Shortcut Error", str(exc))
            sw.set_state(not state)
        return True

    def _on_restart_tray(self, _btn: Gtk.Button) -> None:
        try:
            if not self.cfg.get("tray", {}).get("enabled", True):
                self._toast("Enable System Tray Icon in Settings first")
                return
            ensure_tray_running(replace=True)
            self._toast("System tray restarted")
        except Exception as exc:
            self._show_error_dialog("Tray Error", str(exc))

    def _install_deps_action(self, target: str) -> None:
        self._toast(f"Installing packages for {target}...")

        def _done(res: Any) -> None:
            if isinstance(res, Exception):
                self._show_error_dialog("Install Failed", str(res))
                return
            try:
                data = json.loads(res.stdout or "{}")
            except Exception:
                data = {}
            if res.returncode == 0 and data.get("ok"):
                self._toast(f"Installed packages for {target}")
                self.refresh_all()
                return
            err = data.get("error") or (res.stderr or res.stdout or "Installation failed").strip()
            manual = data.get("manual_command", "")
            body = f"{err}\n\nManual install command:\n{manual}" if manual else err
            self._show_error_dialog("Dependency Installation Error", body)
            self.refresh_logs_view()

        _run_privileged_bg([ADMIN_BIN, "install-deps", target], on_done=_done)

    def _on_save_and_apply(self) -> None:
        try:
            self._collect_profile_editor_into_cfg()
            self._collect_settings_editor_into_cfg()
            validated = validate_config(copy.deepcopy(self.cfg))
        except Exception as exc:
            self._show_error_dialog("Validation Error", str(exc))
            return

        payload = json.dumps({"config": validated, "secrets": self.secret_drafts})

        def _done(res: Any) -> None:
            if isinstance(res, Exception):
                self._show_error_dialog("Save Failed", str(res))
                return
            if res.returncode != 0:
                self._show_error_dialog("Apply Error", (res.stderr or res.stdout or "Unknown error").strip())
                return
            try:
                set_user_autostart(bool(validated["tray"]["autostart"]))
                if validated["tray"]["enabled"]:
                    ensure_tray_running(replace=True)
                else:
                    stop_tray_process()
            except Exception as exc:
                log_entry("WARN", "tray", f"Tray lifecycle sync warning: {exc}")
            self.secret_drafts.clear()
            self._toast("Configuration saved & applied")
            self.refresh_all(reload_cfg=True)

        _run_privileged_bg([ADMIN_BIN, "import-json", "-"], stdin_text=payload, on_done=_done)

    def _json_file_filters(self) -> Gio.ListStore:
        store = Gio.ListStore.new(Gtk.FileFilter)
        f_json = Gtk.FileFilter()
        f_json.set_name("SplitRoute JSON files (*.json)")
        f_json.add_pattern("*.json")
        f_all = Gtk.FileFilter()
        f_all.set_name("All files")
        f_all.add_pattern("*")
        store.append(f_json)
        store.append(f_all)
        return store

    def _export_bundle_to_path(
        self,
        dest_path: str,
        validated_cfg: dict[str, Any],
        include_secrets: bool,
    ) -> None:
        if not include_secrets:
            try:
                bundle = build_export_bundle(validated_cfg, include_secrets=False)
                atomic_write_text(Path(dest_path), json.dumps(bundle, indent=2) + "\n", mode=0o644)
                self._toast(f"Exported config (no secrets) to {Path(dest_path).name}")
            except Exception as exc:
                self._show_error_dialog("Export Failed", str(exc))
            return

        self._toast("Reading secrets for full backup export...")

        def _done(res: Any) -> None:
            if isinstance(res, Exception):
                self._show_error_dialog("Export Failed", str(res))
                return
            if res.returncode != 0:
                self._show_error_dialog("Export Failed", (res.stderr or res.stdout or "Unknown error").strip())
                return
            try:
                srv = json.loads(res.stdout or "{}")
                sec: dict[str, Any] = dict(srv.get("secrets") or {})
                for pname, draft in self.secret_drafts.items():
                    cur = dict(sec.get(pname) or {})
                    for sk, sv in draft.items():
                        if sv:
                            cur[sk] = sv
                    if cur:
                        sec[pname] = cur
                bundle = build_export_bundle(validated_cfg, secrets=sec, include_secrets=True)
                atomic_write_text(Path(dest_path), json.dumps(bundle, indent=2) + "\n", mode=0o600)
                self._toast(f"Exported full backup (mode 0600) to {Path(dest_path).name}")
            except Exception as exc:
                self._show_error_dialog("Export Failed", str(exc))

        _run_privileged_bg([ADMIN_BIN, "export-json", "--include-secrets"], on_done=_done)

    def _on_export_config_dialog(self, _btn: Any) -> None:
        try:
            self._collect_profile_editor_into_cfg()
            self._collect_settings_editor_into_cfg()
            validated_cfg = validate_config(copy.deepcopy(self.cfg))
        except Exception as exc:
            self._show_error_dialog("Validation Error", str(exc))
            return

        dlg = Adw.AlertDialog(
            heading="Backup / Export Configuration",
            body="Full backups include passwords, PSKs, WireGuard private keys, and OpenVPN keys (saved mode 0600). Turn off only when sharing a template with others.",
        )
        grp = Adw.PreferencesGroup()
        sec_row = Adw.SwitchRow(
            title=_esc("Include Passwords & Private Keys (Full Backup)"),
            subtitle=_esc("On = full restorable backup (saved 0600, requires admin auth) | Off = shareable template without secrets"),
            active=True,
        )
        _attach_help(sec_row, "config_export")
        grp.add(sec_row)
        dlg.set_extra_child(grp)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("next", "Choose Save File...")
        dlg.set_response_appearance("next", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_default_response("next")
        dlg.set_close_response("cancel")

        def _resp(_d: Adw.AlertDialog, resp_id: str) -> None:
            if resp_id != "next":
                return
            include_sec = sec_row.get_active()
            fd = Gtk.FileDialog(
                title="Save SplitRoute VPN Configuration",
                initial_name=f"splitvpn-{'backup' if include_sec else 'config'}-{date.today().isoformat()}.json",
                filters=self._json_file_filters(),
            )

            def _saved(d: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
                try:
                    gfile = d.save_finish(res)
                except Exception:
                    return
                path = gfile.get_path()
                if path:
                    self._export_bundle_to_path(path, validated_cfg, include_sec)

            fd.save(self, None, _saved)

        dlg._test_sec_row = sec_row
        dlg.connect("response", _resp)
        dlg.present(self)

    def _apply_import_bundle(self, raw_obj: dict[str, Any], mode: str, prof_count: int) -> None:
        def _done(res: Any) -> None:
            if isinstance(res, Exception):
                self._show_error_dialog("Import Failed", str(res))
                return
            if res.returncode != 0:
                self._show_error_dialog("Import Failed", (res.stderr or res.stdout or "Unknown error").strip())
                return
            self.secret_drafts.clear()
            self._toast(f"Imported {prof_count} profile(s) ({mode}); saved .bak backup")
            self.refresh_all(reload_cfg=True)

        _run_privileged_bg(
            [ADMIN_BIN, "import-bundle", "--mode", mode, "-"],
            stdin_text=json.dumps(raw_obj),
            on_done=_done,
        )

    def _show_import_preview_dialog(self, raw_obj: dict[str, Any], meta: dict[str, Any], source_name: str) -> Adw.AlertDialog:
        profs = meta["profiles"]
        preview = ", ".join(profs[:6]) + (f" (+{len(profs) - 6} more)" if len(profs) > 6 else "")
        dlg = Adw.AlertDialog(
            heading="Import Configuration",
            body=(
                f"File: {source_name}\n"
                f"Format: {meta['format']} | Profiles ({len(profs)}): {preview}\n"
                f"Includes Secrets: {'Yes' if meta['includes_secrets'] else 'No'}\n\n"
                "Current config.json / secrets.json will be backed up to .bak before applying."
            ),
        )
        grp = Adw.PreferencesGroup()
        mode_row, mode_keys = _combo_row(
            "Import Mode",
            "Merge keeps existing profiles & settings; Replace restores the entire file",
            [
                ("merge", "Merge Profiles (Keep existing settings & other profiles)"),
                ("replace", "Replace All Config (Full backup restore)"),
            ],
            "merge",
            help_key="config_import",
        )
        grp.add(mode_row)
        dlg.set_extra_child(grp)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("apply", "Import & Apply")
        dlg.set_response_appearance("apply", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_default_response("apply")
        dlg.set_close_response("cancel")

        def _commit() -> None:
            mode = mode_keys[mode_row.get_selected()]
            self._apply_import_bundle(raw_obj, mode=mode, prof_count=len(profs))

        dlg._test_mode_row = mode_row
        dlg._test_commit = _commit
        dlg.connect("response", lambda _d, rid: _commit() if rid == "apply" else None)
        dlg.present(self)
        return dlg

    def _on_import_config_dialog(self, _btn: Any) -> None:
        fd = Gtk.FileDialog(
            title="Select SplitRoute VPN JSON Config or Backup",
            filters=self._json_file_filters(),
        )

        def _opened(d: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
            try:
                gfile = d.open_finish(res)
            except Exception:
                return
            path = gfile.get_path()
            if not path:
                return
            try:
                raw_obj = json.loads(Path(path).read_text(encoding="utf-8"))
                _cfg, _sec, meta = parse_import_bundle(raw_obj)
            except Exception as exc:
                self._show_error_dialog("Invalid Config File", str(exc))
                return
            self._show_import_preview_dialog(raw_obj, meta, Path(path).name)

        fd.open(self, None, _opened)


class SplitVpnApp(Adw.Application):
    """GTK4/Libadwaita application wrapper."""

    def __init__(self, initial_tab: str = "control") -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.FLAGS_NONE)
        self.initial_tab = initial_tab

    def do_activate(self) -> None:
        if self.get_application_id() == APP_ID and not os.environ.get("SPLITVPN_NO_AUTO_TRAY"):
            try:
                ensure_tray_running(replace=False)
            except Exception as exc:
                log_entry("WARN", "tray", f"Auto-start tray from GUI failed: {exc}")
        win = self.props.active_window
        if not win:
            win = SplitVpnWindow(self, initial_tab=self.initial_tab)
        win.present()


def main(argv: list[str] | None = None) -> int:
    """Launch SplitRoute VPN graphical manager."""
    orig_hook = sys.excepthook

    def _safe_excepthook(exc_type: type[BaseException], exc_val: BaseException, exc_tb: Any) -> None:
        try:
            log_entry("ERROR", "gui", f"Unhandled GUI exception: {exc_type.__name__}: {exc_val}")
        except Exception:
            pass
        orig_hook(exc_type, exc_val, exc_tb)

    sys.excepthook = _safe_excepthook
    args = list(argv) if argv is not None else list(sys.argv[1:])
    tab = args[0] if args and args[0] in ("control", "profiles", "logs", "settings") else "control"
    app = SplitVpnApp(initial_tab=tab)
    return int(app.run([sys.argv[0]]))


if __name__ == "__main__":
    raise SystemExit(main())
