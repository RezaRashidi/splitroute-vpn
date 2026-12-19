"""Control tab UI builder for SplitVpnWindow."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, GLib, Gtk

from .control_env import build_env_group
from .pipeline_ui import build_connection_pipeline_group
from .priv import _clear_box, _esc


def update_pipeline_section(win: Any) -> None:
    host = getattr(win, "_pipeline_host", None)
    if host is None or host.get_parent() is None:
        win.rebuild_control_tab()
        return
    if (cur_h := host.get_height()) > 0:
        host.set_size_request(-1, cur_h)
    def _swap() -> None:
        _clear_box(host)
        host.append(build_connection_pipeline_group(win.status, win=win))
        GLib.idle_add(lambda: (host.set_size_request(-1, -1), False)[1])
    if hasattr(win, "_rebuild_preserving_scroll"):
        win._rebuild_preserving_scroll("control", _swap)
    else:
        _swap()


def build_control_tab(win: Any) -> None:
    _clear_box(win.control_box)
    st = win.status
    deps_protos = st.get("deps", {}).get("protocols", {})
    win.control_box.append(build_env_group(st))

    tun_grp = Adw.PreferencesGroup(title="VPN Tunnels")
    hdr_btns = Gtk.Box(spacing=8)
    all_on_btn, all_off_btn = Gtk.Button(label="All On"), Gtk.Button(label="All Off")
    all_on_btn.add_css_class("suggested-action")
    all_off_btn.add_css_class("destructive-action")
    all_on_btn.connect("clicked", lambda _b: win._ctl_action(["up", "all"], "All default tunnels activated"))
    all_off_btn.connect("clicked", lambda _b: win._ctl_action(["down", "all"], "All tunnels disconnected"))
    hdr_btns.append(all_on_btn)
    hdr_btns.append(all_off_btn)
    tun_grp.set_header_suffix(hdr_btns)

    for name, pst in st.get("profiles", {}).items():
        proto, parts = pst["protocol"], [f"iface: {pst['iface']}", f"server: {pst['server']}"]
        if pst["connected"]:
            parts.append(f"IP: {pst['local_ip']}")
            if pst.get("nat_active") and pst.get("nat_map"):
                parts.append(f"NAT: {pst['nat_map']['to_cidr']}→{pst['nat_map']['from_cidr']}")
        else:
            all_subs = [*pst["primary_subnets"], *pst.get("extra_subnets", [])]
            parts.append(f"subnets: {', '.join(all_subs) or '-'}")
        if not deps_protos.get(proto, {}).get("installed", True):
            parts.append(f"⚠ Missing pkg ({' '.join(deps_protos[proto]['apt_packages'])})")
        if pst.get("subnet_conflicts"):
            parts.append(f"⚠ LAN overlap blocked: {', '.join(c['vpn_cidr'] for c in pst['subnet_conflicts'])} (use 1:1 NAT)")
        if pst.get("last_error"):
            parts.append(f"Error: {pst['last_error']}")
        sub_txt = " | ".join(parts) + (f"\n{pst['description']}" if pst.get("description") else "")
        row = Adw.ActionRow(title=_esc(f"{pst['label']}  [{proto.upper()}]"), subtitle=_esc(sub_txt))
        row.add_prefix(Gtk.Image.new_from_icon_name("emblem-ok-symbolic" if pst["connected"] else ("dialog-warning-symbolic" if pst.get("last_error") else "network-offline-symbolic")))
        sw = Gtk.Switch(valign=Gtk.Align.CENTER)
        sw.set_active(bool(pst["connected"]))
        sw.set_sensitive(bool(pst["enabled"]))
        sw.connect("state-set", win._on_tunnel_switch, name)
        row.add_suffix(sw)
        tun_grp.add(row)
    win.control_box.append(tun_grp)
    win._pipeline_host = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
    win._pipeline_host.append(build_connection_pipeline_group(st, win=win))
    win.control_box.append(win._pipeline_host)

    quick_cross = st.get("quick_cross_routes", [])
    if quick_cross:
        cr_grp = Adw.PreferencesGroup(title="Quick Cross-Routes", description="Toggle custom cross-routing rules directly without editing profiles")
        for qcr in quick_cross:
            targets = ", ".join(qcr["subnets"]) if qcr["subnets"] else (f"{qcr['target_profile']} primary subnets" if qcr.get("target_profile") else "custom subnets")
            auto_tag = " | auto-syncs with target" if qcr.get("target_profile") else ""
            row = Adw.ActionRow(title=_esc(qcr["label"]), subtitle=_esc(f"Target Tunnel (Exit): {qcr['profile_label']} ← {targets} (metric {qcr['metric']}{auto_tag})"))
            sw = Gtk.Switch(valign=Gtk.Align.CENTER)
            sw.set_active(bool(qcr["enabled"]))
            sw.connect("state-set", win._on_cross_switch, qcr["profile"], qcr["id"])
            row.add_suffix(sw)
            cr_grp.add(row)
        win.control_box.append(cr_grp)

    win.verify_grp = Adw.PreferencesGroup(title="Live Routing Verification")
    vbtn = Gtk.Button(label="Run Verify")
    vbtn.connect("clicked", win._on_verify_clicked)
    win.verify_grp.set_header_suffix(vbtn)
    hint_row = Adw.ActionRow(title="Inspect kernel forwarding decisions", subtitle="Click Run Verify to run live `ip route get` checks for servers, subnets, NAT &amp; proxy isolation")
    win.verify_grp.add(hint_row)
    win._verify_rows = [hint_row]
    win.control_box.append(win.verify_grp)
