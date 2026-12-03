"""Control tab Environment & Safety Guard group builder."""

from __future__ import annotations

import time
from typing import Any
from gi.repository import Adw, Gtk

from .priv import _esc


def _sleep_summary(st: dict[str, Any]) -> str:
    wd, sl = st.get("watchdog", {}), st.get("sleep", {})
    if not wd.get("enabled", True) or not wd.get("sleep_monitor", True):
        return "Disabled in Watchdog Settings (no pre-sleep pause or wake recovery)"
    phase, note = sl.get("phase", "awake"), sl.get("note") or ""
    if phase in ("sleeping", "waking_wait_net", "reconnecting"):
        return note or f"Power state: {phase}"
    if sl.get("last_wake_at"):
        ago = max(0, int(time.time() - float(sl["last_wake_at"])))
        ago_s = f"{ago}s ago" if ago < 60 else (f"{ago // 60}m ago" if ago < 3600 else f"{ago // 3600}h ago")
        return f"Awake ({ago_s} since wake) | {note}" if note else f"Awake ({ago_s} since wake)"
    return "Active (logind PrepareForSleep + kernel clock guard) — no sleep events yet"


def build_env_group(st: dict[str, Any]) -> Adw.PreferencesGroup:
    proxy, prios, lans = st.get("proxy", {}), st.get("priorities", {}), st.get("local_lans", [])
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

    sl_row = Adw.ActionRow(title=_esc("Power & Sleep Monitor"), subtitle=_esc(_sleep_summary(st)))
    sl_row.add_prefix(Gtk.Image.new_from_icon_name("preferences-system-time-symbolic"))
    env_grp.add(sl_row)
    return env_grp
