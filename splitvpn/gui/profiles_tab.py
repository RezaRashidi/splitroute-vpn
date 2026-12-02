"""Profiles tab assembly builder for SplitVpnWindow."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw

from .cross_routes_ui import build_cross_routes_group
from .custom_routes_nat_ui import build_custom_routes_group, build_nat_map_group, build_profile_mangle_and_footer
from .priv import _clear_box
from .profiles_header import build_profile_base_group, build_profile_selector_bar
from .proto_fields import build_protocol_settings_group
from .widgets import _entry_row


def build_profiles_tab(win: Any) -> None:
    _clear_box(win.profiles_box)
    win._profile_editors = {}
    profiles = win.cfg["profiles"]
    if win.selected_profile not in profiles:
        win.selected_profile = next(iter(profiles.keys()))

    win.profiles_box.append(build_profile_selector_bar(win, profiles))

    pkey = win.selected_profile
    prof = profiles[pkey]
    proto = prof["protocol"]
    dep_info = win.status.get("deps", {}).get("protocols", {}).get(proto, {"installed": True})
    if not dep_info.get("installed", True):
        banner = Adw.Banner(
            title=f"Missing packages for {proto.upper()}: {', '.join(dep_info.get('apt_packages', []))}",
            button_label=f"Install {proto.upper()} Package",
            revealed=True,
        )
        banner.connect("button-clicked", lambda _b, p=proto: win._install_deps_action(p))
        win.profiles_box.append(banner)

    base_grp, ed = build_profile_base_group(win, pkey, prof)
    win.profiles_box.append(base_grp)
    win.profiles_box.append(build_protocol_settings_group(prof, win.secret_drafts.get(pkey, {}), ed))

    sub_grp = Adw.PreferencesGroup(title="Tunnel Subnets")
    ed["primary_subnets"] = _entry_row("Primary Subnets (comma-separated CIDRs)", ", ".join(prof.get("primary_subnets", [])), help_key="primary_subnets")
    ed["extra_subnets"] = _entry_row("Extra Subnets (comma-separated CIDRs)", ", ".join(prof.get("extra_subnets", [])), help_key="extra_subnets")
    sub_grp.add(ed["primary_subnets"])
    sub_grp.add(ed["extra_subnets"])
    win.profiles_box.append(sub_grp)

    win.profiles_box.append(build_cross_routes_group(win, prof, pkey, profiles, ed))
    win.profiles_box.append(build_custom_routes_group(win, prof, ed))
    win.profiles_box.append(build_nat_map_group(prof, ed))
    mg_grp, foot = build_profile_mangle_and_footer(win, prof, ed)
    win.profiles_box.append(mg_grp)
    win.profiles_box.append(foot)
    win._profile_editors = ed
