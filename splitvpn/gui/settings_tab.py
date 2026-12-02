"""Settings tab assembly builder."""

from __future__ import annotations

from typing import Any

from .priv import _clear_box
from .settings_core import build_guide_and_io_groups, build_routing_group
from .settings_deps_mangle import build_deps_and_mangle_footer
from .settings_tray_wd import build_tray_group, build_watchdog_group


def build_settings_tab(win: Any) -> None:
    _clear_box(win.settings_box)
    ed: dict[str, Any] = {}
    guide_grp, io_grp = build_guide_and_io_groups(win)
    win.settings_box.append(guide_grp)
    win.settings_box.append(io_grp)
    win.settings_box.append(build_routing_group(win.cfg["routing"], ed))
    win.settings_box.append(build_watchdog_group(win.cfg["watchdog"], ed))
    win.settings_box.append(build_tray_group(win, win.cfg["tray"], ed))
    dep_grp, gmg_grp, foot = build_deps_and_mangle_footer(win, ed)
    win.settings_box.append(dep_grp)
    win.settings_box.append(gmg_grp)
    win.settings_box.append(foot)
    win._settings_editors = ed
