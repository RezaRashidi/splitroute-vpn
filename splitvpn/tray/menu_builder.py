"""DBusMenu layout builder for SplitRoute system tray."""

from __future__ import annotations

from typing import Any, Callable
from gi.repository import GLib


def build_tray_menu(
    st: dict[str, Any],
    *,
    run_ctl: Callable[[list[str]], None],
    launch_gui: Callable[[], None],
    quit_loop: Callable[[], None],
) -> list[tuple[int, dict[str, GLib.Variant], Any]]:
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

    proxy = st.get("proxy", {})
    if proxy.get("active"):
        p_names = ", ".join(o["name"] for o in proxy.get("overlays", [])) or "TUN"
        _add(f"Proxy Bypass: {p_names} (pref {st['priorities']['bypass']})", enabled=False)
    else:
        _add("Proxy Bypass: Direct / No TUN active", enabled=False)
    _add("", sep=True)

    for name, p in st.get("profiles", {}).items():
        subs = [*p["primary_subnets"], *p.get("extra_subnets", [])]
        tag = f"{p['local_ip']}" if p["connected"] else (subs[0] if subs else p["server"])
        _add(f"{p['label']} ({p['protocol'].upper()} • {tag})", lambda n=name, up=p["connected"]: run_ctl(["down" if up else "up", n]), enabled=bool(p["enabled"]), toggle_state=1 if p["connected"] else 0)

    quick = st.get("quick_cross_routes", [])
    if quick:
        _add("", sep=True)
        for cr in quick:
            _add(f"Cross: {cr['label']}", lambda pn=cr["profile"], cid=cr["id"], en=cr["enabled"]: run_ctl(["set-cross", pn, cid, "0" if en else "1"]), toggle_state=1 if cr["enabled"] else 0)

    _add("", sep=True)
    any_up = int(st.get("active_count", 0)) > 0
    _add("Disconnect All" if any_up else "Connect All", lambda: run_ctl(["down" if any_up else "up", "all"]))
    _add("Open SplitRoute GUI...", launch_gui)
    _add("Hide Tray Icon (Tunnels Stay Active)", quit_loop)
    return items
