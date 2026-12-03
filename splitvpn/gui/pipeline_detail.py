"""Interactive hover tooltip & click popover inspector for connection pipeline stages."""

from __future__ import annotations

from typing import Any
from gi.repository import GLib, Gtk, Pango

from ..logger import read_logs
from .pipeline_css import PIPELINE_STYLE, cls_widget


def format_stage_tooltip(profile_name: str, pst: dict[str, Any], st: dict[str, Any]) -> str:
    status = st.get("status", "pending")
    lines = [f"{pst.get('label', profile_name)} • {st.get('label', '')} [{status.upper()}]"]
    err = st.get("error") or (st.get("detail") if status == "failed" else "")
    if err:
        lines.append(f"Error: {err}")
    elif st.get("detail"):
        lines.append(f"Info: {st['detail']}")
    logs = st.get("logs") or []
    last_cmd = next((x for x in reversed(logs) if x.get("cmd")), None)
    if last_cmd:
        meta = f" (rc={last_cmd['rc']}, {last_cmd.get('ms', 0)}ms)" if "rc" in last_cmd else ""
        lines.append(f"Cmd: $ {last_cmd['cmd']}{meta}")
    last_out = next((x for x in reversed(logs) if x.get("out")), None) or next((x for x in reversed(logs) if x.get("msg") and x.get("msg") not in ("ok", err)), None)
    if last_out:
        lines.append(f"Log [{last_out.get('level', 'INFO')}]: {(last_out.get('out') or last_out.get('msg', ''))[:200]}")
    lines.append("Click stage to inspect commands, logs & errors")
    return "\n".join(lines)


def _open_logs_for_profile(win: Any, profile_name: str) -> None:
    if not win:
        return
    if hasattr(win, "log_prof_dd") and (model := win.log_prof_dd.get_model()):
        for idx in range(model.get_n_items()):
            if model.get_string(idx) == profile_name:
                win.log_prof_dd.set_selected(idx)
                break
    if hasattr(win, "view_stack"):
        win.view_stack.set_visible_child_name("logs")
    if hasattr(win, "refresh_logs_view"):
        win.refresh_logs_view()


def _render_log_row(item: dict[str, Any]) -> Gtk.Box:
    row = cls_widget(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3), "vp-pop-cmd")
    head = f"[{item.get('ts', '--:--:--')}] [{item.get('level', 'INFO')}]"
    if item.get("cmd"):
        head += f"  $ {item['cmd']}" + (f"  (rc={item['rc']}, {item.get('ms', 0)}ms)" if "rc" in item else "")
    elif item.get("msg"):
        head += f"  {item['msg']}"
    row.append(Gtk.Label(label=head, xalign=0, selectable=True, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, use_markup=False))
    if extra := (item.get("out") or (item.get("msg") if item.get("cmd") and item.get("msg") != "ok" else "")):
        row.append(cls_widget(Gtk.Label(label=extra, xalign=0, selectable=True, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, use_markup=False), "dim-label"))
    return row


def open_stage_popover(anchor: Gtk.Widget, profile_name: str, pst: dict[str, Any], st: dict[str, Any], win: Any = None) -> None:
    pop = Gtk.Popover(has_arrow=True, autohide=True)
    pop.set_parent(anchor)
    if win is not None:
        win._pipeline_popover_open = True

    def _on_closed(_p: Gtk.Popover) -> None:
        pop.unparent()
        if win is not None:
            win._pipeline_popover_open = False
            if getattr(win, "_pipeline_refresh_deferred", False):
                win._pipeline_refresh_deferred = False
                GLib.idle_add(win.rebuild_control_tab)

    pop.connect("closed", _on_closed)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_top=10, margin_bottom=10, margin_start=10, margin_end=10)
    hdr, status = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8), st.get("status", "pending")
    _, node_cls, _ = PIPELINE_STYLE.get(status, PIPELINE_STYLE["pending"])
    hdr.append(cls_widget(Gtk.Label(label=f"{pst.get('label', profile_name)} • {st.get('label', '')}", xalign=0, hexpand=True), "heading"))
    hdr.append(cls_widget(Gtk.Label(label=status.upper()), "vp-pill", node_cls))
    if win is not None and hasattr(win, "view_stack"):
        lbtn = Gtk.Button(label="Logs Tab")
        lbtn.connect("clicked", lambda _b: (pop.popdown(), _open_logs_for_profile(win, profile_name)))
        hdr.append(lbtn)
    box.append(hdr)
    if err := (st.get("error") or (st.get("detail") if status == "failed" else "")):
        eb = cls_widget(Gtk.Box(), "vp-pop-err")
        eb.append(Gtk.Label(label=err, xalign=0, selectable=True, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, use_markup=False))
        box.append(eb)
    entries = list(st.get("logs") or []) or [{"ts": str(r.get("ts", ""))[11:19], "level": r.get("level", "INFO"), "msg": r.get("message", ""), "cmd": r.get("command"), "rc": r.get("returncode"), "ms": r.get("duration_ms"), "out": (r.get("stderr") or r.get("stdout") or "")} for r in read_logs(lines=8, profile_filter=profile_name)]
    inner = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
    for item in entries:
        inner.append(_render_log_row(item))
    if not entries:
        inner.append(cls_widget(Gtk.Label(label=st.get("detail") or "No commands or logs recorded for this stage yet.", xalign=0, wrap=True, use_markup=False), "dim-label"))
    box.append(Gtk.ScrolledWindow(min_content_width=440, max_content_height=260, propagate_natural_height=True, child=inner))
    pop.set_child(box)
    pop.popup()
