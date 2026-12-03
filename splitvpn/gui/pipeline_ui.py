"""Visual step-by-step connection pipeline cards for Control tab."""

from __future__ import annotations

import time
from typing import Any
from gi.repository import Adw, Gtk, Pango

from ..engine.trace import STAGE_DEFS, trace_key_for_profile
from .pipeline_css import PIPELINE_STYLE, cls_widget, ensure_pipeline_css
from .pipeline_detail import format_stage_tooltip, open_stage_popover
from .priv import _esc


def _fallback_trace(pst: dict[str, Any]) -> dict[str, Any] | None:
    if pst.get("trace"):
        return pst["trace"]
    if not pst.get("connected") and not pst.get("last_error"):
        return None
    ok = bool(pst.get("connected"))
    return {
        "state": "connected" if ok else "failed", "retries": 0, "retry_notes": [],
        "failed_label": None if ok else "Connect", "error": pst.get("last_error"),
        "steps": [{"id": s, "label": l, "status": "ok" if ok else ("failed" if i == 3 else "pending"), "detail": ""} for i, (s, l) in enumerate(STAGE_DEFS[trace_key_for_profile(pst)])],
    }


def _status_badge(tr: dict[str, Any]) -> tuple[str, str]:
    state, retries = tr.get("state", "pending"), int(tr.get("retries", 0))
    wd_a, wd_m = tr.get("wd_attempt"), tr.get("wd_max")
    if state == "failed":
        lbl = tr.get("failed_label") or "Error"
        return (f"FAILED @ {lbl} (Retry {wd_a}/{wd_m})" if wd_a else f"FAILED @ {lbl}"), "vp-pill-fail"
    if state in ("running", "retry"):
        if wd_a:
            return f"RETRY {wd_a}/{wd_m} • DIALING", "vp-pill-retry"
        return (f"RETRY x{retries} • CONNECTING" if retries else "CONNECTING..."), ("vp-pill-retry" if retries else "vp-pill-run")
    return (f"ACTIVE (RECOVERED • {retries} RETRY)" if retries > 0 else "ACTIVE"), "vp-pill-ok"


def _build_stepper_row(profile_name: str, pst: dict[str, Any], steps: list[dict[str, Any]], win: Any = None) -> Gtk.Box:
    row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0, hexpand=True)
    for idx, st in enumerate(steps):
        status = st.get("status", "pending")
        glyph, node_cls, line_cls = PIPELINE_STYLE.get(status, PIPELINE_STYLE["pending"])
        if idx > 0:
            row.append(cls_widget(Gtk.Box(hexpand=True, valign=Gtk.Align.START), "vp-line", line_cls))
        col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3, halign=Gtk.Align.CENTER)
        sub_txt = st.get("detail") or status
        col.append(cls_widget(Gtk.Label(label=glyph or str(idx + 1), halign=Gtk.Align.CENTER), "vp-node", node_cls))
        col.append(cls_widget(Gtk.Label(label=st.get("label", ""), halign=Gtk.Align.CENTER), "caption-heading"))
        col.append(cls_widget(Gtk.Label(label=(sub_txt[:20] + "…" if len(sub_txt) > 22 else sub_txt), halign=Gtk.Align.CENTER), "caption", "dim-label"))
        btn = cls_widget(Gtk.Button(child=col, has_frame=False, tooltip_text=format_stage_tooltip(profile_name, pst, st)), "vp-stage-btn")
        btn.connect("clicked", lambda b, s=st: open_stage_popover(b, profile_name, pst, s, win))
        row.append(btn)
    return row


def _build_callout(text: str, css_cls: str) -> Gtk.Box:
    box = cls_widget(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6), css_cls)
    box.append(Gtk.Label(label=text, xalign=0, hexpand=True, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, use_markup=False))
    return box


def _build_card(profile_name: str, pst: dict[str, Any], tr: dict[str, Any], win: Any = None) -> Gtk.Box:
    card = cls_widget(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10), "vp-card")
    hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    started, finished = tr.get("started_at"), tr.get("finished_at")
    dur = f" • {max(0.1, (finished or time.time()) - started):.1f}s" if started else ""
    hdr.append(Gtk.Label(label=f"{pst['label']} [{pst['protocol'].upper()}]{dur}", xalign=0, hexpand=True))
    btxt, bcls = _status_badge(tr)
    hdr.append(cls_widget(Gtk.Label(label=btxt), "vp-pill", bcls))
    card.append(hdr)
    card.append(_build_stepper_row(profile_name, pst, tr.get("steps", []), win))
    notes = tr.get("retry_notes") or []
    if notes:
        card.append(_build_callout(f"Retries ({len(notes)}): " + "  •  ".join(notes[-3:]), "vp-callout-retry"))
    if tr.get("state") == "failed" and tr.get("error"):
        card.append(_build_callout(f"Failed at {tr.get('failed_label') or 'step'}: {tr['error']}", "vp-callout-fail"))
    return card


def build_connection_pipeline_group(st: dict[str, Any], win: Any = None) -> Adw.PreferencesGroup:
    ensure_pipeline_css()
    grp = Adw.PreferencesGroup(title=_esc("Connection Pipeline & Diagnostics"), description=_esc("Hover or click any stage to inspect commands, logs & errors"))
    cards = [card for name, pst in st.get("profiles", {}).items() if (tr := _fallback_trace(pst)) and (card := _build_card(name, pst, tr, win))]
    if not cards:
        grp.add(Adw.ActionRow(title="No active or recent connection trace", subtitle="Toggle any tunnel ON to watch Preflight → Bypass → Handshake → Link → Routes live"))
        return grp
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    for c in cards:
        box.append(c)
    grp.add(box)
    return grp
