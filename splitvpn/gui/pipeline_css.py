"""Lightweight CSS styling for visual connection pipeline stepper & badges."""

from __future__ import annotations

from typing import Any
from gi.repository import Gdk, Gtk

_CSS_LOADED = False
PIPELINE_STYLE = {
    "ok": ("✓", "vp-ok", "vp-line-ok"), "running": ("●", "vp-run", "vp-line-run"),
    "retry": ("↻", "vp-retry", "vp-line-retry"), "failed": ("✕", "vp-fail", "vp-line-fail"),
    "skipped": ("–", "vp-idle", "vp-line-idle"), "pending": ("", "vp-idle", "vp-line-idle"),
}


def cls_widget(widget: Any, *names: str) -> Any:
    for name in names:
        widget.add_css_class(name)
    return widget

_PIPELINE_CSS = """
.vp-card {
  border: 1px solid alpha(@window_fg_color, 0.14);
  border-radius: 12px;
  padding: 12px 14px;
  background-color: alpha(@card_bg_color, 0.72);
}
.vp-node {
  min-width: 26px;
  min-height: 26px;
  border-radius: 999px;
  font-weight: 700;
  font-size: 11px;
}
.vp-ok    { background-color: #2ec27e; color: #ffffff; }
.vp-run   { background-color: #3584e4; color: #ffffff; }
.vp-retry { background-color: #e5a50a; color: #1b1b1b; }
.vp-fail  { background-color: #e01b24; color: #ffffff; }
.vp-idle  { background-color: alpha(@window_fg_color, 0.13); color: alpha(@window_fg_color, 0.55); }
.vp-line       { min-height: 3px; border-radius: 2px; margin-top: 12px; }
.vp-line-ok    { background-color: #2ec27e; }
.vp-line-run   { background-color: #3584e4; }
.vp-line-retry { background-color: #e5a50a; }
.vp-line-fail  { background-color: #e01b24; }
.vp-line-idle  { background-color: alpha(@window_fg_color, 0.15); }
.vp-pill {
  border-radius: 999px;
  padding: 2px 9px;
  font-size: 11px;
  font-weight: 700;
}
.vp-pill-ok    { background-color: alpha(#2ec27e, 0.18); color: #26a269; }
.vp-pill-run   { background-color: alpha(#3584e4, 0.18); color: #1c71d8; }
.vp-pill-retry { background-color: alpha(#e5a50a, 0.24); color: #9a6700; }
.vp-pill-fail  { background-color: alpha(#e01b24, 0.18); color: #c01c28; }
.vp-callout-fail {
  background-color: alpha(#e01b24, 0.10);
  border-left: 3px solid #e01b24;
  border-radius: 8px;
  padding: 7px 10px;
}
.vp-callout-retry {
  background-color: alpha(#e5a50a, 0.13);
  border-left: 3px solid #e5a50a;
  border-radius: 8px;
  padding: 7px 10px;
}
.vp-stage-btn { padding: 4px 6px; border-radius: 8px; background-color: transparent; font-weight: 400; }
.vp-stage-btn:hover { background-color: alpha(@window_fg_color, 0.07); }
.vp-stage-btn:active { background-color: alpha(@window_fg_color, 0.13); }
.vp-pop-err { background-color: alpha(#e01b24, 0.12); border-left: 3px solid #e01b24; border-radius: 6px; padding: 7px 10px; }
.vp-pop-cmd { background-color: alpha(@window_fg_color, 0.06); border-radius: 6px; padding: 6px 8px; font-family: monospace; font-size: 11px; }
"""


def ensure_pipeline_css() -> None:
    global _CSS_LOADED
    if _CSS_LOADED:
        return
    display = Gdk.Display.get_default()
    if display is None:
        return
    provider = Gtk.CssProvider()
    provider.load_from_string(_PIPELINE_CSS)
    Gtk.StyleContext.add_provider_for_display(display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    _CSS_LOADED = True
