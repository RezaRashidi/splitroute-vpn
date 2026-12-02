"""Markup escaping, background privileged runner & box helpers."""

from __future__ import annotations

import os
import subprocess
import threading
from typing import Any, Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import GLib, Gtk  # noqa: E402

from .constants import _gui_pkg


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
    sp = getattr(_gui_pkg(), "subprocess", subprocess)

    def _worker() -> None:
        try:
            res = sp.run(full_cmd, input=stdin_text, capture_output=True, text=True, timeout=320)
            GLib.idle_add(on_done, res)
        except Exception as exc:
            GLib.idle_add(on_done, exc)

    threading.Thread(target=_worker, daemon=True).start()


def _clear_box(box: Gtk.Box) -> None:
    child = box.get_first_child()
    while child is not None:
        nxt = child.get_next_sibling()
        box.remove(child)
        child = nxt


def _split_csv(text: str) -> list[str]:
    return [tok.strip() for tok in text.replace("\n", ",").split(",") if tok.strip()]
