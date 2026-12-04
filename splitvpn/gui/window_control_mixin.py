"""Control & Logs tab window mixin handlers."""

from __future__ import annotations

from typing import Any
from gi.repository import Gtk

from .control_actions import ctl_action, render_verify_results, run_verify_bg
from .control_tab import build_control_tab, update_pipeline_section
from .logs_tab import build_logs_tab, copy_logs_to_clipboard, on_log_auto_toggled, refresh_logs_view


class ControlAndLogsMixin:
    def rebuild_control_tab(self) -> None:
        self._rebuild_preserving_scroll("control", lambda: build_control_tab(self))

    def update_pipeline_only(self) -> None:
        update_pipeline_section(self)

    def _on_tunnel_switch(self, _sw: Gtk.Switch, state: bool, name: str) -> bool:
        if self._busy_toggle:
            return False
        self._ctl_action(["up" if state else "down", name], f"{name} {'connected' if state else 'disconnected'}")
        return True

    def _on_cross_switch(self, _sw: Gtk.Switch, state: bool, profile: str, cross_id: str) -> bool:
        if self._busy_toggle:
            return False
        self._ctl_action(["set-cross", profile, cross_id, "1" if state else "0"], f"Cross-route {cross_id} {'enabled' if state else 'disabled'}")
        return True

    def _ctl_action(self, args: list[str], ok_msg: str) -> None:
        ctl_action(self, args, ok_msg)

    def _on_verify_clicked(self, _btn: Gtk.Button) -> None:
        run_verify_bg(self)

    def _render_verify_results(self, out: dict[str, Any]) -> None:
        render_verify_results(self, out)

    def _build_logs_tab(self) -> None:
        build_logs_tab(self)

    def _on_log_auto_toggled(self, btn: Gtk.CheckButton) -> None:
        on_log_auto_toggled(self, btn)

    def _auto_log_tick(self) -> bool:
        if self.view_stack.get_visible_child_name() == "logs":
            self.refresh_logs_view()
        return self.log_auto_sw.get_active()

    def refresh_logs_view(self) -> None:
        refresh_logs_view(self)

    def _on_copy_logs(self, _btn: Gtk.Button) -> None:
        copy_logs_to_clipboard(self)
