"""Profiles, Cross-Routes, Custom Routes & Mangle window mixin handlers."""

from __future__ import annotations

from typing import Any, Callable
from gi.repository import Adw, Gtk

from .cross_route_dialog import show_add_cross_route_dialog
from .mangle_ui import add_mangle_rule, build_mangle_editor_row, read_mangle_editor, remove_mangle_rule
from .profile_dialogs import delete_selected_profile, import_profile_file_dialog, show_add_profile_dialog
from .profiles_collect import collect_profile_editor
from .profiles_tab import build_profiles_tab


class ProfilesMixin:
    def _collect_profile_editor_into_cfg(self) -> None:
        collect_profile_editor(self)

    def _read_mangle_editor(self, m_ed: dict[str, Any], default_profile: str) -> dict[str, Any]:
        return read_mangle_editor(m_ed, default_profile)

    def _build_mangle_editor_row(self, rule: dict[str, Any], on_remove: Callable[[], None]) -> tuple[Adw.ExpanderRow, dict[str, Any]]:
        return build_mangle_editor_row(rule, on_remove)

    def rebuild_profiles_tab(self) -> None:
        build_profiles_tab(self)

    def _on_select_profile(self, _btn: Gtk.Button, pkey: str) -> None:
        self._collect_profile_editor_into_cfg()
        self.selected_profile = pkey
        self.rebuild_profiles_tab()

    def _on_protocol_combo_changed(self, row: Adw.ComboRow, _pspec: Any) -> None:
        ed = self._profile_editors
        if ed and ed["protocol_keys"][row.get_selected()] != ed.get("rendered_protocol", self.cfg["profiles"][ed["profile_key"]]["protocol"]):
            self._collect_profile_editor_into_cfg()
            self.rebuild_profiles_tab()

    def _on_add_profile_dialog(self, _btn: Gtk.Button) -> None:
        show_add_profile_dialog(self)

    def _on_delete_profile(self, _btn: Gtk.Button) -> None:
        delete_selected_profile(self)

    def _on_import_profile_file(self, proto: str) -> None:
        import_profile_file_dialog(self, proto)

    def _on_add_cross_route(self, _btn: Any) -> None:
        show_add_cross_route_dialog(self)

    def _on_remove_cross_route(self, idx: int) -> None:
        self._collect_profile_editor_into_cfg()
        crs = self.cfg["profiles"][self.selected_profile].get("cross_routes", [])
        if 0 <= idx < len(crs):
            crs.pop(idx)
        self._rebuild_preserving_scroll("profiles", self.rebuild_profiles_tab)

    def _on_add_custom_route(self, _btn: Gtk.Button) -> None:
        self._collect_profile_editor_into_cfg()
        self.cfg["profiles"][self.selected_profile].setdefault("custom_routes", []).append({"enabled": True, "cidr": "10.99.0.0/24", "metric": 100, "table": "main", "via": None})
        self._rebuild_preserving_scroll("profiles", self.rebuild_profiles_tab, lambda: self._expand_last_editor_row(self._profile_editors, "custom_route_rows"))

    def _on_add_tunnel_subnet(self, _btn: Gtk.Button) -> None:
        self._collect_profile_editor_into_cfg()
        self.cfg["profiles"][self.selected_profile].setdefault("subnets", []).append({"enabled": True, "cidr": "10.0.0.0/24", "role": "primary", "metric": None})
        self._rebuild_preserving_scroll("profiles", self.rebuild_profiles_tab, lambda: self._expand_last_editor_row(self._profile_editors, "subnet_rows"))

    def _on_remove_tunnel_subnet(self, idx: int) -> None:
        self._collect_profile_editor_into_cfg()
        subs = self.cfg["profiles"][self.selected_profile].get("subnets", [])
        if 0 <= idx < len(subs):
            subs.pop(idx)
        self._rebuild_preserving_scroll("profiles", self.rebuild_profiles_tab)

    def _on_remove_custom_route(self, idx: int) -> None:
        self._collect_profile_editor_into_cfg()
        crs = self.cfg["profiles"][self.selected_profile].get("custom_routes", [])
        if 0 <= idx < len(crs):
            crs.pop(idx)
        self._rebuild_preserving_scroll("profiles", self.rebuild_profiles_tab)

    def _on_add_mangle_rule(self, *, profile_scoped: bool) -> None:
        add_mangle_rule(self, profile_scoped=profile_scoped)

    def _on_remove_mangle_rule(self, idx: int, *, profile_scoped: bool) -> None:
        remove_mangle_rule(self, idx, profile_scoped=profile_scoped)
