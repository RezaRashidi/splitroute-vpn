"""Main SplitVpnWindow class composing all 4 tabs and IO dialogs."""

from __future__ import annotations

from typing import Any
from gi.repository import Adw, Gtk

from .io_export import export_bundle_to_path, show_export_config_dialog
from .io_import import apply_import_bundle, show_import_config_dialog, show_import_preview_dialog
from .settings_actions import install_deps_action, restart_tray_action, save_and_apply_action, toggle_desktop_shortcut_action
from .settings_deps_mangle import collect_settings_editor
from .settings_tab import build_settings_tab
from .window_control_mixin import ControlAndLogsMixin
from .window_core import SplitVpnWindowCore
from .window_profiles_mixin import ProfilesMixin


class SplitVpnWindow(ControlAndLogsMixin, ProfilesMixin, SplitVpnWindowCore):
    """Main 4-tab window for SplitRoute VPN."""

    def _collect_settings_editor_into_cfg(self) -> None:
        collect_settings_editor(self)

    def rebuild_settings_tab(self) -> None:
        build_settings_tab(self)

    def _on_desktop_shortcut_toggled(self, sw: Gtk.Switch, state: bool) -> bool:
        return toggle_desktop_shortcut_action(self, sw, state)

    def _on_restart_tray(self, _btn: Gtk.Button) -> None:
        restart_tray_action(self)

    def _install_deps_action(self, target: str) -> None:
        install_deps_action(self, target)

    def _on_save_and_apply(self) -> None:
        save_and_apply_action(self)

    def _export_bundle_to_path(self, dest_path: str, validated_cfg: dict[str, Any], include_secrets: bool) -> None:
        export_bundle_to_path(self, dest_path, validated_cfg, include_secrets)

    def _on_export_config_dialog(self, _btn: Any) -> None:
        show_export_config_dialog(self)

    def _apply_import_bundle(self, raw_obj: dict[str, Any], mode: str, prof_count: int) -> None:
        apply_import_bundle(self, raw_obj, mode, prof_count)

    def _show_import_preview_dialog(self, raw_obj: dict[str, Any], meta: dict[str, Any], source_name: str) -> Adw.AlertDialog:
        return show_import_preview_dialog(self, raw_obj, meta, source_name)

    def _on_import_config_dialog(self, _btn: Any) -> None:
        show_import_config_dialog(self)
