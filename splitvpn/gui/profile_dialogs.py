"""Add/delete VPN profile dialogs and .conf/.ovpn profile file importer."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from gi.repository import Adw, Gio, Gtk

from ..config import DEFAULT_ESP, DEFAULT_IKE, PROFILE_NAME_RE, rebuild_subnets_from_lists
from ..providers.openvpn import parse_and_sanitize_ovpn
from ..providers.wireguard import parse_wg_conf


def show_add_profile_dialog(win: Any) -> None:
    dlg = Adw.AlertDialog(heading="New VPN Profile", body="Enter a lowercase slug ID (letters, digits, hyphen/underscore).")
    entry = Gtk.Entry(placeholder_text="e.g. cloud-prod")
    dlg.set_extra_child(entry)
    dlg.add_response("cancel", "Cancel")
    dlg.add_response("create", "Create")
    dlg.set_response_appearance("create", Adw.ResponseAppearance.SUGGESTED)

    def _resp(_d: Adw.AlertDialog, resp_id: str) -> None:
        if resp_id != "create":
            return
        slug = entry.get_text().strip().lower()
        if not PROFILE_NAME_RE.match(slug) or slug in win.cfg["profiles"] or slug == "global":
            win._show_error_dialog("Invalid Name", f"Profile ID '{slug}' is invalid or already exists.")
            return
        used_units = {int(p["unit"]) for p in win.cfg["profiles"].values()}
        next_unit = next(u for u in range(10, 1000) if u not in used_units)
        win._collect_profile_editor_into_cfg()
        win.cfg["profiles"][slug] = {
            "label": slug.replace("-", " ").title(), "protocol": "l2tp", "enabled": True, "default_connect": False,
            "server": "198.51.100.1", "username": "", "unit": next_unit, "subnets": [], "primary_subnets": [], "extra_subnets": [],
            "cross_routes": [], "custom_routes": [], "nat_map": None, "mangle_rules": [],
            "options": {"ipsec_enabled": True, "ike": DEFAULT_IKE, "esp": DEFAULT_ESP}, "credentials_configured": False,
        }
        win.selected_profile = slug
        win.rebuild_profiles_tab()

    dlg.connect("response", _resp)
    dlg.present(win)


def delete_selected_profile(win: Any) -> None:
    if len(win.cfg["profiles"]) <= 1:
        return
    pkey = win.selected_profile
    win.cfg["profiles"].pop(pkey, None)
    for p in win.cfg["profiles"].values():
        p["cross_routes"] = [cr for cr in p.get("cross_routes", []) if cr.get("target_profile") != pkey]
    win.selected_profile = next(iter(win.cfg["profiles"].keys()))
    win.rebuild_profiles_tab()


def import_profile_file_dialog(win: Any, proto: str) -> None:
    dlg = Gtk.FileDialog(title=f"Select {proto.upper()} configuration file")

    def _opened(fd: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
        try:
            gfile = fd.open_finish(res)
        except Exception:
            return
        path = gfile.get_path()
        if not path:
            return
        try:
            raw = Path(path).read_text(encoding="utf-8", errors="replace")
            win._collect_profile_editor_into_cfg()
            pkey = win.selected_profile
            prof, sec = win.cfg["profiles"][pkey], win.secret_drafts.setdefault(pkey, {})
            if proto == "wireguard":
                parsed = parse_wg_conf(raw)
                if parsed["server"]:
                    prof["server"] = parsed["server"]
                if parsed["primary_subnets"]:
                    prof["primary_subnets"] = parsed["primary_subnets"]
                    rebuild_subnets_from_lists(prof)
                prof["options"].update(parsed["options"])
                sec.update({k: v for k, v in parsed["secrets"].items() if v})
            else:
                parsed = parse_and_sanitize_ovpn(raw)
                if parsed["server"]:
                    prof["server"] = parsed["server"]
                prof["options"].update(parsed["options"])
                sec["ovpn_config"] = parsed["sanitized_ovpn"]
            win.rebuild_profiles_tab()
            win._toast(f"Imported {Path(path).name} safely")
        except Exception as exc:
            win._show_error_dialog("Import Failed", str(exc))

    dlg.open(win, None, _opened)
