"""Configuration validation, persistence, and provider sync."""

from __future__ import annotations

from typing import Any

from ..config import iface_for_profile, load_config, load_secrets, save_config, save_secrets, validate_config
from ..logger import log_entry
from ..providers import get_provider, l2tp, openvpn, pptp
from .cross_sync import sync_cross_muted_from_config_diff
from .env import detect_environment, is_profile_alive
from .routes_sync import sync_routes_locked
from .runtime_state import _update_desired_profiles, get_desired_profiles
from .state import CTRL_LOCK_FILE, _eng, _get_iface_addr, _lock, _rt_dir


def _apply_full_config_locked(payload: dict[str, Any], replace_secrets: bool = False) -> dict[str, Any]:
    """Validate, persist config + secrets, materialize providers & sync routes (caller holds lock)."""
    eng = _eng()
    load_c = getattr(eng, "load_config", load_config)
    load_s = getattr(eng, "load_secrets", load_secrets)
    save_c = getattr(eng, "save_config", save_config)
    save_s = getattr(eng, "save_secrets", save_secrets)
    env_fn = getattr(eng, "detect_environment", detect_environment)
    sync_fn = getattr(eng, "sync_routes_locked", sync_routes_locked)
    get_des_fn = getattr(eng, "get_desired_profiles", get_desired_profiles)
    upd_des_fn = getattr(eng, "_update_desired_profiles", _update_desired_profiles)
    l2tp_mod = getattr(eng, "l2tp", l2tp)
    ovpn_mod = getattr(eng, "openvpn", openvpn)
    pptp_mod = getattr(eng, "pptp", pptp)

    current_cfg = load_c()
    validated_cfg = validate_config(payload.get("config") or current_cfg)
    names = list(validated_cfg["profiles"].keys())
    current_secrets = load_s(profile_names=names)

    inc_sec = payload.get("secrets")
    merged_sec: dict[str, dict[str, str]] = {}
    for name in names:
        prev = {} if replace_secrets else current_secrets.get(name, {})
        inc = (inc_sec or {}).get(name, {}) if isinstance(inc_sec, dict) else {}
        prof = validated_cfg["profiles"][name]
        ruser = str(inc.get("username") if (replace_secrets and "username" in inc) else (inc.get("username") or prof.get("username") or prev.get("username", ""))).strip()
        merged_sec[name] = {
            "username": ruser,
            "password": str(inc.get("password") or prev.get("password", "")),
            "psk": str(inc.get("psk") or prev.get("psk", "")),
            "wg_private_key": str(inc.get("wg_private_key") or prev.get("wg_private_key", "")).strip(),
            "wg_preshared_key": str(inc.get("wg_preshared_key") or prev.get("wg_preshared_key", "")).strip(),
            "ovpn_config": str(inc.get("ovpn_config") or prev.get("ovpn_config", "")),
        }
        prof["username"] = ruser
        prof["credentials_configured"] = get_provider(prof["protocol"]).credentials_ready(prof, merged_sec[name])[0]

    alive_fn = getattr(eng, "is_profile_alive", is_profile_alive)
    sync_cross_muted_from_config_diff(current_cfg, validated_cfg, {n for n, p in current_cfg["profiles"].items() if alive_fn(n, p)[0]})
    saved_cfg = save_c(validated_cfg)
    saved_sec = save_s(merged_sec, names)
    env = env_fn(saved_cfg)
    left_ip = env["uplink"].src if env["uplink"] else None
    any_l2tp = any(_get_iface_addr(iface_for_profile(p))[0] is not None for p in saved_cfg["profiles"].values() if p["protocol"] == "l2tp")

    l2tp_mod.sync_system_configs(saved_cfg, saved_sec, left_ip=left_ip, any_l2tp_up=any_l2tp)
    ovpn_mod.sync_system_configs(saved_cfg, saved_sec)
    pptp_mod.sync_system_configs(saved_cfg, saved_sec)

    stale = [d for d in get_des_fn() if d not in validated_cfg["profiles"] or not validated_cfg["profiles"][d]["enabled"]]
    if stale:
        upd_des_fn(remove=stale)
    sync_fn(saved_cfg)
    log_entry("INFO", "config", f"Applied configuration ({len(saved_cfg['profiles'])} profiles)")
    return saved_cfg


def apply_full_config(payload: dict[str, Any]) -> dict[str, Any]:
    with _lock(_rt_dir() / CTRL_LOCK_FILE.name):
        return _apply_full_config_locked(payload, replace_secrets=False)
