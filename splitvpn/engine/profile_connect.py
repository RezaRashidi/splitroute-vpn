"""Single-profile connection workflow helper."""

from __future__ import annotations

from typing import Any

from ..config import iface_for_profile
from ..deps import check_protocol_deps
from ..logger import emit_event, log_entry
from ..providers import get_provider
from .env import is_profile_alive
from .runtime_state import _record_runtime_state
from .state import _iface_exists
from .trace import update_connect_step


def _connect_single_profile(
    name: str, prof: dict[str, Any], sec: dict[str, str], cfg: dict[str, Any], uplink_src: str, resolved_map: dict[str, str],
) -> dict[str, Any]:
    update_connect_step(name, "preflight", "running", "Checking dependencies & credentials...")
    if not prof["enabled"]:
        update_connect_step(name, "preflight", "failed", "Profile is disabled")
        return {"ok": False, "error": "Profile is disabled"}
    dep = check_protocol_deps(prof["protocol"])
    if not dep["installed"]:
        msg = f"Missing {prof['protocol']} binary ({', '.join(dep['missing_binaries'])}). Install via Settings or: {dep['manual_command']}"
        _record_runtime_state(errors={name: msg})
        update_connect_step(name, "preflight", "failed", msg)
        log_entry("ERROR", "deps", msg, profile=name)
        return {"ok": False, "error": msg}
    provider = get_provider(prof["protocol"])
    ready, reason = provider.credentials_ready(prof, sec)
    if not ready:
        _record_runtime_state(errors={name: reason})
        update_connect_step(name, "preflight", "failed", reason)
        log_entry("ERROR", "auth", reason, profile=name)
        return {"ok": False, "error": reason}
    update_connect_step(name, "preflight", "ok", "Deps & credentials ready")
    iface = iface_for_profile(prof)
    alive, cur_ip, _ = is_profile_alive(name, prof)
    if alive and cur_ip:
        _record_runtime_state(errors={name: None})
        update_connect_step(name, "handshake", "ok", "Already active")
        update_connect_step(name, "iface", "ok", f"{iface} ({cur_ip})")
        return {"ok": True, "iface": iface, "local_ip": cur_ip, "already_up": True}
    if _iface_exists(iface):
        try:
            provider.disconnect(name, prof)
        except Exception:
            pass
    try:
        res = provider.connect(name, prof, sec, cfg, uplink_src=uplink_src)
    except Exception as exc:
        res = {"ok": False, "error": str(exc)}
        update_connect_step(name, "handshake", "failed", str(exc))
        log_entry("ERROR", prof["protocol"], f"Connect failed: {exc}", profile=name)
    if res.get("ok"):
        update_connect_step(name, "routes", "running", "Applying kernel routes & NAT...")
        if res.get("resolved_ip"):
            resolved_map[prof["server"]] = res["resolved_ip"]
        _record_runtime_state(errors={name: None})
        emit_event("connected", f"Connected: {prof['label']}", f"{iface} • IP {res.get('local_ip')}", profile=name)
    else:
        _record_runtime_state(errors={name: res.get("error", "Connect failed")})
        emit_event("error", f"Failed: {prof['label']}", res.get("error", "Unknown error"), urgency="critical", profile=name)
    return res
