"""Live per-profile connection step tracing for visual pipeline diagnostics."""

from __future__ import annotations

import time
from typing import Any

from .state import _load_json_dict  # noqa: F401
from .trace_ctx import clear_trace_stage, mutate_traces, record_step_detail, set_trace_stage

STAGE_DEFS: dict[str, list[tuple[str, str]]] = {
    k: [("preflight", "Preflight"), ("bypass", b), ("handshake", h), ("iface", i), ("routes", "Routes")]
    for k, b, h, i in (
        ("l2tp_ipsec", "Bypass", "IPsec SA", "L2TP / PPP"), ("l2tp_plain", "Bypass & NAT", "xl2tpd Dial", "PPP Link"),
        ("wireguard", "Bypass", "WG Config", "wg Link"), ("openvpn", "Bypass", "Daemon TLS", "tun Link"), ("pptp", "Bypass", "PPTP Call", "PPP Link"),
    )
}


def trace_key_for_profile(prof: dict[str, Any]) -> str:
    proto = str(prof.get("protocol", "l2tp")).lower()
    if proto == "l2tp":
        return "l2tp_ipsec" if prof.get("options", {}).get("ipsec_enabled", True) else "l2tp_plain"
    return proto if proto in STAGE_DEFS else "wireguard"


def init_connect_trace(name: str, prof: dict[str, Any]) -> None:
    def _apply(traces: dict[str, Any]) -> None:
        wd = (traces.get(name) or {}).get("pending_wd") or {}
        fwd = wd if (time.time() - float(wd.get("ts", 0))) < 5.0 else {}
        note = fwd.get("note") or (f"Watchdog reconnect attempt {fwd['attempt']}/{fwd['max_retries']}" if fwd.get("attempt") else None)
        traces[name] = {
            "state": "running", "retries": 1 if fwd.get("attempt") else 0, "retry_notes": [note] if note else [],
            "wd_attempt": fwd.get("attempt"), "wd_max": fwd.get("max_retries"),
            "failed_step": None, "failed_label": None, "error": None, "started_at": time.time(), "finished_at": None,
            "steps": [{"id": s, "label": l, "status": "pending", "detail": "", "logs": [], "error": None} for s, l in STAGE_DEFS[trace_key_for_profile(prof)]],
        }
    mutate_traces(_apply)


def update_connect_step(name: str, step_id: str, status: str, detail: str = "", *, retry_note: str | None = None) -> None:
    if status == "running":
        set_trace_stage((name,), step_id)
    def _apply(traces: dict[str, Any]) -> None:
        tr = traces.get(name)
        if not tr:
            return
        label = step_id
        for st in tr.get("steps", []):
            if st["id"] == step_id:
                st["status"], st["detail"], label = status, detail, st["label"]
                record_step_detail(st, status, detail)
                break
        if retry_note:
            tr["retries"] = int(tr.get("retries", 0)) + 1
            tr.setdefault("retry_notes", []).append(retry_note)
        if status == "failed":
            tr.update({"state": "failed", "failed_step": step_id, "failed_label": label, "error": detail, "finished_at": time.time()})
    mutate_traces(_apply)


def mark_watchdog_retry(name: str, attempt: int, max_retries: int, *, note: str | None = None) -> None:
    def _apply(traces: dict[str, Any]) -> None:
        tr = traces.setdefault(name, {"state": "retry", "steps": [], "retry_notes": []})
        tr["pending_wd"] = {"attempt": attempt, "max_retries": max_retries, "note": note, "ts": time.time()}
        tr["wd_attempt"], tr["wd_max"] = attempt, max_retries
    mutate_traces(_apply)


def finalize_connect_trace(name: str, ok: bool, detail: str = "") -> None:
    clear_trace_stage()
    def _apply(traces: dict[str, Any]) -> None:
        tr = traces.get(name)
        if not tr:
            return
        tr.pop("pending_wd", None)
        tr["finished_at"] = time.time()
        if not ok:
            tr["state"], tr["error"] = "failed", tr.get("error") or detail or None
            return
        tr.update({"state": "connected", "error": None, "failed_step": None, "failed_label": None})
        for st in tr.get("steps", []):
            if st["id"] == "routes" and st["status"] in ("pending", "running"):
                st["status"], st["detail"] = "ok", detail
                record_step_detail(st, "ok", detail)
            elif st["status"] == "pending":
                st["status"] = "skipped"
    mutate_traces(_apply)


def mark_trace_disconnected(name: str) -> None:
    mutate_traces(lambda traces: traces.pop(name, None))
