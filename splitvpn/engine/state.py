"""Runtime locks, state files, desired profile tracking, and interface helpers."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Iterator

from ..config import RUNTIME_DIR, STATE_STAMP_FILE, atomic_write_text
from ..logger import run_logged
from ..net import parse_iface_ipv4

CTRL_LOCK_FILE = RUNTIME_DIR / "ctrl.lock"
ROUTES_LOCK_FILE = RUNTIME_DIR / "routes.lock"
BYPASS_STATE_FILE = RUNTIME_DIR / "bypass.json"
RUNTIME_STATE_FILE = RUNTIME_DIR / "runtime-state.json"
TRACKED_PREFS_FILE = RUNTIME_DIR / "tracked-prefs.json"


def _eng() -> Any:
    return sys.modules.get("splitvpn.engine")


def _rt_dir() -> Path:
    return Path(getattr(_eng(), "RUNTIME_DIR", RUNTIME_DIR))


@contextlib.contextmanager
def _lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _touch_state_stamp() -> None:
    if os.geteuid() != 0:
        return
    rt = _rt_dir()
    rt.mkdir(parents=True, exist_ok=True)
    os.chmod(rt, 0o755)
    atomic_write_text(rt / STATE_STAMP_FILE.name, f"{time.time():.6f}\n", mode=0o644)


def _iface_exists(iface: str) -> bool:
    return Path(f"/sys/class/net/{iface}").exists()


def _pid_running(pid: int) -> bool:
    return pid > 0 and Path(f"/proc/{pid}").exists()


def _get_iface_addr(iface: str) -> tuple[str | None, str | None]:
    if not _iface_exists(iface):
        return None, None
    res = run_logged(["ip", "-4", "-o", "addr", "show", "dev", iface], check=False, log_success=False)
    return parse_iface_ipv4(res.stdout) if res.returncode == 0 else (None, None)


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _load_tracked_prefs(routing: dict[str, Any]) -> set[int]:
    defaults = {int(routing.get(k, d)) for k, d in (("bypass_rule_pref", 8890), ("nat_rule_pref", 8900), ("subnet_rule_pref", 8910))}
    raw = _load_json_dict(_rt_dir() / TRACKED_PREFS_FILE.name).get("prefs", [])
    return defaults | {int(p) for p in raw if isinstance(p, int)}


def _save_tracked_prefs(prefs: set[int]) -> None:
    if os.geteuid() == 0:
        atomic_write_text(_rt_dir() / TRACKED_PREFS_FILE.name, json.dumps({"prefs": sorted(prefs)}) + "\n", mode=0o644)
