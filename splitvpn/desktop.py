"""User-level XDG Desktop Shortcut and System Tray Autostart management."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

from .config import atomic_write_text, load_config

TRAY_BIN = "/usr/local/bin/splitvpn-tray"
DESKTOP_ENTRY_NAME = "io.github.splitvpn.Manager.desktop"
TRAY_AUTOSTART_NAME = "splitvpn-tray.desktop"

_DEFAULT_DESKTOP_ENTRY = """[Desktop Entry]
Type=Application
Name=SplitRoute VPN
GenericName=Multi-Protocol Split VPN Manager
Comment=Manage simultaneous L2TP, WireGuard, OpenVPN, and PPTP split-routed tunnels without disrupting proxy overlays or LANs
Exec=/usr/local/bin/splitvpn-gui
Icon=io.github.splitvpn.Manager
Terminal=false
Categories=Network;System;Settings;
Keywords=vpn;split;tunnel;l2tp;wireguard;openvpn;pptp;routing;
StartupNotify=true
StartupWMClass=io.github.splitvpn.Manager
"""


def resolve_desktop_dir(home: Path | None = None) -> Path:
    """Resolve the user's Desktop directory via xdg-user-dir with safe fallback."""
    if home is None and shutil.which("xdg-user-dir"):
        try:
            proc = subprocess.run(["xdg-user-dir", "DESKTOP"], capture_output=True, text=True, check=False, timeout=2)
            out = proc.stdout.strip()
            if proc.returncode == 0 and out:
                return Path(out)
        except Exception:
            pass
    return (home or Path.home()) / "Desktop"


def resolve_autostart_dir(home: Path | None = None) -> Path:
    """Resolve XDG autostart directory (~/.config/autostart)."""
    if home is None:
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        if xdg_cfg:
            return Path(xdg_cfg) / "autostart"
    return (home or Path.home()) / ".config" / "autostart"


def _desktop_entry_content() -> str:
    for candidate in (
        Path(__file__).resolve().parent.parent / "packaging" / DESKTOP_ENTRY_NAME,
        Path("/usr/share/applications") / DESKTOP_ENTRY_NAME,
    ):
        if candidate.exists():
            return candidate.read_text(encoding="utf-8")
    return _DEFAULT_DESKTOP_ENTRY


def _tray_autostart_content(enabled: bool) -> str:
    flag = "true" if enabled else "false"
    hidden = "false" if enabled else "true"
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=SplitRoute VPN Tray\n"
        "Comment=System tray indicator and notifications for SplitRoute VPN\n"
        "Exec=/usr/local/bin/splitvpn-tray --autostart --replace\n"
        "Icon=io.github.splitvpn.Manager\n"
        "Terminal=false\n"
        "Categories=Network;System;\n"
        f"X-GNOME-Autostart-enabled={flag}\n"
        "X-GNOME-Autostart-Delay=2\n"
        "X-KDE-autostart-phase=2\n"
        f"X-MATE-Autostart-enabled={flag}\n"
        f"Hidden={hidden}\n"
        "NoDisplay=true\n"
    )


def _mark_gio_trusted(path: Path) -> None:
    if not shutil.which("gio"):
        return
    try:
        subprocess.run(
            ["gio", "set", str(path), "metadata::trusted", "true"],
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
    except Exception:
        pass


def set_desktop_shortcut(enabled: bool, *, desktop_dir: Path | None = None) -> dict[str, Any]:
    """Create (0755 + GNOME metadata::trusted) or remove the Desktop shortcut."""
    target_dir = desktop_dir or resolve_desktop_dir()
    target = target_dir / DESKTOP_ENTRY_NAME
    if enabled:
        atomic_write_text(target, _desktop_entry_content(), mode=0o755)
        _mark_gio_trusted(target)
    else:
        target.unlink(missing_ok=True)
    return {"ok": True, "enabled": bool(enabled), "path": str(target)}


def set_user_autostart(enabled: bool, *, autostart_dir: Path | None = None) -> dict[str, Any]:
    """Write ~/.config/autostart/splitvpn-tray.desktop overriding system autostart cleanly."""
    target_dir = autostart_dir or resolve_autostart_dir()
    target = target_dir / TRAY_AUTOSTART_NAME
    atomic_write_text(target, _tray_autostart_content(bool(enabled)), mode=0o644)
    return {"ok": True, "enabled": bool(enabled), "path": str(target)}


def is_desktop_shortcut_installed(desktop_dir: Path | None = None) -> bool:
    return ((desktop_dir or resolve_desktop_dir()) / DESKTOP_ENTRY_NAME).exists()


def is_user_autostart_enabled(autostart_dir: Path | None = None) -> bool:
    target = (autostart_dir or resolve_autostart_dir()) / TRAY_AUTOSTART_NAME
    if target.exists():
        txt = target.read_text(encoding="utf-8", errors="replace").lower()
        if "hidden=true" in txt or "x-gnome-autostart-enabled=false" in txt:
            return False
        return True
    return (Path("/etc/xdg/autostart") / TRAY_AUTOSTART_NAME).exists()


def get_desktop_status(
    *,
    desktop_dir: Path | None = None,
    autostart_dir: Path | None = None,
) -> dict[str, Any]:
    d_dir = desktop_dir or resolve_desktop_dir()
    a_dir = autostart_dir or resolve_autostart_dir()
    return {
        "desktop_shortcut": is_desktop_shortcut_installed(d_dir),
        "shortcut_path": str(d_dir / DESKTOP_ENTRY_NAME),
        "autostart_enabled": is_user_autostart_enabled(a_dir),
        "autostart_path": str(a_dir / TRAY_AUTOSTART_NAME),
        "system_autostart_exists": (Path("/etc/xdg/autostart") / TRAY_AUTOSTART_NAME).exists(),
        "tray_running": is_tray_running(),
    }


def tray_pid_file() -> Path:
    """Return per-session PID file path for splitvpn-tray."""
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        return Path(xdg) / "splitvpn-tray.pid"
    return Path.home() / ".cache" / "splitvpn-tray.pid"


def _live_tray_pid(pid_file: Path | None = None) -> int | None:
    pf = pid_file or tray_pid_file()
    if not pf.exists():
        return None
    try:
        pid = int(pf.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    if pid <= 0:
        return None
    cmdline_file = Path(f"/proc/{pid}/cmdline")
    stat_file = Path(f"/proc/{pid}/stat")
    try:
        cmd = cmdline_file.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace")
        stat_txt = stat_file.read_text(encoding="utf-8", errors="replace")
        if "splitvpn.tray" not in cmd:
            return None
        if ") Z " in stat_txt:
            return None
        return pid
    except OSError:
        return None


def is_tray_running(pid_file: Path | None = None) -> bool:
    """Return True if a live splitvpn-tray process owns the session PID file."""
    return _live_tray_pid(pid_file) is not None


def ensure_tray_running(*, replace: bool = False) -> bool:
    """Spawn splitvpn-tray detached when tray.enabled is True and tray isn't running (or replace=True)."""
    try:
        cfg = load_config()
        if not cfg.get("tray", {}).get("enabled", True):
            return False
    except Exception:
        pass

    if not replace and is_tray_running():
        return False

    cmd = [TRAY_BIN] if Path(TRAY_BIN).exists() else [sys.executable, "-m", "splitvpn.tray"]
    if replace:
        cmd.append("--replace")
    subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return True


def stop_tray_process(pid_file: Path | None = None) -> bool:
    """Terminate the running splitvpn-tray process cleanly if active."""
    pid = _live_tray_pid(pid_file)
    if pid is None:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except OSError:
        return False
