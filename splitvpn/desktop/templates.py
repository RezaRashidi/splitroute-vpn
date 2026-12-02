"""XDG path resolution and desktop entry templates for shortcuts & autostart."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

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


def desktop_entry_content() -> str:
    for candidate in (
        Path(__file__).resolve().parent.parent.parent / "packaging" / DESKTOP_ENTRY_NAME,
        Path("/usr/share/applications") / DESKTOP_ENTRY_NAME,
    ):
        if candidate.exists():
            return candidate.read_text(encoding="utf-8")
    return _DEFAULT_DESKTOP_ENTRY


def tray_autostart_content(enabled: bool) -> str:
    flag = "true" if enabled else "false"
    hidden = "false" if enabled else "true"
    return (
        "[Desktop Entry]\nType=Application\nName=SplitRoute VPN Tray\n"
        "Comment=System tray indicator and notifications for SplitRoute VPN\n"
        "Exec=/usr/local/bin/splitvpn-tray --autostart --replace\n"
        "Icon=io.github.splitvpn.Manager\nTerminal=false\nCategories=Network;System;\n"
        f"X-GNOME-Autostart-enabled={flag}\nX-GNOME-Autostart-Delay=2\n"
        f"X-KDE-autostart-phase=2\nX-MATE-Autostart-enabled={flag}\n"
        f"Hidden={hidden}\nNoDisplay=true\n"
    )
