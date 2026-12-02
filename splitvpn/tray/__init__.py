"""Desktop-agnostic System Tray Icon package facade."""

from __future__ import annotations

from ..config import RUNTIME_DIR, load_config
from ..desktop import tray_pid_file
from ..engine import get_status
from ..logger import EVENTS_FILE
from .icons import CTL_BIN, GUI_BIN, _resolve_icon_spec, _svg_to_argb_pixmaps, send_desktop_notification
from .menu_xml import DBUSMENU_XML
from .runner import main
from .service import SplitVpnTrayService
from .sni_xml import SNI_XML

__all__ = [
    "CTL_BIN", "DBUSMENU_XML", "EVENTS_FILE", "GUI_BIN", "RUNTIME_DIR",
    "SNI_XML", "SplitVpnTrayService", "_resolve_icon_spec", "_svg_to_argb_pixmaps",
    "get_status", "load_config", "main", "send_desktop_notification", "tray_pid_file",
]
