"""Watchdog, desktop autostart, and system tray help definitions."""

from __future__ import annotations

WATCHDOG_TRAY_HELP: dict[str, tuple[str, str, str]] = {
    "wd_enabled": (
        "Enable Background Watchdog",
        "Runs the `splitvpn-watchdog` background monitor to track network interface changes and keep connected tunnels healthy.",
        "Tip: Keep enabled unless you want zero automatic route healing or reconnects.",
    ),
    "wd_switch": (
        "Auto-Reconnect on Network Switch",
        "Detects Wi-Fi/Ethernet switches (new gateway or IP), refreshes endpoint bypasses, and cleanly reconnects previously active tunnels.",
        "Scenario: Moving your laptop from office Ethernet to mobile hotspot keeps your active VPNs alive without manual off/on.",
    ),
    "wd_drop": (
        "Auto-Reconnect on Tunnel Drop",
        "Monitors active profiles and automatically retries connecting if ISP packet loss drops a tunnel unexpectedly.",
        "Tip: Only profiles currently marked active (`UP`) are retried; disconnected profiles stay off.",
    ),
    "wd_sleep_mon": (
        "Monitor System Sleep & Wake",
        "Subscribes to systemd-logind PrepareForSleep + CLOCK_BOOTTIME gap detection so suspend/resume is tracked accurately.",
        "Tracks whether wake resumed on the same network or a different Wi-Fi/LAN.",
    ),
    "wd_sleep_disc": (
        "Pause Active VPNs Before Sleep",
        "Holds a brief logind delay inhibitor before suspend to send clean tunnel hangups (StopCCN/exit) without clearing desired state.",
        "Prevents remote L2TP/IPsec servers from holding dead zombie sessions blocking quick reconnect after wake.",
    ),
    "wd_wake_reconn": (
        "Auto-Reconnect on System Wake",
        "Waits for physical network readiness on resume, compares against pre-sleep uplink, rebuilds bypasses/IPsec left IP, and restores active tunnels.",
        "Safely adapts if you sleep on office Wi-Fi and wake up on mobile hotspot or cafe Wi-Fi.",
    ),
    "wd_notify": (
        "Notify User on Network Events",
        "Sends desktop notification bubbles when networks switch, a tunnel drops/recovers, or Subnet Guard blocks a clash.",
        "Tip: Helpful to know immediately why a tunnel restarted during a flaky Wi-Fi handoff.",
    ),
    "wd_interval": (
        "Check Interval (sec)",
        "How often Watchdog performs periodic health checks in addition to instant `ip monitor` kernel link events.",
        "Tip: 10 seconds balances fast recovery with near-zero CPU usage.",
    ),
    "wd_retries": (
        "Max Reconnect Attempts",
        "Maximum consecutive auto-reconnect tries per tunnel during an outage before backing off.",
        "Scenario: Prevents endless retry spam when the remote server itself is down for maintenance.",
    ),
    "tray_enabled": (
        "Enable System Tray Icon",
        "Controls whether the StatusNotifierItem indicator runs for quick status and toggling.",
        "While ON, the tray starts automatically at login AND whenever you open the GUI (even if you previously hid/exited the tray icon). Turn OFF to stop and keep it hidden. Note: exiting the tray or closing GUI never disconnects active VPN tunnels.",
    ),
    "tray_autostart": (
        "Autostart Tray on Desktop Login",
        "Launches the tray icon automatically whenever you sign in to your desktop session (`~/.config/autostart/splitvpn-tray.desktop`).",
        "Syncs directly with your XDG user autostart entry on GNOME, KDE, XFCE, Cinnamon, and MATE.",
    ),
    "desktop_shortcut": (
        "Desktop Application Shortcut",
        "Places or removes the clickable `SplitRoute VPN` launcher icon directly on your Desktop folder (`io.github.splitvpn.Manager.desktop`).",
        "Automatically marks the shortcut trusted on GNOME so double-clicking opens SplitRoute VPN immediately.",
    ),
    "wd_boot": (
        "Auto-Connect Default Tunnels on Boot",
        "When ON, `splitvpn-watchdog.service` automatically brings up profiles that have 'Connect with All On' enabled as soon as network uplink comes online at system startup.",
        "Keep OFF if you prefer connecting manually from Tray/GUI after logging in.",
    ),
    "tray_notify": (
        "Show Desktop Notifications",
        "Allows the tray service to forward live event alerts (subnet conflict warnings, reconnects) to your desktop.",
        "Tip: Disable if you only want status changes visible in the Logs tab.",
    ),
    "tray_left": (
        "Left-Click Action",
        "Choose what happens when you left-click (or activate) the tray icon.",
        "Scenario: Set to `Open Manager Window` to pop open the UI, or `Toggle Target Profile` to flip your main tunnel in one click.",
    ),
    "tray_prof": (
        "Left-Click Target Profile",
        "Which VPN profile gets toggled when `Left-Click Action` is set to `Toggle Target Profile`.",
        "Scenario: Pick your daily primary datacenter profile here for one-click connect/disconnect.",
    ),
    "tray_mid": (
        "Middle-Click Action",
        "Action triggered when middle-clicking the tray icon (on desktops/panels supporting SecondaryActivate).",
        "Tip: Default `Toggle All Default Tunnels` gives instant one-click bulk on/off.",
    ),
    "tray_restart": (
        "Restart Tray Process",
        "Restarts `splitvpn-tray` immediately so saved tray settings or icon updates take effect without logging out.",
        "Tip: Click Save & Apply Settings first before restarting the tray process.",
    ),
}
