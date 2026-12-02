#!/bin/bash
set -euo pipefail

PURGE="no"
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE="yes" ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root (e.g. sudo bash $0)." >&2
    exit 1
fi

echo "==> Stopping watchdog & disconnecting active tunnels..."
systemctl stop splitvpn-watchdog.service >/dev/null 2>&1 || true
systemctl disable splitvpn-watchdog.service >/dev/null 2>&1 || true
/usr/local/bin/splitvpn-ctl down all >/dev/null 2>&1 || true

rm -f /etc/systemd/system/splitvpn-watchdog.service
systemctl daemon-reload

rm -f /usr/local/bin/splitvpn /usr/local/bin/splitvpn-ctl /usr/local/bin/splitvpn-admin /usr/local/bin/splitvpn-gui /usr/local/bin/splitvpn-tray
rm -f /etc/ppp/ip-up.d/99-splitvpn /etc/ppp/ip-down.d/99-splitvpn
rm -f /etc/ppp/options.splitvpn.l2tp.* /etc/ppp/peers/splitvpn-pptp-*
rm -f /etc/ipsec.d/splitvpn.conf /etc/ipsec.d/splitvpn.secrets
rm -f /etc/polkit-1/rules.d/50-splitvpn.rules /usr/share/polkit-1/actions/io.github.splitvpn.Manager.policy
rm -f /usr/lib/tmpfiles.d/splitvpn.conf
rm -f /usr/share/applications/io.github.splitvpn.Manager.desktop /etc/xdg/autostart/splitvpn-tray.desktop
rm -f /usr/share/icons/hicolor/scalable/apps/io.github.splitvpn.Manager.svg
rm -f /usr/share/icons/hicolor/scalable/status/splitvpn*.svg
rm -rf /opt/splitvpn

TARGET_UID="${PKEXEC_UID:-${SUDO_UID:-}}"
if [ -n "$TARGET_UID" ] && [ "$TARGET_UID" != "0" ]; then
    TARGET_USER="$(id -nu "$TARGET_UID" 2>/dev/null || true)"
    if [ -n "$TARGET_USER" ]; then
        TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
        rm -rf "$TARGET_HOME/.local/share/gnome-shell/extensions/splitvpn@local.extension"
        rm -f "$TARGET_HOME/.config/autostart/splitvpn-tray.desktop"
        DESKTOP_DIR="$(su - "$TARGET_USER" -c 'xdg-user-dir DESKTOP 2>/dev/null' || true)"
        [ -z "$DESKTOP_DIR" ] && DESKTOP_DIR="$TARGET_HOME/Desktop"
        rm -f "$DESKTOP_DIR/io.github.splitvpn.Manager.desktop"
    fi
fi

if [ "$PURGE" = "yes" ]; then
    rm -rf /etc/splitvpn /var/log/splitvpn /run/splitvpn
    echo "==> Purged configuration and logs."
fi

echo "==> SplitRoute VPN uninstalled."
