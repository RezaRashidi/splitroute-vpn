#!/bin/bash
set -euo pipefail

# SplitRoute VPN installer — skips automatic apt-get package installation.
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/splitvpn"
MIGRATE_V1="auto"
INSTALL_GNOME="auto"
INSTALL_SHORTCUT="auto"

for arg in "$@"; do
    case "$arg" in
        --migrate-v1) MIGRATE_V1="yes" ;;
        --no-migrate) MIGRATE_V1="no" ;;
        --no-gnome-ext) INSTALL_GNOME="no" ;;
        --no-desktop-shortcut) INSTALL_SHORTCUT="no" ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root (e.g. sudo bash $0 $*) or via pkexec." >&2
    exit 1
fi

echo "==> Installing SplitRoute VPN into $INSTALL_DIR (no automatic apt-get runs)..."
mkdir -p "$INSTALL_DIR" /etc/splitvpn /etc/splitvpn/ovpn /var/log/splitvpn /run/splitvpn
chmod 0755 /etc/splitvpn /var/log/splitvpn /run/splitvpn
chmod 0700 /etc/splitvpn/ovpn

rm -rf "$INSTALL_DIR/splitvpn" "$INSTALL_DIR/scripts" "$INSTALL_DIR/icons"
cp -a "$SRC_DIR/splitvpn" "$INSTALL_DIR/splitvpn"
cp -a "$SRC_DIR/scripts" "$INSTALL_DIR/scripts"
cp -a "$SRC_DIR/icons" "$INSTALL_DIR/icons"
chown -R root:root "$INSTALL_DIR"
chmod -R go-w "$INSTALL_DIR"
chmod +x "$INSTALL_DIR/scripts/ppp-ip-up" "$INSTALL_DIR/scripts/ppp-ip-down"

source "$SRC_DIR/scripts/lib/write_wrappers.sh"
source "$SRC_DIR/scripts/install/migrate_v1.sh"
source "$SRC_DIR/scripts/install/desktop_user.sh"

install_wrappers ""

mkdir -p /etc/ppp/ip-up.d /etc/ppp/ip-down.d
install -m 0755 "$INSTALL_DIR/scripts/ppp-ip-up" /etc/ppp/ip-up.d/99-splitvpn
install -m 0755 "$INSTALL_DIR/scripts/ppp-ip-down" /etc/ppp/ip-down.d/99-splitvpn

mkdir -p /usr/share/icons/hicolor/scalable/apps /usr/share/icons/hicolor/scalable/status /usr/share/applications /etc/xdg/autostart
install -m 0644 "$INSTALL_DIR/icons/io.github.splitvpn.Manager.svg" /usr/share/icons/hicolor/scalable/apps/io.github.splitvpn.Manager.svg
for ic in splitvpn.svg splitvpn-connected.svg splitvpn-disconnected.svg splitvpn-error.svg; do
    install -m 0644 "$INSTALL_DIR/icons/$ic" "/usr/share/icons/hicolor/scalable/status/$ic"
done
install -m 0644 "$SRC_DIR/packaging/io.github.splitvpn.Manager.desktop" /usr/share/applications/io.github.splitvpn.Manager.desktop
install -m 0644 "$SRC_DIR/packaging/splitvpn-tray.desktop" /etc/xdg/autostart/splitvpn-tray.desktop
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications >/dev/null 2>&1 || true

install -m 0644 "$SRC_DIR/packaging/io.github.splitvpn.Manager.policy" /usr/share/polkit-1/actions/io.github.splitvpn.Manager.policy
install -m 0644 "$SRC_DIR/packaging/50-splitvpn.rules" /etc/polkit-1/rules.d/50-splitvpn.rules
install -m 0644 "$SRC_DIR/packaging/splitvpn.tmpfiles.conf" /usr/lib/tmpfiles.d/splitvpn.conf
systemd-tmpfiles --create /usr/lib/tmpfiles.d/splitvpn.conf >/dev/null 2>&1 || true

install -m 0644 "$SRC_DIR/packaging/splitvpn-watchdog.service" /etc/systemd/system/splitvpn-watchdog.service
systemctl daemon-reload
systemctl enable splitvpn-watchdog.service

migrate_v1_if_needed "$INSTALL_DIR" "$MIGRATE_V1"

if [ ! -f /etc/splitvpn/config.json ]; then
    cp "$SRC_DIR/config.example.json" /etc/splitvpn/config.json
    chmod 0644 /etc/splitvpn/config.json
fi

echo "==> Applying SplitRoute configuration & syncing routes..."
/usr/local/bin/splitvpn-admin apply >/dev/null 2>&1 || true
for prof in $RESTORE_PROFILES; do
    echo "==> Reconnecting migrated profile: $prof"
    /usr/local/bin/splitvpn-ctl up "$prof" >/dev/null 2>&1 || true
done
systemctl restart splitvpn-watchdog.service

install_user_desktop "$SRC_DIR" "$INSTALL_DIR" "$INSTALL_SHORTCUT" "$INSTALL_GNOME"
echo "==> Checking protocol dependency availability (install on demand if needed):"
/usr/local/bin/splitvpn deps check || true
echo "==> SplitRoute VPN installation complete."
