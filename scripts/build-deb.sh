#!/bin/bash
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(/usr/bin/python3 -c "import re; print(re.search(r'__version__\s*=\s*\"([^\"]+)\"', open('$SRC_DIR/splitvpn/__init__.py').read()).group(1))")"
PKG_NAME="splitvpn"
OUT_DIR="$SRC_DIR/dist"
OUT_DEB="$OUT_DIR/${PKG_NAME}_${VERSION}_all.deb"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
STAGE="$WORK_DIR/${PKG_NAME}_${VERSION}_all"

mkdir -p \
    "$STAGE/DEBIAN" \
    "$STAGE/opt/splitvpn" \
    "$STAGE/usr/local/bin" \
    "$STAGE/etc/ppp/ip-up.d" \
    "$STAGE/etc/ppp/ip-down.d" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps" \
    "$STAGE/usr/share/icons/hicolor/scalable/status" \
    "$STAGE/usr/share/applications" \
    "$STAGE/etc/xdg/autostart" \
    "$STAGE/usr/share/polkit-1/actions" \
    "$STAGE/etc/polkit-1/rules.d" \
    "$STAGE/usr/lib/tmpfiles.d" \
    "$STAGE/etc/systemd/system"

# Copy application code & assets (without caches)
cp -a "$SRC_DIR/splitvpn" "$STAGE/opt/splitvpn/splitvpn"
find "$STAGE/opt/splitvpn/splitvpn" -type d -name "__pycache__" -exec rm -rf {} +
cp -a "$SRC_DIR/scripts" "$STAGE/opt/splitvpn/scripts"
cp -a "$SRC_DIR/icons" "$STAGE/opt/splitvpn/icons"
cp -a "$SRC_DIR/packaging" "$STAGE/opt/splitvpn/packaging"
cp -a "$SRC_DIR/gnome-extension" "$STAGE/opt/splitvpn/gnome-extension"
install -m 0644 "$SRC_DIR/config.example.json" "$STAGE/opt/splitvpn/config.example.json"
chmod 0755 "$STAGE/opt/splitvpn/scripts/"*

# CLI, Polkit CTL/Admin helpers, GUI, and Tray wrappers
cat >"$STAGE/usr/local/bin/splitvpn" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.cli "$@"
EOF

cat >"$STAGE/usr/local/bin/splitvpn-ctl" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.ctl "$@"
EOF

cat >"$STAGE/usr/local/bin/splitvpn-admin" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -c 'import sys; from splitvpn.ctl import main_admin; raise SystemExit(main_admin())' "$@"
EOF

cat >"$STAGE/usr/local/bin/splitvpn-gui" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.gui "$@"
EOF

cat >"$STAGE/usr/local/bin/splitvpn-tray" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.tray "$@"
EOF

chmod 0755 \
    "$STAGE/usr/local/bin/splitvpn" \
    "$STAGE/usr/local/bin/splitvpn-ctl" \
    "$STAGE/usr/local/bin/splitvpn-admin" \
    "$STAGE/usr/local/bin/splitvpn-gui" \
    "$STAGE/usr/local/bin/splitvpn-tray"

# PPP hooks
install -m 0755 "$SRC_DIR/scripts/ppp-ip-up" "$STAGE/etc/ppp/ip-up.d/99-splitvpn"
install -m 0755 "$SRC_DIR/scripts/ppp-ip-down" "$STAGE/etc/ppp/ip-down.d/99-splitvpn"

# Icons, Desktop entry, XDG Tray autostart
install -m 0644 "$SRC_DIR/icons/io.github.splitvpn.Manager.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/io.github.splitvpn.Manager.svg"
for ic in splitvpn.svg splitvpn-connected.svg splitvpn-disconnected.svg splitvpn-error.svg; do
    install -m 0644 "$SRC_DIR/icons/$ic" "$STAGE/usr/share/icons/hicolor/scalable/status/$ic"
done
install -m 0644 "$SRC_DIR/packaging/io.github.splitvpn.Manager.desktop" "$STAGE/usr/share/applications/io.github.splitvpn.Manager.desktop"
install -m 0644 "$SRC_DIR/packaging/splitvpn-tray.desktop" "$STAGE/etc/xdg/autostart/splitvpn-tray.desktop"

# Polkit, tmpfiles & systemd unit
install -m 0644 "$SRC_DIR/packaging/io.github.splitvpn.Manager.policy" "$STAGE/usr/share/polkit-1/actions/io.github.splitvpn.Manager.policy"
install -m 0644 "$SRC_DIR/packaging/50-splitvpn.rules" "$STAGE/etc/polkit-1/rules.d/50-splitvpn.rules"
install -m 0644 "$SRC_DIR/packaging/splitvpn.tmpfiles.conf" "$STAGE/usr/lib/tmpfiles.d/splitvpn.conf"
install -m 0644 "$SRC_DIR/packaging/splitvpn-watchdog.service" "$STAGE/etc/systemd/system/splitvpn-watchdog.service"

INSTALLED_KB="$(du -sk "$STAGE" | awk '{print $1}')"

cat >"$STAGE/DEBIAN/control" <<EOF
Package: $PKG_NAME
Version: $VERSION
Section: net
Priority: optional
Architecture: all
Installed-Size: $INSTALLED_KB
Maintainer: SplitRoute VPN Contributors <splitroute-vpn@users.noreply.github.com>
Depends: python3 (>= 3.10), python3-gi, gir1.2-gtk-4.0, gir1.2-adw-1, iproute2, iptables
Suggests: strongswan, xl2tpd, ppp, wireguard-tools, openvpn, pptp-linux
Description: Multi-protocol split-tunneling VPN manager for DevOps & Linux
 Run simultaneous L2TP/IPsec, WireGuard, OpenVPN, and PPTP tunnels
 without disrupting system routing, local LANs, or proxy overlays
 such as Clash/Mihomo, sing-box, and v2ray/xray. Includes desktop
 shortcut, XDG system tray icon, 1:1 NAT mapping, and network watchdog.
EOF

cat >"$STAGE/DEBIAN/conffiles" <<'EOF'
/etc/polkit-1/rules.d/50-splitvpn.rules
/etc/systemd/system/splitvpn-watchdog.service
EOF

cat >"$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/bash
set -e

if [ "$1" = "configure" ]; then
    mkdir -p /etc/splitvpn /etc/splitvpn/ovpn /var/log/splitvpn /run/splitvpn
    chmod 0755 /etc/splitvpn /var/log/splitvpn /run/splitvpn
    chmod 0700 /etc/splitvpn/ovpn

    if [ ! -f /etc/splitvpn/config.json ] && [ -f /opt/splitvpn/config.example.json ]; then
        cp /opt/splitvpn/config.example.json /etc/splitvpn/config.json
        chmod 0644 /etc/splitvpn/config.json
    fi

    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
    fi
    if command -v systemd-tmpfiles >/dev/null 2>&1; then
        systemd-tmpfiles --create /usr/lib/tmpfiles.d/splitvpn.conf >/dev/null 2>&1 || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable splitvpn-watchdog.service >/dev/null 2>&1 || true
    fi

    /usr/local/bin/splitvpn-admin apply >/dev/null 2>&1 || true
    if command -v systemctl >/dev/null 2>&1; then
        systemctl restart splitvpn-watchdog.service >/dev/null 2>&1 || true
    fi

    TARGET_UID="${PKEXEC_UID:-${SUDO_UID:-}}"
    TARGET_USER=""
    if [ -n "$TARGET_UID" ] && [ "$TARGET_UID" != "0" ]; then
        TARGET_USER="$(id -nu "$TARGET_UID" 2>/dev/null || true)"
    elif [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        TARGET_USER="$SUDO_USER"
        TARGET_UID="$(id -u "$TARGET_USER" 2>/dev/null || true)"
    fi
    if [ -n "$TARGET_USER" ]; then
        TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
        if [ -n "$TARGET_HOME" ] && [ -d "$TARGET_HOME" ]; then
            AUTOSTART_ON="$(PYTHONPATH=/opt/splitvpn /usr/bin/python3 -c 'from splitvpn.config import load_config; print("1" if load_config().get("tray", {}).get("autostart", True) else "0")' 2>/dev/null || echo "1")"
            AS_DIR="$TARGET_HOME/.config/autostart"
            mkdir -p "$AS_DIR"
            if [ "$AUTOSTART_ON" = "1" ]; then
                PYTHONPATH=/opt/splitvpn /usr/bin/python3 -c "from pathlib import Path; from splitvpn.desktop import set_user_autostart; set_user_autostart(True, autostart_dir=Path('$AS_DIR'))" >/dev/null 2>&1 || true
            else
                PYTHONPATH=/opt/splitvpn /usr/bin/python3 -c "from pathlib import Path; from splitvpn.desktop import set_user_autostart; set_user_autostart(False, autostart_dir=Path('$AS_DIR'))" >/dev/null 2>&1 || true
            fi
            chown -R "$TARGET_USER:$TARGET_USER" "$AS_DIR" || true

            DESKTOP_DIR="$(su - "$TARGET_USER" -c 'xdg-user-dir DESKTOP 2>/dev/null' || true)"
            [ -z "$DESKTOP_DIR" ] && DESKTOP_DIR="$TARGET_HOME/Desktop"
            if [ -d "$DESKTOP_DIR" ] || command -v xdg-user-dir >/dev/null 2>&1; then
                mkdir -p "$DESKTOP_DIR"
                SC_FILE="$DESKTOP_DIR/io.github.splitvpn.Manager.desktop"
                install -m 0755 /usr/share/applications/io.github.splitvpn.Manager.desktop "$SC_FILE"
                chown "$TARGET_USER:$TARGET_USER" "$SC_FILE" || true
                if command -v gio >/dev/null 2>&1 && [ -n "$TARGET_UID" ] && [ -S "/run/user/$TARGET_UID/bus" ]; then
                    su - "$TARGET_USER" -c "DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/$TARGET_UID/bus' gio set '$SC_FILE' metadata::trusted true" >/dev/null 2>&1 || true
                fi
            fi

            if command -v gnome-shell >/dev/null 2>&1 && [ -d /opt/splitvpn/gnome-extension/splitvpn@local.extension ]; then
                EXT_DEST="$TARGET_HOME/.local/share/gnome-shell/extensions/splitvpn@local.extension"
                mkdir -p "$(dirname "$EXT_DEST")"
                rm -rf "$EXT_DEST"
                cp -a /opt/splitvpn/gnome-extension/splitvpn@local.extension "$EXT_DEST"
                chown -R "$TARGET_USER:$TARGET_USER" "$EXT_DEST" || true
                su - "$TARGET_USER" -c "gnome-extensions enable splitvpn@local.extension >/dev/null 2>&1 || true"
            fi
        fi
    fi
fi
EOF

cat >"$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/bash
set -e

if [ "$1" = "remove" ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop splitvpn-watchdog.service >/dev/null 2>&1 || true
        systemctl disable splitvpn-watchdog.service >/dev/null 2>&1 || true
    fi
    /usr/local/bin/splitvpn-ctl down all >/dev/null 2>&1 || true

    TARGET_UID="${PKEXEC_UID:-${SUDO_UID:-}}"
    TARGET_USER=""
    if [ -n "$TARGET_UID" ] && [ "$TARGET_UID" != "0" ]; then
        TARGET_USER="$(id -nu "$TARGET_UID" 2>/dev/null || true)"
    elif [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        TARGET_USER="$SUDO_USER"
    fi
    if [ -n "$TARGET_USER" ]; then
        TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
        rm -rf "$TARGET_HOME/.local/share/gnome-shell/extensions/splitvpn@local.extension"
        rm -f "$TARGET_HOME/.config/autostart/splitvpn-tray.desktop"
        DESKTOP_DIR="$(su - "$TARGET_USER" -c 'xdg-user-dir DESKTOP 2>/dev/null' || true)"
        [ -z "$DESKTOP_DIR" ] && DESKTOP_DIR="$TARGET_HOME/Desktop"
        rm -f "$DESKTOP_DIR/io.github.splitvpn.Manager.desktop"
    fi
fi
EOF

cat >"$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/bash
set -e

if [ "$1" = "purge" ]; then
    rm -rf /etc/splitvpn /var/log/splitvpn /run/splitvpn
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
EOF

find "$STAGE" -type d -exec chmod 0755 {} +
chmod 0644 "$STAGE/DEBIAN/control" "$STAGE/DEBIAN/conffiles"
chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"

mkdir -p "$OUT_DIR"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DEB"
echo "==> Built Debian package: $OUT_DEB"
