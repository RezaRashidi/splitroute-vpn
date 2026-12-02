#!/bin/bash
set -euo pipefail

# SplitRoute VPN installer — intentionally skips automatic apt-get package installation.
# Protocol packages can be inspected or installed later on demand via `splitvpn deps install <proto>`.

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

TARGET_UID="${PKEXEC_UID:-${SUDO_UID:-}}"
TARGET_USER=""
TARGET_HOME=""
if [ -n "$TARGET_UID" ] && [ "$TARGET_UID" != "0" ]; then
    TARGET_USER="$(id -nu "$TARGET_UID" 2>/dev/null || true)"
elif [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
    TARGET_USER="$SUDO_USER"
    TARGET_UID="$(id -u "$TARGET_USER" 2>/dev/null || true)"
fi
if [ -n "$TARGET_USER" ]; then
    TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
fi

echo "==> Installing SplitRoute VPN into $INSTALL_DIR (no automatic apt-get runs)..."

mkdir -p "$INSTALL_DIR" /etc/splitvpn /etc/splitvpn/ovpn /var/log/splitvpn /run/splitvpn
chmod 0755 /etc/splitvpn /var/log/splitvpn /run/splitvpn
chmod 0700 /etc/splitvpn/ovpn

rm -rf "$INSTALL_DIR/splitvpn" "$INSTALL_DIR/scripts" "$INSTALL_DIR/icons"
cp -a "$SRC_DIR/splitvpn" "$INSTALL_DIR/splitvpn"
cp -a "$SRC_DIR/scripts" "$INSTALL_DIR/scripts"
cp -a "$SRC_DIR/icons" "$INSTALL_DIR/icons"
chmod +x "$INSTALL_DIR/scripts/"*

# Install CLI, Polkit CTL/Admin helpers, GUI, and Tray wrappers
cat >/usr/local/bin/splitvpn <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.cli "$@"
EOF

cat >/usr/local/bin/splitvpn-ctl <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.ctl "$@"
EOF

cat >/usr/local/bin/splitvpn-admin <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -c 'import sys; from splitvpn.ctl import main_admin; raise SystemExit(main_admin())' "$@"
EOF

cat >/usr/local/bin/splitvpn-gui <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.gui "$@"
EOF

cat >/usr/local/bin/splitvpn-tray <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.tray "$@"
EOF

chmod 0755 /usr/local/bin/splitvpn /usr/local/bin/splitvpn-ctl /usr/local/bin/splitvpn-admin /usr/local/bin/splitvpn-gui /usr/local/bin/splitvpn-tray

# Install PPP / OpenVPN hooks
mkdir -p /etc/ppp/ip-up.d /etc/ppp/ip-down.d
install -m 0755 "$INSTALL_DIR/scripts/ppp-ip-up" /etc/ppp/ip-up.d/99-splitvpn
install -m 0755 "$INSTALL_DIR/scripts/ppp-ip-down" /etc/ppp/ip-down.d/99-splitvpn

# Install icons, desktop entry, autostart tray entry
mkdir -p /usr/share/icons/hicolor/scalable/apps /usr/share/icons/hicolor/scalable/status /usr/share/applications /etc/xdg/autostart
install -m 0644 "$INSTALL_DIR/icons/io.github.splitvpn.Manager.svg" /usr/share/icons/hicolor/scalable/apps/io.github.splitvpn.Manager.svg
for ic in splitvpn.svg splitvpn-connected.svg splitvpn-disconnected.svg splitvpn-error.svg; do
    install -m 0644 "$INSTALL_DIR/icons/$ic" "/usr/share/icons/hicolor/scalable/status/$ic"
done
install -m 0644 "$SRC_DIR/packaging/io.github.splitvpn.Manager.desktop" /usr/share/applications/io.github.splitvpn.Manager.desktop
install -m 0644 "$SRC_DIR/packaging/splitvpn-tray.desktop" /etc/xdg/autostart/splitvpn-tray.desktop

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi

# Polkit & tmpfiles & systemd watchdog
install -m 0644 "$SRC_DIR/packaging/io.github.splitvpn.Manager.policy" /usr/share/polkit-1/actions/io.github.splitvpn.Manager.policy
install -m 0644 "$SRC_DIR/packaging/50-splitvpn.rules" /etc/polkit-1/rules.d/50-splitvpn.rules
install -m 0644 "$SRC_DIR/packaging/splitvpn.tmpfiles.conf" /usr/lib/tmpfiles.d/splitvpn.conf
systemd-tmpfiles --create /usr/lib/tmpfiles.d/splitvpn.conf >/dev/null 2>&1 || true

install -m 0644 "$SRC_DIR/packaging/splitvpn-watchdog.service" /etc/systemd/system/splitvpn-watchdog.service
systemctl daemon-reload
systemctl enable splitvpn-watchdog.service

# Migrate legacy v1 configuration (/etc/l2tp-split-vpn) if present, OR initialize clean config
RESTORE_PROFILES=""
if [ "$MIGRATE_V1" != "no" ] && [ -f /etc/l2tp-split-vpn/config.json ]; then
    if [ "$MIGRATE_V1" = "yes" ] || [ ! -f /etc/splitvpn/config.json ]; then
        echo "==> Migrating legacy /etc/l2tp-split-vpn config to /etc/splitvpn..."
        RESTORE_PROFILES="$(PYTHONPATH="$INSTALL_DIR" /usr/bin/python3 - <<'PY'
import json
from pathlib import Path
from splitvpn.config import iface_for_profile, migrate_legacy_l2tp_config, save_config, save_secrets, validate_config
from splitvpn.engine import _get_iface_addr

legacy_cfg = json.loads(Path("/etc/l2tp-split-vpn/config.json").read_text(encoding="utf-8"))
legacy_sec_path = Path("/etc/l2tp-split-vpn/secrets.json")
legacy_sec = json.loads(legacy_sec_path.read_text(encoding="utf-8")) if legacy_sec_path.exists() else {}
cfg, sec = migrate_legacy_l2tp_config(legacy_cfg, legacy_sec)
cfg = validate_config(cfg)
active = [name for name, p in cfg["profiles"].items() if _get_iface_addr(iface_for_profile(p))[0]]
save_config(cfg)
save_secrets(sec, list(cfg["profiles"].keys()))
print(" ".join(active))
PY
)"
    fi

    if [ -n "$RESTORE_PROFILES" ] && [ -x /usr/local/bin/l2tp-vpn-ctl ]; then
        echo "==> Gracefully disconnecting legacy v1 tunnels ($RESTORE_PROFILES) for clean cutover..."
        /usr/local/bin/l2tp-vpn-ctl down all >/dev/null 2>&1 || true
    fi

    # Clean up legacy v1 hooks/wrappers/polkit/fences
    echo "==> Retiring legacy l2tp-split-vpn system artifacts..."
    rm -f /etc/ppp/ip-up.d/99-l2tp-split /etc/ppp/ip-down.d/99-l2tp-split
    rm -f /etc/ppp/options.l2tp-split.*
    rm -f /etc/ipsec.d/l2tp-split.conf /etc/ipsec.d/l2tp-split.secrets
    rm -f /usr/local/bin/l2tp-vpn /usr/local/bin/l2tp-vpn-ctl /usr/local/bin/l2tp-vpn-admin /usr/local/bin/l2tp-vpn-gui
    rm -f /etc/polkit-1/rules.d/50-l2tp-split-vpn.rules /usr/share/polkit-1/actions/com.local.l2tp-split-vpn.policy
    rm -f /usr/share/applications/l2tp-split-vpn.desktop

    PYTHONPATH="$INSTALL_DIR" /usr/bin/python3 - <<'PY'
from pathlib import Path

for path in (
    Path("/etc/ipsec.conf"),
    Path("/etc/ipsec.secrets"),
    Path("/etc/ppp/chap-secrets"),
    Path("/etc/ppp/pap-secrets"),
):
    if path.exists():
        txt = path.read_text(encoding="utf-8", errors="replace")
        for s_m, e_m in (
            ("# >>> l2tp-split-vpn >>>", "# <<< l2tp-split-vpn <<<"),
            ("# >>> l2tp-split-vpn managed >>>", "# <<< l2tp-split-vpn managed <<<"),
        ):
            if s_m in txt and e_m in txt:
                before = txt.split(s_m, 1)[0].rstrip()
                after = txt.split(e_m, 1)[1].lstrip()
                txt = (before + ("\n" if before and after else "") + after).strip()
                path.write_text(txt + ("\n" if txt else ""), encoding="utf-8")
PY
fi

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

# Restart watchdog cleanly after apply & reconnect
systemctl restart splitvpn-watchdog.service

# Sync user XDG autostart & optional Desktop shortcut
if [ -n "$TARGET_USER" ] && [ -n "$TARGET_HOME" ] && [ -d "$TARGET_HOME" ]; then
    AUTOSTART_ON="$(PYTHONPATH="$INSTALL_DIR" /usr/bin/python3 -c 'from splitvpn.config import load_config; print("1" if load_config().get("tray", {}).get("autostart", True) else "0")' 2>/dev/null || echo "1")"
    AS_DIR="$TARGET_HOME/.config/autostart"
    mkdir -p "$AS_DIR"
    if [ "$AUTOSTART_ON" = "1" ]; then
        PYTHONPATH="$INSTALL_DIR" /usr/bin/python3 -c "from pathlib import Path; from splitvpn.desktop import set_user_autostart; set_user_autostart(True, autostart_dir=Path('$AS_DIR'))"
    else
        PYTHONPATH="$INSTALL_DIR" /usr/bin/python3 -c "from pathlib import Path; from splitvpn.desktop import set_user_autostart; set_user_autostart(False, autostart_dir=Path('$AS_DIR'))"
    fi
    chown -R "$TARGET_USER:$TARGET_USER" "$AS_DIR"
    echo "==> Synced XDG tray autostart ($AS_DIR/splitvpn-tray.desktop)"

    if [ "$INSTALL_SHORTCUT" != "no" ]; then
        DESKTOP_DIR="$(su - "$TARGET_USER" -c 'xdg-user-dir DESKTOP 2>/dev/null' || true)"
        [ -z "$DESKTOP_DIR" ] && DESKTOP_DIR="$TARGET_HOME/Desktop"
        if [ -d "$DESKTOP_DIR" ] || command -v xdg-user-dir >/dev/null 2>&1; then
            mkdir -p "$DESKTOP_DIR"
            SC_FILE="$DESKTOP_DIR/io.github.splitvpn.Manager.desktop"
            install -m 0755 "$SRC_DIR/packaging/io.github.splitvpn.Manager.desktop" "$SC_FILE"
            chown "$TARGET_USER:$TARGET_USER" "$SC_FILE"
            if command -v gio >/dev/null 2>&1 && [ -n "$TARGET_UID" ] && [ -S "/run/user/$TARGET_UID/bus" ]; then
                su - "$TARGET_USER" -c "DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/$TARGET_UID/bus' gio set '$SC_FILE' metadata::trusted true" >/dev/null 2>&1 || true
            fi
            echo "==> Installed Desktop shortcut: $SC_FILE"
        fi
    fi
fi

# Optional GNOME Shell extension (only when gnome-shell exists & user detected)
if [ "$INSTALL_GNOME" != "no" ] && command -v gnome-shell >/dev/null 2>&1 && [ -n "$TARGET_USER" ] && [ -n "$TARGET_HOME" ] && [ -d "$TARGET_HOME" ]; then
    EXT_DEST="$TARGET_HOME/.local/share/gnome-shell/extensions/splitvpn@local.extension"
    OLD_EXT="$TARGET_HOME/.local/share/gnome-shell/extensions/l2tp-split-vpn@local.extension"
    if [ -d "$OLD_EXT" ]; then
        su - "$TARGET_USER" -c "gnome-extensions disable l2tp-split-vpn@local.extension >/dev/null 2>&1 || true"
        rm -rf "$OLD_EXT"
    fi
    mkdir -p "$(dirname "$EXT_DEST")"
    rm -rf "$EXT_DEST"
    cp -a "$SRC_DIR/gnome-extension/splitvpn@local.extension" "$EXT_DEST"
    chown -R "$TARGET_USER:$TARGET_USER" "$EXT_DEST"
    su - "$TARGET_USER" -c "gnome-extensions enable splitvpn@local.extension >/dev/null 2>&1 || true"
    echo "==> Installed optional GNOME extension splitvpn@local.extension for $TARGET_USER"
fi

echo "==> Checking protocol dependency availability (install on demand if needed):"
/usr/local/bin/splitvpn deps check || true

echo "==> SplitRoute VPN installation complete."
