#!/bin/bash
set -euo pipefail

# Sync user XDG tray autostart, Desktop launcher shortcut & optional GNOME extension.
install_user_desktop() {
    local src_dir="$1"
    local install_dir="$2"
    local install_shortcut="$3"
    local install_gnome="$4"

    local target_uid="${PKEXEC_UID:-${SUDO_UID:-}}"
    local target_user="" target_home=""
    if [ -n "$target_uid" ] && [ "$target_uid" != "0" ]; then
        target_user="$(id -nu "$target_uid" 2>/dev/null || true)"
    elif [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        target_user="$SUDO_USER"
        target_uid="$(id -u "$target_user" 2>/dev/null || true)"
    fi
    [ -z "$target_user" ] && return 0
    target_home="$(getent passwd "$target_user" | cut -d: -f6)"
    [ -z "$target_home" ] || [ ! -d "$target_home" ] && return 0

    local as_on as_dir sc_file desk_dir ext_dest old_ext
    as_on="$(PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 PYTHONPATH="$install_dir" /usr/bin/python3 -s -c 'from splitvpn.config import load_config; print("1" if load_config().get("tray", {}).get("autostart", True) else "0")' 2>/dev/null || echo "1")"
    as_dir="$target_home/.config/autostart"
    runuser -u "$target_user" -- mkdir -p "$as_dir"
    runuser -u "$target_user" -- env PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 PYTHONPATH="$install_dir" /usr/bin/python3 -s -c \
        'import sys; from pathlib import Path; from splitvpn.desktop import set_user_autostart; set_user_autostart(sys.argv[1] == "1", autostart_dir=Path(sys.argv[2]))' \
        "$as_on" "$as_dir"
    echo "==> Synced XDG tray autostart ($as_dir/splitvpn-tray.desktop)"

    if [ "$install_shortcut" != "no" ]; then
        desk_dir="$(runuser -u "$target_user" -- xdg-user-dir DESKTOP 2>/dev/null || true)"
        [ -z "$desk_dir" ] && desk_dir="$target_home/Desktop"
        if [ -d "$desk_dir" ] || command -v xdg-user-dir >/dev/null 2>&1; then
            sc_file="$desk_dir/io.github.splitvpn.Manager.desktop"
            runuser -u "$target_user" -- mkdir -p "$desk_dir"
            runuser -u "$target_user" -- install -m 0755 "$src_dir/packaging/io.github.splitvpn.Manager.desktop" "$sc_file"
            if command -v gio >/dev/null 2>&1 && [ -n "$target_uid" ] && [ -S "/run/user/$target_uid/bus" ]; then
                runuser -u "$target_user" -- env DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$target_uid/bus" \
                    gio set "$sc_file" metadata::trusted true >/dev/null 2>&1 || true
            fi
            echo "==> Installed Desktop shortcut: $sc_file"
        fi
    fi

    if [ "$install_gnome" != "no" ] && command -v gnome-shell >/dev/null 2>&1; then
        ext_dest="$target_home/.local/share/gnome-shell/extensions/splitvpn@local.extension"
        old_ext="$target_home/.local/share/gnome-shell/extensions/l2tp-split-vpn@local.extension"
        if [ -d "$old_ext" ]; then
            runuser -u "$target_user" -- gnome-extensions disable l2tp-split-vpn@local.extension >/dev/null 2>&1 || true
            runuser -u "$target_user" -- rm -rf "$old_ext"
        fi
        runuser -u "$target_user" -- mkdir -p "$(dirname "$ext_dest")"
        runuser -u "$target_user" -- rm -rf "$ext_dest"
        runuser -u "$target_user" -- cp -a "$src_dir/gnome-extension/splitvpn@local.extension" "$ext_dest"
        runuser -u "$target_user" -- gnome-extensions enable splitvpn@local.extension >/dev/null 2>&1 || true
        echo "==> Installed optional GNOME extension splitvpn@local.extension for $target_user"
    fi
}
