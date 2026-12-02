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
    as_on="$(PYTHONPATH="$install_dir" /usr/bin/python3 -c 'from splitvpn.config import load_config; print("1" if load_config().get("tray", {}).get("autostart", True) else "0")' 2>/dev/null || echo "1")"
    as_dir="$target_home/.config/autostart"
    mkdir -p "$as_dir"
    local flag="False"
    [ "$as_on" = "1" ] && flag="True"
    PYTHONPATH="$install_dir" /usr/bin/python3 -c "from pathlib import Path; from splitvpn.desktop import set_user_autostart; set_user_autostart($flag, autostart_dir=Path('$as_dir'))"
    chown -R "$target_user:$target_user" "$as_dir"
    echo "==> Synced XDG tray autostart ($as_dir/splitvpn-tray.desktop)"

    if [ "$install_shortcut" != "no" ]; then
        desk_dir="$(su - "$target_user" -c 'xdg-user-dir DESKTOP 2>/dev/null' || true)"
        [ -z "$desk_dir" ] && desk_dir="$target_home/Desktop"
        if [ -d "$desk_dir" ] || command -v xdg-user-dir >/dev/null 2>&1; then
            mkdir -p "$desk_dir"
            sc_file="$desk_dir/io.github.splitvpn.Manager.desktop"
            install -m 0755 "$src_dir/packaging/io.github.splitvpn.Manager.desktop" "$sc_file"
            chown "$target_user:$target_user" "$sc_file"
            if command -v gio >/dev/null 2>&1 && [ -n "$target_uid" ] && [ -S "/run/user/$target_uid/bus" ]; then
                su - "$target_user" -c "DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/$target_uid/bus' gio set '$sc_file' metadata::trusted true" >/dev/null 2>&1 || true
            fi
            echo "==> Installed Desktop shortcut: $sc_file"
        fi
    fi

    if [ "$install_gnome" != "no" ] && command -v gnome-shell >/dev/null 2>&1; then
        ext_dest="$target_home/.local/share/gnome-shell/extensions/splitvpn@local.extension"
        old_ext="$target_home/.local/share/gnome-shell/extensions/l2tp-split-vpn@local.extension"
        if [ -d "$old_ext" ]; then
            su - "$target_user" -c "gnome-extensions disable l2tp-split-vpn@local.extension >/dev/null 2>&1 || true"
            rm -rf "$old_ext"
        fi
        mkdir -p "$(dirname "$ext_dest")"
        rm -rf "$ext_dest"
        cp -a "$src_dir/gnome-extension/splitvpn@local.extension" "$ext_dest"
        chown -R "$target_user:$target_user" "$ext_dest"
        su - "$target_user" -c "gnome-extensions enable splitvpn@local.extension >/dev/null 2>&1 || true"
        echo "==> Installed optional GNOME extension splitvpn@local.extension for $target_user"
    fi
}
