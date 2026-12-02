#!/bin/bash
set -euo pipefail

# Stage .deb rootfs directories, assets, and systemd/polkit unit files.
stage_deb_rootfs() {
    local src_dir="$1"
    local stage="$2"

    mkdir -p \
        "$stage/DEBIAN" "$stage/opt/splitvpn" "$stage/usr/local/bin" \
        "$stage/etc/ppp/ip-up.d" "$stage/etc/ppp/ip-down.d" \
        "$stage/usr/share/icons/hicolor/scalable/apps" \
        "$stage/usr/share/icons/hicolor/scalable/status" \
        "$stage/usr/share/applications" "$stage/etc/xdg/autostart" \
        "$stage/usr/share/polkit-1/actions" "$stage/etc/polkit-1/rules.d" \
        "$stage/usr/lib/tmpfiles.d" "$stage/etc/systemd/system"

    cp -a "$src_dir/splitvpn" "$stage/opt/splitvpn/splitvpn"
    find "$stage/opt/splitvpn/splitvpn" -type d -name "__pycache__" -exec rm -rf {} +
    cp -a "$src_dir/scripts" "$stage/opt/splitvpn/scripts"
    cp -a "$src_dir/icons" "$stage/opt/splitvpn/icons"
    cp -a "$src_dir/packaging" "$stage/opt/splitvpn/packaging"
    cp -a "$src_dir/gnome-extension" "$stage/opt/splitvpn/gnome-extension"
    install -m 0644 "$src_dir/config.example.json" "$stage/opt/splitvpn/config.example.json"
    chmod 0755 "$stage/opt/splitvpn/scripts/ppp-ip-up" "$stage/opt/splitvpn/scripts/ppp-ip-down"

    install -m 0755 "$src_dir/scripts/ppp-ip-up" "$stage/etc/ppp/ip-up.d/99-splitvpn"
    install -m 0755 "$src_dir/scripts/ppp-ip-down" "$stage/etc/ppp/ip-down.d/99-splitvpn"

    install -m 0644 "$src_dir/icons/io.github.splitvpn.Manager.svg" "$stage/usr/share/icons/hicolor/scalable/apps/io.github.splitvpn.Manager.svg"
    for ic in splitvpn.svg splitvpn-connected.svg splitvpn-disconnected.svg splitvpn-error.svg; do
        install -m 0644 "$src_dir/icons/$ic" "$stage/usr/share/icons/hicolor/scalable/status/$ic"
    done
    install -m 0644 "$src_dir/packaging/io.github.splitvpn.Manager.desktop" "$stage/usr/share/applications/io.github.splitvpn.Manager.desktop"
    install -m 0644 "$src_dir/packaging/splitvpn-tray.desktop" "$stage/etc/xdg/autostart/splitvpn-tray.desktop"

    install -m 0644 "$src_dir/packaging/io.github.splitvpn.Manager.policy" "$stage/usr/share/polkit-1/actions/io.github.splitvpn.Manager.policy"
    install -m 0644 "$src_dir/packaging/50-splitvpn.rules" "$stage/etc/polkit-1/rules.d/50-splitvpn.rules"
    install -m 0644 "$src_dir/packaging/splitvpn.tmpfiles.conf" "$stage/usr/lib/tmpfiles.d/splitvpn.conf"
    install -m 0644 "$src_dir/packaging/splitvpn-watchdog.service" "$stage/etc/systemd/system/splitvpn-watchdog.service"
}
