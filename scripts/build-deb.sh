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

source "$SRC_DIR/scripts/lib/write_wrappers.sh"
source "$SRC_DIR/scripts/deb/stage_rootfs.sh"

stage_deb_rootfs "$SRC_DIR" "$STAGE"
install_wrappers "$STAGE"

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

install -m 0755 "$SRC_DIR/scripts/deb/postinst" "$STAGE/DEBIAN/postinst"
install -m 0755 "$SRC_DIR/scripts/deb/prerm" "$STAGE/DEBIAN/prerm"
install -m 0755 "$SRC_DIR/scripts/deb/postrm" "$STAGE/DEBIAN/postrm"

find "$STAGE" -type d -exec chmod 0755 {} +
chmod 0644 "$STAGE/DEBIAN/control" "$STAGE/DEBIAN/conffiles"

mkdir -p "$OUT_DIR"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DEB"
echo "==> Built Debian package: $OUT_DEB"
