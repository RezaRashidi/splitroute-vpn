# SplitRoute VPN

**Zero-disruption multi-protocol split-tunneling VPN manager for DevOps engineers and Linux workstations.**

Run **L2TP/IPsec, WireGuard, OpenVPN, and PPTP** tunnels simultaneously for specific subnets — while keeping your default route, local LANs, and proxy overlays (`Clash/Mihomo`, `sing-box`, `v2ray/xray`, `Hiddify`, `NekoBox`) completely untouched.

---

## Key Capabilities

- **4 VPN Protocols in Unified Isolation**
  - **L2TP / IPsec** (`strongswan` + `xl2tpd` + `pppd`, supporting both IPsec PSK and Plain L2TP, binding `left=` to the physical uplink IP to avoid TUN capture).
  - **WireGuard** (direct kernel `ip link` + `wg setconf` with `Table=off`, `.conf` importer).
  - **OpenVPN** (forced `--route-nopull`, strips `redirect-gateway`/`dhcp-option`/`route`, `.ovpn` sanitizer & importer).
  - **PPTP** (`pppd` + `pptp` with `nodefaultroute` and configurable MPPE/EAP options).
- **Auto-Detected Proxy Coexistence**
  - Detects active `Clash/Mihomo`, `sing-box`, `v2ray/xray`, `Hiddify`, `NekoBox`, and `tun*` `ip rule` preferences and places SplitRoute bypass, 1:1 NAT, and subnet rules strictly above them.
- **Local LAN Subnet Guard**
  - Inspects connected physical interfaces (`wlan*`, `eth*`, `enp*`) and warns/blocks any VPN subnet route that overlaps your local network so switching networks never cuts off your router or LAN.
- **1:1 NAT Map (`NETMAP` + `fwmark`)**
  - Access remote subnets that collide with your office/home LAN (e.g., remote `192.168.1.0/24` mapped locally to `172.30.1.0/24`) without breaking local `192.168.1.0/24` connectivity.
- **Customizable Per-Profile Cross-Routing**
  - Define arbitrary `cross_routes` inside each profile to fail-over or route another profile's subnets through an alternate tunnel at a higher metric, toggleable live from CLI, GUI, Tray, or GNOME Quick Settings.
- **Network Switch & Unstable Connection Watchdog**
  - Monitors `ip -4 monitor route link` + tunnel health, rebuilds endpoint bypasses on network switches, reconnects desired tunnels with exponential backoff, and emits desktop notifications.
- **Desktop-Agnostic Tray Icon + GTK4 GUI + Optional GNOME Extension**
  - Native `org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` tray working across KDE, XFCE, GNOME (`AppIndicator`), Cinnamon, MATE, and Waybar, with configurable left/middle click actions.
  - 4-tab GTK4/Libadwaita GUI (`Control`, `Profiles`, `Logs`, `Settings`) with live filterable command/error logs and an on-demand Debian/Ubuntu package installer (`apt-get`).

---

## Installation

SplitRoute VPN **does not install protocol packages automatically during initial setup**. Install only the software you use later via CLI (`splitvpn deps install <proto>`) or GUI **Settings → Protocol Packages**.

### Option 1: Debian / Ubuntu `.deb` Package (Recommended)

- [**Download `splitvpn_2.0.0_all.deb` (Latest Release)**](../../releases/latest/download/splitvpn_2.0.0_all.deb) · [All Releases](../../releases) (or build locally with `bash scripts/build-deb.sh`):

```bash
sudo apt install ./splitvpn_2.0.0_all.deb
```

### Option 2: Direct Download / Git Source Install

- Download the [**Latest Source Archive (.tar.gz)**](../../archive/refs/heads/main.tar.gz) or clone the repository and run the installer:

```bash
git clone https://github.com/<owner>/splitroute-vpn.git
cd splitroute-vpn
sudo bash install.sh
```

Or install directly from the archive without `git`:

```bash
curl -fsSL -L https://github.com/<owner>/splitroute-vpn/archive/refs/heads/main.tar.gz | tar -xz
cd splitroute-vpn-main
sudo bash install.sh
```

On Debian/Ubuntu, install any missing protocol backend on demand:

```bash
splitvpn deps check
splitvpn deps install wireguard
```

---

## Quick Start (CLI)

```bash
# Inspect environment (uplink, local LANs, detected proxy overlays, tunnels)
splitvpn status

# Connect / disconnect default tunnels or a specific profile
splitvpn up all
splitvpn up dc-primary
splitvpn down office-nat

# Toggle a customizable cross-route live
splitvpn config cross toggle dc-primary x-dc-dr on

# Run non-destructive kernel route verification
splitvpn verify

# View structured command, route, and watchdog logs
splitvpn logs -n 50
splitvpn logs --errors

# Full backup (includes secrets, mode 0600), shareable export (no secrets), and restore/merge
splitvpn config backup full-backup.json
splitvpn config export team-template.json
splitvpn config import full-backup.json --mode replace
splitvpn config import team-template.json --mode merge

# Manage Desktop shortcut & XDG tray autostart (works on GNOME, KDE, XFCE, MATE, Cinnamon)
splitvpn desktop status
splitvpn desktop shortcut on
splitvpn desktop autostart on

# Launch GUI or desktop-agnostic System Tray
splitvpn gui
splitvpn tray
```

---

## Security & Architecture

- Credentials are isolated in `/etc/splitvpn/secrets.json` (`0600 root:root`), separate from `/etc/splitvpn/config.json` (`0644`).
- Logged subprocess commands and `stdout`/`stderr` in `/var/log/splitvpn/splitvpn.log` automatically redact passwords, PSKs, WireGuard keys, and secrets.
- Privilege separation via Polkit: tunnel toggles run via `splitvpn-ctl` (passwordless for local desktop `sudo`/`netdev` users); configuration writes and `apt-get` installs require `splitvpn-admin` (`auth_admin_keep`).

---

## License

MIT License — see [LICENSE](LICENSE).
