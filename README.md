# SplitRoute VPN

**Zero-disruption multi-protocol split-tunneling VPN manager for DevOps engineers and Linux workstations.**

Run **L2TP/IPsec, WireGuard, OpenVPN, and PPTP** tunnels simultaneously for specific subnets — while keeping your default route, local LANs, and proxy overlays (`Clash/Mihomo`, `sing-box`, `v2ray/xray`, `Hiddify`, `NekoBox`) completely untouched.

---

## Key Capabilities

- **4 Protocols in Strict Split-Tunnel Isolation**: L2TP/IPsec & Plain L2TP (`left=` bound to physical uplink), WireGuard (`Table=off` + `.conf` importer), OpenVPN (`--route-nopull` + `.ovpn` sanitizer), and PPTP (`nodefaultroute`).
- **Auto-Detected Proxy Coexistence**: Detects active proxy TUN rules and places SplitRoute bypass, 1:1 NAT, and subnet rules strictly above them.
- **Local LAN Subnet Guard + 1:1 NAT Map**: Blocks overlapping VPN routes automatically; supports transparent `NETMAP` + `fwmark` aliasing (`172.30.1.0/24 -> 192.168.1.0/24`) without touching local LANs.
- **Cross-Routing & Network Watchdog**: Toggle profile `cross_routes` live from CLI/GUI/Tray/GNOME Quick Settings; event-driven `ip monitor` watchdog heals bypasses & reconnects after Wi-Fi switches.
- **System Tray + GTK4 GUI + Desktop Integration**: Native `StatusNotifierItem` + `DBusMenu` tray, 4-tab GTK4/Libadwaita manager, XDG autostart, Desktop shortcut, and optional GNOME Quick Settings extension.

---

## Installation

Protocol backends are **not** installed automatically during setup; install only what you need via `splitvpn deps install <proto>` or GUI **Settings -> Protocol Packages**.

### Option 1: Debian / Ubuntu `.deb` Package (Recommended)

- [**Download `splitvpn_2.1.0_all.deb` (Latest Release)**](../../releases/latest/download/splitvpn_2.1.0_all.deb) · [All Releases](../../releases) (or build locally with `bash scripts/build-deb.sh`):

```bash
sudo apt install ./splitvpn_2.1.0_all.deb
```

### Option 2: Git Source or Tarball Install

```bash
git clone https://github.com/<owner>/splitroute-vpn.git
cd splitroute-vpn
sudo bash install.sh
```

Or without `git`:

```bash
curl -fsSL -L https://github.com/<owner>/splitroute-vpn/archive/refs/heads/main.tar.gz | tar -xz
cd splitroute-vpn-main
sudo bash install.sh
```

---

## Quick Start

```bash
splitvpn deps check                        # Check installed protocol backends
splitvpn deps install wireguard            # Install optional backend on demand
splitvpn status                            # Inspect uplink, LANs, proxy & tunnels
splitvpn up all                            # Connect default tunnels
splitvpn config cross toggle dc-primary x-dc-dr on
splitvpn config backup full-backup.json    # Full backup incl. secrets (mode 0600)
splitvpn config export team-template.json  # Shareable template without secrets
splitvpn gui                               # Launch GTK4 GUI
```

Full CLI reference, architecture & Polkit security notes: [docs/CLI.md](docs/CLI.md).
Standalone Go MCP server for AI assistants (`list_profiles`, `get_status`, `tunnel_control`, `verify_routing`, traces & logs): [mcp-splitvpn/README.md](mcp-splitvpn/README.md).

## License

MIT License — see [LICENSE](LICENSE).
