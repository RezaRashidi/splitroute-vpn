# mcp-splitvpn

Standalone zero-dependency Go MCP server (`2024-11-05` stdio JSON-RPC) for **SplitRoute VPN**.

## Build & Test

```bash
go test -v ./...
CGO_ENABLED=0 go build -ldflags="-s -w" -o ~/.local/bin/mcp-splitvpn .
```

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SPLITVPN_CLI` | `/usr/local/bin/splitvpn` | Path to `splitvpn` CLI wrapper |
| `SPLITVPN_CTL` | `/usr/local/bin/splitvpn-ctl` | Path to Polkit-authorized control helper |
| `SPLITVPN_RUNTIME_DIR` | `/run/splitvpn` | Runtime state & events directory |
| `SPLITVPN_READ_ONLY` | `0` | Set `1`/`true` to block all mutating tools |
| `SPLITVPN_USE_PKEXEC` | auto (`euid != 0`) | Set `0`/`false` to call `splitvpn-ctl` directly |

## Tools

- **Read-only:** `list_profiles`, `get_status`, `verify_routing`, `get_connection_trace`, `get_config`, `get_logs`, `check_deps`, `get_watchdog_status`
- **Runtime control (`splitvpn-ctl`):** `tunnel_control`, `toggle_cross_route`, `sync_routes`
- **Admin config (`confirmed=true`):** `configure_profile`, `configure_cross_route`
