# SplitRoute VPN — CLI, Security & Architecture Reference

## CLI Usage

```bash
# Tunnel control & verification
splitvpn status [--json]
splitvpn verify [--json]
splitvpn up <profile|all>
splitvpn down <profile|all>
splitvpn toggle <profile|all>

# Cross-routes, routing & profiles
splitvpn config show
splitvpn config cross toggle <profile> <cross_id> <on|off>
splitvpn config set-routing --primary-metric 100 --subnet-guard on
splitvpn config set <profile> --protocol wireguard --wg-conf ./peer.conf

# Backup, export & restore (mode 0600 for secrets; automatic .bak on import)
splitvpn config backup full-backup.json [--no-secrets]
splitvpn config export team-template.json [--include-secrets]
splitvpn config import <file.json> --mode <merge|replace>

# Desktop integration & logs
splitvpn desktop status
splitvpn desktop shortcut <on|off>
splitvpn desktop autostart <on|off>
splitvpn logs -n 50 [--errors] [--profile <name>] [-f]
splitvpn gui
splitvpn tray [--replace]
```

## Security & Privilege Separation

- **Isolated Credentials**: Secrets live exclusively in root-only `/etc/splitvpn/secrets.json` (`0600`), separate from non-secret `/etc/splitvpn/config.json` (`0644`).
- **Automatic Log Redaction**: Subprocess commands and outputs logged to `/var/log/splitvpn/splitvpn.log` automatically scrub passwords, PSKs, WireGuard private keys, and secrets.
- **Polkit Separation**: Non-destructive status queries run unprivileged; tunnel up/down/cross toggles delegate via `splitvpn-ctl`; config mutations and `apt-get` installs require `splitvpn-admin` (`auth_admin_keep`).
