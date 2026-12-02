# Security Policy

## Reporting a Vulnerability

If you discover a vulnerability in privilege separation, Polkit rules, command validation, or secret handling in SplitRoute VPN, please report it responsibly by opening a private security advisory rather than a public issue with exploit details.

## Security Boundaries

- `/etc/splitvpn/secrets.json` and `/etc/splitvpn/ovpn/*` must remain `0600 root:root`.
- `splitvpn-ctl` validates all profile and cross-route IDs strictly against `^[a-z0-9][a-z0-9_-]{0,23}$`.
- All iptables/route parameters undergo explicit IPv4/CIDR/integer/hex-mark validation in `splitvpn/config.py` before reaching any shell command (`shell=False` everywhere).
