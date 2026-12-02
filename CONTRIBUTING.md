# Contributing to SplitRoute VPN

Thank you for helping improve SplitRoute VPN!

## Development Guidelines

1. **Zero System-Route Hijack Rule**: Every provider (`l2tp`, `wireguard`, `openvpn`, `pptp`, and any future protocol) MUST enforce isolated kernel interfaces without injecting default gateways (`0.0.0.0/0` into `main`) or overwriting `/etc/resolv.conf`.
2. **Privacy Hygiene**: Never include real IPs, hostnames, company names, usernames, passwords, PSKs, or private keys in source code, examples, or test fixtures. Strictly use RFC 5737 documentation CIDRs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 2606 example domains (`example.com`, `example.org`).
3. **Command Logging**: Route privileged network operations (`ip`, `iptables`, `ipsec`, `wg`, `openvpn`, `pppd`) through `splitvpn.logger.run_logged` so failures appear transparently in CLI/GUI logs with secrets redacted.
4. **Testing**: Run the full unit test suite before submitting a PR:

```bash
python3 -m unittest discover -s tests -v
```
