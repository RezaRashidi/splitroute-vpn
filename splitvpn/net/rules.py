"""Policy routing bypass planning and ip rule parsing."""

from __future__ import annotations

from .types import UplinkRoute


def plan_bypass_rules_and_routes(
    server_prefixes: list[str],
    uplink: UplinkRoute,
    bypass_pref: int,
) -> tuple[list[list[str]], list[list[str]]]:
    """Build `ip route` and `ip rule` commands keeping VPN endpoints outside proxy TUNs."""
    route_cmds: list[list[str]] = []
    rule_specs: list[list[str]] = []
    for entry in sorted(set(server_prefixes)):
        prefix = entry if "/" in entry else f"{entry}/32"
        cmd = ["ip", "-4", "route", "replace", prefix, "via", uplink.gateway, "dev", uplink.dev]
        if uplink.src:
            cmd.extend(["src", uplink.src])
        route_cmds.append(cmd)
        rule_specs.append(["pref", str(bypass_pref), "to", prefix, "lookup", "main"])
    return route_cmds, rule_specs


def parse_managed_rules(ip_rule_output: str, tracked_prefs: set[int]) -> list[list[str]]:
    """Extract existing policy-routing rule arguments managed at our tracked priorities."""
    managed: list[list[str]] = []
    for raw_line in ip_rule_output.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        pref_str, rest = line.split(":", 1)
        try:
            pref = int(pref_str.strip())
        except ValueError:
            continue
        if pref in tracked_prefs:
            managed.append(["pref", str(pref), *rest.strip().split()])
    return managed
