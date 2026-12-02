"""Cross-route computation, bypass planning, and iptables builder tests."""

from __future__ import annotations

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, net


class TestCrossRoutesAndIptables(IsolatedLogsTestCase):
    def test_customizable_cross_routes_and_iptables_builder(self) -> None:
        cfg = config.default_config()
        cfg["profiles"]["dc-primary"]["cross_routes"] = [
            {
                "id": "x-custom", "enabled": True, "label": "Custom DR & Mgmt via Primary",
                "target_profile": "dc-dr", "subnets": ["10.90.0.0/24"], "metric": 250, "quick_toggle": True,
            },
            {
                "id": "x-direct-sub", "enabled": True, "label": "Custom Subnet Only",
                "target_profile": "", "subnets": ["10.91.0.0/24"], "metric": 260, "quick_toggle": True,
            },
        ]
        validated = config.validate_config(cfg)
        routes, conflicts = net.compute_profile_routes(validated, "dc-primary")
        self.assertFalse(conflicts)
        self.assertIn(("10.10.0.0/24", 100), routes)
        self.assertIn(("10.90.0.0/24", 250), routes)
        self.assertIn(("10.91.0.0/24", 260), routes)

        uplink = net.UplinkRoute(gateway="192.0.2.1", dev="eth0", src="192.0.2.50")
        rcmds, rules = net.plan_bypass_rules_and_routes(["198.51.100.10"], uplink, 8890)
        self.assertEqual(rcmds[0][:6], ["ip", "-4", "route", "replace", "198.51.100.10/32", "via"])
        self.assertEqual(rules[0], ["pref", "8890", "to", "198.51.100.10/32", "lookup", "main"])

        rule = config.validate_config({
            **cfg,
            "mangle_rules": [{
                "id": "r1", "enabled": True, "profile": "global", "chain": "OUTPUT",
                "protocol": "tcp", "dst_cidr": "10.99.0.0/24", "dport": "443,8443",
                "action": "MARK", "value": "0x200", "comment": "test",
            }],
        })["mangle_rules"][0]
        cmd = net.build_mangle_rule_iptables_cmd(rule)
        self.assertIn("multiport", cmd)
        self.assertIn("0x200", cmd)
