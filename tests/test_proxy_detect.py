"""Proxy overlay detection, rule priority ordering, and Subnet Guard tests."""

from __future__ import annotations

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, net, proxy_detect


class TestProxyAndLanDetection(IsolatedLogsTestCase):
    def test_detects_clash_singbox_xray_and_skips_vpn_ifaces(self) -> None:
        ip_addr = "\n".join([
            "lo               UNKNOWN        127.0.0.1/8 ::1/128",
            "wlp2s0           UP             192.168.1.50/24",
            "Meta             UNKNOWN        198.18.0.1/16",
            "singbox0         UNKNOWN        172.19.0.1/30",
            "ppp10            POINTOPOINT    10.250.0.2/32",
            "wg11             UNKNOWN        10.66.66.2/32",
        ])
        ip_rule = "\n".join([
            "0:      from all lookup local",
            "9000:   from all lookup 2022",
            "9020:   from all lookup 2025",
            "32766:  from all lookup main",
        ])
        ps_out = "mihomo -d /etc/mihomo\nsing-box run -c /etc/sing-box/config.json\n"
        info = proxy_detect.detect_proxy_overlays(ip_addr, ip_rule, ps_out, managed_vpn_ifaces={"ppp10", "wg11"})
        self.assertTrue(info["active"])
        self.assertEqual(info["min_rule_pref"], 9000)
        self.assertIn("Meta", info["interfaces"])
        self.assertIn("singbox0", info["interfaces"])
        self.assertNotIn("ppp10", info["interfaces"])
        self.assertNotIn("wg11", info["interfaces"])

        b, n, s = proxy_detect.compute_safe_rule_priorities({"min_rule_pref": 500}, auto_priority=True)
        self.assertTrue(220 < b < n < s < 500)

    def test_lan_detection_and_subnet_guard(self) -> None:
        route_main = "\n".join([
            "default via 192.168.1.1 dev wlp2s0 proto dhcp src 192.168.1.42 metric 600",
            "192.168.1.0/24 dev wlp2s0 proto kernel scope link src 192.168.1.42 metric 600",
            "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1",
            "198.18.0.0/15 dev Meta proto kernel scope link src 198.18.0.1",
        ])
        lans = proxy_detect.detect_local_lan_subnets(route_main, proxy_ifaces={"Meta"}, managed_vpn_ifaces={"ppp10"})
        self.assertEqual(len(lans), 1)
        self.assertEqual(lans[0].cidr, "192.168.1.0/24")
        self.assertEqual(lans[0].dev, "wlp2s0")

        cfg = config.default_config()
        cfg["profiles"]["dc-primary"]["primary_subnets"] = ["10.10.0.0/24", "192.168.1.0/24"]
        routes, conflicts = net.compute_profile_routes(cfg, "dc-primary", local_lans=lans)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]["vpn_cidr"], "192.168.1.0/24")
        self.assertEqual([c for c, _m in routes], ["10.10.0.0/24"])
