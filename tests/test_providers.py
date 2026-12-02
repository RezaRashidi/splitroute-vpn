"""Protocol provider config rendering and import sanitization tests."""

from __future__ import annotations

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config
from splitvpn.providers import l2tp, openvpn, pptp, wireguard


class TestProviders(IsolatedLogsTestCase):
    def test_l2tp_plain_vs_ipsec_and_pptp_render(self) -> None:
        cfg = config.default_config()
        ipsec_txt = l2tp.render_ipsec_conf(cfg, left_ip="192.0.2.50")
        self.assertIn("conn splitvpn-dc-primary", ipsec_txt)
        self.assertIn("left=192.0.2.50", ipsec_txt)
        self.assertNotIn("office-nat", ipsec_txt)

        ppp_opts = l2tp.render_ppp_options("dc-primary", cfg["profiles"]["dc-primary"], "u1", cfg["routing"])
        self.assertIn("nodefaultroute", ppp_opts)
        self.assertIn("ipparam dc-primary", ppp_opts)

        pptp_prof = {"server": "198.51.100.40", "unit": 14, "options": {"require_mppe": True, "refuse_eap": True}}
        pptp_peer = pptp.render_pptp_peer("corp-pptp", pptp_prof, "u4", cfg["routing"])
        self.assertIn("nodefaultroute", pptp_peer)
        self.assertIn("require-mppe-128", pptp_peer)
        self.assertIn('pty "pptp 198.51.100.40 --nolaunchpppd"', pptp_peer)

    def test_wireguard_conf_parser_and_strip_render(self) -> None:
        sample_wg = """
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.66.2/32, fd00::2/64
DNS = 1.1.1.1
MTU = 1380

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Endpoint = 203.0.113.55:51820
AllowedIPs = 0.0.0.0/0, 10.77.0.0/24
PersistentKeepalive = 20
"""
        parsed = wireguard.parse_wg_conf(sample_wg)
        self.assertEqual(parsed["server"], "203.0.113.55")
        self.assertEqual(parsed["options"]["endpoint_port"], 51820)
        self.assertEqual(parsed["options"]["address_cidr"], "10.66.66.2/32")
        self.assertEqual(parsed["primary_subnets"], ["10.77.0.0/24"])

        strip = wireguard.render_wg_strip_conf({"options": parsed["options"]}, parsed["secrets"], "203.0.113.55")
        self.assertNotIn("DNS =", strip)
        self.assertIn("Endpoint = 203.0.113.55:51820", strip)

    def test_openvpn_sanitizer_strips_hijack_directives_keeps_certs(self) -> None:
        raw_ovpn = """client
dev tun
proto udp
remote vpn.example.org 1194
redirect-gateway def1 bypass-dhcp
dhcp-option DNS 8.8.8.8
route 0.0.0.0 0.0.0.0
auth-user-pass
up /etc/openvpn/update-resolv-conf
<ca>
-----BEGIN CERTIFICATE-----
MOCKCA
-----END CERTIFICATE-----
</ca>
"""
        parsed = openvpn.parse_and_sanitize_ovpn(raw_ovpn)
        self.assertEqual(parsed["server"], "vpn.example.org")
        self.assertEqual(parsed["options"]["port"], 1194)
        self.assertTrue(parsed["options"]["use_user_pass"])
        san = parsed["sanitized_ovpn"]
        self.assertIn("# stripped-by-splitvpn: redirect-gateway", san)
        self.assertIn("# stripped-by-splitvpn: dhcp-option DNS 8.8.8.8", san)
        self.assertIn("MOCKCA", san)
