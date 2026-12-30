"""Security hardening regression tests (Polkit, wrappers, installer, OpenVPN)."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from splitvpn.providers.ovpn_parser import parse_and_sanitize_ovpn
from tests.log_isolation import ROOT_DIR, IsolatedLogsTestCase


class TestSecurityHardening(IsolatedLogsTestCase):
    def test_polkit_policy_requires_auth_admin_for_ctl_and_admin(self) -> None:
        policy = (ROOT_DIR / "packaging" / "io.github.splitvpn.Manager.policy").read_text(encoding="utf-8")
        self.assertNotIn("<allow_active>yes</allow_active>", policy)
        self.assertNotIn("auth_admin_keep", policy)
        self.assertEqual(policy.count("<allow_active>auth_admin</allow_active>"), 2)

    def test_wrappers_harden_python_sys_path_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(
                ["bash", "-c", f'source "{ROOT_DIR}/scripts/lib/write_wrappers.sh" && install_wrappers "{td}"'],
                check=True,
            )
            for name in ("splitvpn", "splitvpn-ctl", "splitvpn-admin", "splitvpn-gui", "splitvpn-tray"):
                txt = (Path(td) / "usr/local/bin" / name).read_text(encoding="utf-8")
                self.assertIn("PYTHONSAFEPATH=1", txt)
                self.assertIn("PYTHONNOUSERSITE=1", txt)
                self.assertIn('PYTHONPATH="/opt/splitvpn"', txt)
                self.assertNotIn("${PYTHONPATH", txt)
                self.assertIn("unset PYTHONSTARTUP", txt)
                self.assertIn("/usr/bin/python3 -s", txt)
            for priv in ("splitvpn-ctl", "splitvpn-admin"):
                self.assertIn("\ncd /\n", (Path(td) / "usr/local/bin" / priv).read_text(encoding="utf-8"))

    def test_install_sh_enforces_root_ownership_and_no_world_write(self) -> None:
        inst = (ROOT_DIR / "install.sh").read_text(encoding="utf-8")
        self.assertIn('chown -R root:root "$INSTALL_DIR"', inst)
        self.assertIn('chmod -R go-w "$INSTALL_DIR"', inst)

    def test_user_desktop_scripts_drop_privileges_and_avoid_code_interpolation(self) -> None:
        for rel in ("scripts/install/desktop_user.sh", "scripts/deb/postinst"):
            txt = (ROOT_DIR / rel).read_text(encoding="utf-8")
            self.assertIn("runuser -u", txt)
            self.assertNotIn("Path('$as_dir')", txt)
            self.assertNotIn("Path('$AS_DIR')", txt)
            self.assertNotIn("gio set '$sc_file'", txt)
            self.assertNotIn("gio set '$SC_FILE'", txt)

    def test_ovpn_sanitizer_strips_double_dash_and_dangerous_directives(self) -> None:
        raw = "\n".join([
            "--remote vpn.example.com 1194 tcp",
            "--proto tcp",
            "--auth-user-pass",
            "--up /tmp/pwn.sh",
            "--script-security 3",
            "plugin /tmp/evil.so",
            "route-up /tmp/pwn.sh",
            "route-pre-down /tmp/pwn.sh",
            "tls-verify /tmp/pwn.sh",
            "ipchange /tmp/pwn.sh",
            "learn-address /tmp/pwn.sh",
            "client-connect /tmp/pwn.sh",
            "auth-user-pass-verify /tmp/pwn.sh via-env",
            "config /etc/shadow",
            "log /etc/cron.d/pwn",
            "status /tmp/out",
            "management 0.0.0.0 7505",
            "<ca>",
            "-----BEGIN CERTIFICATE-----",
            "-----END CERTIFICATE-----",
            "</ca>",
        ])
        parsed = parse_and_sanitize_ovpn(raw)
        self.assertEqual(parsed["server"], "vpn.example.com")
        self.assertEqual(parsed["options"]["proto"], "tcp")
        self.assertTrue(parsed["options"]["use_user_pass"])
        out = parsed["sanitized_ovpn"]
        for bad in ("--up", "--script-security", "plugin ", "route-up", "route-pre-down", "tls-verify", "ipchange", "learn-address", "client-connect", "auth-user-pass-verify", "config ", "log ", "status ", "management "):
            self.assertNotRegex(out, rf"(?m)^\s*{bad}")
        self.assertIn("-----BEGIN CERTIFICATE-----", out)

    def test_export_dialog_defaults_secrets_off(self) -> None:
        src = (ROOT_DIR / "splitvpn" / "gui" / "io_export.py").read_text(encoding="utf-8")
        self.assertIn("active=False", src)
        self.assertNotIn("active=True", src)
