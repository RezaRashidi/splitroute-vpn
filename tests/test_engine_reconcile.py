"""Engine startup reconciliation tests."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from tests.log_isolation import IsolatedLogsTestCase
from splitvpn import config, engine


class TestEngineReconcile(IsolatedLogsTestCase):
    def test_engine_startup_reconcile_adopts_live_and_cleans_stale_pid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = Path(td)
            stale_pid = rt / "ovpn-old.pid"
            stale_pid.write_text("99999999\n", encoding="utf-8")
            cfg = config.default_config()
            with (
                mock.patch.object(engine, "RUNTIME_DIR", rt),
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(engine, "is_profile_alive", side_effect=lambda n, p: (n == "dc-primary", "10.250.0.2" if n == "dc-primary" else None, None)),
                mock.patch.object(engine, "get_desired_profiles", return_value=[]),
                mock.patch.object(engine, "_update_desired_profiles") as m_des,
                mock.patch.object(engine, "sync_routes_locked", return_value={"active": {"dc-primary": {"iface": "ppp10"}}}) as m_sync,
            ):
                out = engine.reconcile_startup_state(cfg)
                self.assertEqual(out["adopted"], ["dc-primary"])
                m_des.assert_called_once_with(add=["dc-primary"])
                m_sync.assert_called_once_with(cfg)
                self.assertFalse(stale_pid.exists())
