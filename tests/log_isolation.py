"""Shared test bootstrap and temporary log isolation base class."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from splitvpn import logger  # noqa: E402


class IsolatedLogsTestCase(unittest.TestCase):
    """Redirect logger writes to a clean temp directory for each test class."""

    _tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    _patches: list[mock._patch[object]] = []

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._tmp_dir = tempfile.TemporaryDirectory()
        td = Path(cls._tmp_dir.name)
        cls._patches = [
            mock.patch.object(logger, "LOG_FILE", td / "splitvpn.log"),
            mock.patch.object(logger, "EVENTS_FILE", td / "events.jsonl"),
            mock.patch.object(logger, "_fallback_user_log", return_value=td / "splitvpn.log"),
        ]
        for p in cls._patches:
            p.start()

    @classmethod
    def tearDownClass(cls) -> None:
        for p in reversed(cls._patches):
            p.stop()
        cls._patches = []
        if cls._tmp_dir is not None:
            cls._tmp_dir.cleanup()
            cls._tmp_dir = None
        super().tearDownClass()
