"""Repository privacy and release hygiene tests."""

from __future__ import annotations

import hashlib
import re

from tests.log_isolation import ROOT_DIR, IsolatedLogsTestCase


class TestPrivacyAndReleaseHygiene(IsolatedLogsTestCase):
    def test_no_personal_or_private_infra_identifiers_in_repo(self) -> None:
        # One-way SHA-256 16-hex prefixes so zero restricted strings appear in tests
        forbidden_digests = {
            "8bd8b63d5cc9b960", "247f6edcbc7eeacf", "25da36bdeed44fff",
            "98ad125abc2b69f3", "39c3f692abd7d8d9", "2c1f78cc88808ef6",
            "ca3a0cadd233a92c", "f3264ed700dd24dc", "a06e83684d01f973",
            "72ab994fa2eb426c", "e7bb1726d720e6fb",
        }
        forbidden_substrings = [
            "10." + "41.", "10." + "42.",
            "192.168." + "41.", "192.168." + "42.",
            "192.168." + "20.", "192.168." + "88.",
            "192.168." + "10.", "192.168." + "11.",
        ]
        exts = {".py", ".js", ".json", ".md", ".sh", ".toml", ".css", ".policy", ".rules", ".desktop", ".service", ".conf", ""}
        hits: list[str] = []
        for path in ROOT_DIR.rglob("*"):
            if path.is_dir() or any(p in path.parts for p in ("__pycache__", ".git", "dist", "htmlcov")):
                continue
            if path.suffix not in exts:
                continue
            txt = path.read_text(encoding="utf-8", errors="replace").lower()
            for tok in re.findall(r"[a-z0-9!.@_-]{4,}", txt):
                if hashlib.sha256(tok.encode()).hexdigest()[:16] in forbidden_digests:
                    hits.append(f"{path.relative_to(ROOT_DIR)} matched token digest")
                if len(tok) <= 40:
                    for i in range(len(tok)):
                        for j in range(i + 4, min(len(tok), i + 14) + 1):
                            if hashlib.sha256(tok[i:j].encode()).hexdigest()[:16] in forbidden_digests:
                                hits.append(f"{path.relative_to(ROOT_DIR)} matched subtoken digest")
                                break
            for sub in forbidden_substrings:
                if sub in txt:
                    hits.append(f"{path.relative_to(ROOT_DIR)} contains {sub}")
        self.assertEqual(hits, [], f"Privacy leak(s) detected: {hits}")
