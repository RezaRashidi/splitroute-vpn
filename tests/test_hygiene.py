"""Help coverage, GTK4 markup hygiene, and strict <=100-line file modularity tests."""

from __future__ import annotations

import re

from tests.log_isolation import ROOT_DIR, IsolatedLogsTestCase


class TestHelpMarkupAndModularity(IsolatedLogsTestCase):
    def test_all_gui_help_keys_exist_and_buttons_have_no_escaped_amp(self) -> None:
        from splitvpn import help_texts

        gui_src = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT_DIR / "splitvpn" / "gui").rglob("*.py")))
        used_keys = set(re.findall(r'help_key\s*=\s*"([^"]+)"', gui_src))
        used_keys.update(re.findall(r'_attach_help\([^,]+,\s*"([^"]+)"', gui_src))
        self.assertTrue(used_keys, "No help keys found in splitvpn/gui")
        missing = sorted(k for k in used_keys if k not in help_texts.FIELD_HELP)
        self.assertEqual(missing, [], f"Missing help_texts definitions: {missing}")

        for k, entry in help_texts.FIELD_HELP.items():
            self.assertEqual(len(entry), 3, f"Invalid help tuple for {k}")
            self.assertTrue(all(isinstance(x, str) and x.strip() for x in entry), f"Empty field help for {k}")

        self.assertGreaterEqual(len(help_texts.SETTINGS_GUIDE_SECTIONS), 4)
        self.assertEqual(re.findall(r'Gtk\.Button\([^)]*&amp;[^)]*\)', gui_src), [])
        self.assertEqual(re.findall(r'_esc\([^)]*&amp;[^)]*\)', gui_src), [])

    def test_all_project_files_at_most_100_lines(self) -> None:
        exts = {".py", ".js", ".sh", ".md", ".json", ".toml", ".css", ".policy", ".rules", ".desktop", ".service", ".conf", ""}
        oversize: list[tuple[str, int]] = []
        for path in ROOT_DIR.rglob("*"):
            if path.is_dir() or any(p in path.parts for p in ("__pycache__", ".git", "dist", "htmlcov", ".pytest_cache")):
                continue
            if path.suffix not in exts:
                continue
            lines = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
            if lines > 100:
                oversize.append((str(path.relative_to(ROOT_DIR)), lines))
        self.assertEqual(oversize, [], f"Files exceeding 100 lines: {oversize}")
