"""Polkit-authorized admin helper (`splitvpn-admin`) for config persistence & deps."""

from __future__ import annotations

import json
import sys

from ..deps import install_protocol_deps
from ..engine import apply_full_config, export_config_bundle, import_config_bundle
from ..logger import log_entry


def main_admin(argv: list[str] | None = None) -> int:
    """Entrypoint for admin-authenticated configuration persistence, reload & package install."""
    args = argv if argv is not None else sys.argv[1:]
    try:
        if len(args) >= 1 and args[0] == "import-json":
            src = args[1] if len(args) > 1 else "-"
            raw = sys.stdin.read() if src == "-" else open(src, "r", encoding="utf-8").read()
            print(json.dumps(apply_full_config(json.loads(raw)), indent=2))
            return 0
        if len(args) >= 1 and args[0] == "export-json":
            print(json.dumps(export_config_bundle(include_secrets=("--include-secrets" in args[1:])), indent=2))
            return 0
        if len(args) >= 1 and args[0] == "import-bundle":
            mode, src, idx = "replace", "-", 1
            while idx < len(args):
                if args[idx] == "--mode" and idx + 1 < len(args):
                    mode, idx = args[idx + 1], idx + 2
                else:
                    src, idx = args[idx], idx + 1
            raw = sys.stdin.read() if src == "-" else open(src, "r", encoding="utf-8").read()
            print(json.dumps(import_config_bundle(json.loads(raw), mode=mode), indent=2))
            return 0
        if len(args) == 1 and args[0] == "apply":
            print(json.dumps(apply_full_config({}), indent=2))
            return 0
        if len(args) == 2 and args[0] == "install-deps":
            res = install_protocol_deps(args[1])
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
    except Exception as exc:
        log_entry("ERROR", "admin", str(exc))
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print("Usage: splitvpn-admin <export-json [--include-secrets] | import-bundle [--mode replace|merge] [-|file] | import-json [-|file] | apply | install-deps <proto>>", file=sys.stderr)
    return 2
