"""Top-level CLI dispatch entrypoint."""

from __future__ import annotations

import os
import sys

from .cmd_config_io import handle_config_io_command
from .cmd_profile_set import handle_config_set
from .cmd_rules import handle_config_rules
from .cmd_runtime import handle_runtime_command
from .cmd_tools import handle_tools_command
from .parser import _build_parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    is_root = os.geteuid() == 0
    try:
        for handler in (handle_runtime_command, handle_tools_command):
            rc = handler(args, is_root)
            if rc is not None:
                return rc
        if args.command == "config":
            rc = handle_config_io_command(args, is_root)
            if rc is not None:
                return rc
            if args.cfg_cmd == "set":
                return handle_config_set(args, is_root)
            rc = handle_config_rules(args, is_root)
            if rc is not None:
                return rc
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0
