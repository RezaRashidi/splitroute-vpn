"""Top-level ArgumentParser assembly for splitvpn CLI."""

from __future__ import annotations

import argparse

from .parser_cfg_edit import add_cfg_edit_subparsers
from .parser_cfg_main import add_cfg_main_subparsers
from .parser_core import add_core_subparsers


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="splitvpn", description="SplitRoute VPN — Multi-protocol DevOps split VPN")
    sub = parser.add_subparsers(dest="command", required=True)
    add_core_subparsers(sub)
    cfg = sub.add_parser("config", help="View or modify configuration")
    cfg_sub = cfg.add_subparsers(dest="cfg_cmd", required=True)
    add_cfg_main_subparsers(cfg_sub)
    add_cfg_edit_subparsers(cfg_sub)
    return parser
