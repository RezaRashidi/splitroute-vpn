"""CLI entrypoint for `python3 -m splitvpn.ctl`."""

from . import main_ctl

if __name__ == "__main__":
    raise SystemExit(main_ctl())
