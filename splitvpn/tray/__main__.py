"""Module entrypoint for `python3 -m splitvpn.tray`."""

from .runner import main

if __name__ == "__main__":
    raise SystemExit(main())
