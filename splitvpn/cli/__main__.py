"""Module entrypoint for `python3 -m splitvpn.cli`."""

from .dispatch import main

if __name__ == "__main__":
    raise SystemExit(main())
