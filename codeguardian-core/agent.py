"""Compatibility entrypoint for CodeGuardian's CLI."""

from codeguardian.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
