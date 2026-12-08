"""Allow running dnsdiff via `python -m dnsdiff`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
