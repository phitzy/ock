"""Command-line entry point. Placeholder until identification is implemented."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    print("ock: identification is not implemented yet", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
