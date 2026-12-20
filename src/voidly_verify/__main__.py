"""Allow `python3 -m voidly_verify` execution."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
