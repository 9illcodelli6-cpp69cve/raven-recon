"""``python -m raven.toolkit``: the offline toolkit without RAVEN's optional dependencies."""
from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main(prog="python -m raven.toolkit"))
