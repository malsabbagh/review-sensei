#!/usr/bin/env python3
"""Exercise installed v6 durable recovery and independent verification."""

import sys
from pathlib import Path

if __name__ == "__main__":
    # -I excludes the script directory. Add only the staged test helpers.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from v6_operations import run

    sys.exit(run("operation_state"))
