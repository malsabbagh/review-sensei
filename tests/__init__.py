"""Expose checkout fixtures to explicitly selected test subprocess modules.

Installed lanes import only declared helpers from an extracted sdist; this
checkout package is deliberately absent from that distribution contract.
"""

import sys
from pathlib import Path

_TESTS_ROOT = Path(__file__).resolve().parent
for _path in (
    _TESTS_ROOT,
    _TESTS_ROOT / "support",
    _TESTS_ROOT / "qualification",
    _TESTS_ROOT / "core",
    _TESTS_ROOT / "github",
    _TESTS_ROOT / "cli",
    _TESTS_ROOT / "workflows_and_release",
):
    _text = str(_path)
    if _text not in sys.path:
        sys.path.insert(0, _text)
