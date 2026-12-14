"""Keep the packaged lanes out of the developer checkout run.

``unittest discover -s tests`` already skips ``dist_safe`` and ``downstream``
because they are not packages, which is what makes the two lanes separate.
pytest collects directories regardless, so without this it would import those
modules against an editable install and trip the packaging guard, which is armed
by default. When ``REVIEWSENSEI_REQUIRE_INSTALLED=1`` is set in an installed-wheel
CI lane, this conftest activates the session-start import guard instead.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_REQUIRE_INSTALLED = os.environ.get("REVIEWSENSEI_REQUIRE_INSTALLED") == "1"

if _REQUIRE_INSTALLED:
    collect_ignore: list[str] = []
else:
    collect_ignore = [
        "dist_safe",
        "downstream",
        "launcher_qualification",
        "published_cli",
    ]


def pytest_sessionstart(session: object) -> None:
    """Enforce the installed-distribution import guard when requested."""

    if not _REQUIRE_INSTALLED:
        return
    tests_dir = str(Path(__file__).resolve().parent)
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    import packaging_guard

    packaging_guard.assert_distribution_import()
