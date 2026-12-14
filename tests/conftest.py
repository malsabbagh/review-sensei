"""Keep the packaged lanes out of the developer checkout run and support CI sharding.

``unittest discover -s tests`` already skips ``dist_safe`` and ``downstream``
because they are not packages, which is what makes the two lanes separate.
pytest collects directories regardless, so without this it would import those
modules against an editable install and trip the packaging guard, which is armed
by default. When ``REVIEWSENSEI_REQUIRE_INSTALLED=1`` is set in an installed-wheel
CI lane, this conftest activates the session-start import guard instead.
"""

from __future__ import annotations

import os
import re
import sys
from collections import defaultdict
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TypeVar

import pytest

_T = TypeVar("_T")
_REQUIRE_INSTALLED = os.environ.get("REVIEWSENSEI_REQUIRE_INSTALLED") == "1"
_SHARD_RE = re.compile(r"^([1-9][0-9]*)/([1-9][0-9]*)$")

if _REQUIRE_INSTALLED:
    collect_ignore: list[str] = []
else:
    collect_ignore = [
        "dist_safe",
        "downstream",
        "launcher_qualification",
        "published_cli",
    ]


def parse_shard_spec(raw: str) -> tuple[int, int]:
    """Parse a 1-based ``INDEX/TOTAL`` shard specifier or raise ``pytest.UsageError``."""

    match = _SHARD_RE.fullmatch(raw.strip())
    if match is None:
        raise pytest.UsageError(
            f"Invalid --shard={raw!r}; expected 1-based 'INDEX/TOTAL' (e.g. '1/6')."
        )
    shard_index, total_shards = int(match.group(1)), int(match.group(2))
    if shard_index > total_shards:
        raise pytest.UsageError(
            f"Invalid --shard={raw!r}; shard index {shard_index} exceeds total {total_shards}."
        )
    return shard_index, total_shards


def _scope_key(nodeid: str) -> str:
    """Group class methods by ``file::Class`` and top-level functions by ``file``."""

    base = nodeid.split("[", 1)[0]
    parts = base.split("::")
    return "::".join(parts[:-1]) if len(parts) >= 3 else parts[0]


def select_shard_items(
    items: Sequence[_T],
    shard_index: int,
    total_shards: int,
    *,
    nodeid_getter: Callable[[_T], str] = lambda item: item.nodeid,  # type: ignore[attr-defined]
) -> list[_T]:
    """Deterministically partition items across shards while keeping classes intact."""

    ordered = sorted(items, key=nodeid_getter)
    if total_shards == 1:
        return ordered
    by_scope: dict[str, list[_T]] = defaultdict(list)
    for item in ordered:
        by_scope[_scope_key(nodeid_getter(item))].append(item)
    ranked_scopes = sorted(by_scope.items(), key=lambda pair: (-len(pair[1]), pair[0]))
    loads = [0] * total_shards
    assigned_scopes: set[str] = set()
    for scope, group in ranked_scopes:
        target = min(range(total_shards), key=lambda idx: (loads[idx], idx))
        loads[target] += len(group)
        if target == shard_index - 1:
            assigned_scopes.add(scope)
    return [
        item for item in ordered if _scope_key(nodeid_getter(item)) in assigned_scopes
    ]


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register optional deterministic CI shard flag."""

    parser.addoption(
        "--shard",
        action="store",
        default=os.environ.get("PYTEST_SHARD"),
        help="Run deterministic 1-based test shard INDEX/TOTAL (e.g. --shard=1/6).",
    )


def pytest_configure(config: pytest.Config) -> None:
    """Fail fast before collection if --shard is malformed."""

    raw = config.getoption("--shard")
    if raw is not None:
        parse_shard_spec(raw)


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Filter collected items in-place identically across xdist controller and workers."""

    raw = config.getoption("--shard")
    if raw is None:
        return
    shard_index, total_shards = parse_shard_spec(raw)
    if total_shards == 1:
        return
    items[:] = select_shard_items(items, shard_index, total_shards)


def pytest_sessionstart(session: object) -> None:
    """Enforce the installed-distribution import guard when requested."""

    if not _REQUIRE_INSTALLED:
        return
    tests_dir = str(Path(__file__).resolve().parent)
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    import packaging_guard

    packaging_guard.assert_distribution_import()
