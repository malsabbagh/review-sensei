"""Deterministic ``--shard INDEX/TOTAL`` partitioning for checkout CI."""

from __future__ import annotations

import random
import unittest
from types import SimpleNamespace

import conftest
import pytest

_NODEIDS = [
    "tests/a.py::MyTests::test_case[foo::bar]",
    "tests/a.py::MyTests::test_other",
    "tests/a.py::MyTests::test_third",
    "tests/b.py::test_top",
    "tests/b.py::test_top_again",
    "tests/c.py::Other::test_one",
    "tests/d.py::Solo::test_a",
    "tests/e.py::Solo::test_b",
    "tests/f.py::Wide::test_1",
    "tests/f.py::Wide::test_2",
    "tests/f.py::Wide::test_3",
    "tests/f.py::Wide::test_4",
    "tests/g.py::Tiny::test_a",
    "tests/h.py::Tiny::test_b",
]
_INTACT_GROUPS = (
    (
        "tests/a.py::MyTests::test_case[foo::bar]",
        "tests/a.py::MyTests::test_other",
        "tests/a.py::MyTests::test_third",
    ),
    ("tests/b.py::test_top", "tests/b.py::test_top_again"),
    (
        "tests/f.py::Wide::test_1",
        "tests/f.py::Wide::test_2",
        "tests/f.py::Wide::test_3",
        "tests/f.py::Wide::test_4",
    ),
)


def _items(nodeids: list[str]) -> list[SimpleNamespace]:
    return [SimpleNamespace(nodeid=nodeid) for nodeid in nodeids]


class ParseShardSpecTests(unittest.TestCase):
    def test_accepts_one_based_bounds(self):
        self.assertEqual(conftest.parse_shard_spec("1/1"), (1, 1))
        self.assertEqual(conftest.parse_shard_spec("1/6"), (1, 6))
        self.assertEqual(conftest.parse_shard_spec("6/6"), (6, 6))

    def test_rejects_malformed_specs(self):
        for raw in ("0/4", "5/4", "1/0", "-1/2", "abc"):
            with self.subTest(raw=raw), self.assertRaises(pytest.UsageError):
                conftest.parse_shard_spec(raw)


class SelectShardItemsTests(unittest.TestCase):
    def test_shards_are_disjoint_complete_class_stable_and_order_independent(self):
        items = _items(_NODEIDS)
        for total in (1, 2, 3, 6):
            with self.subTest(total=total):
                shards = [
                    conftest.select_shard_items(items, index, total)
                    for index in range(1, total + 1)
                ]
                selected = [item.nodeid for shard in shards for item in shard]
                self.assertEqual(sorted(selected), sorted(_NODEIDS))
                self.assertEqual(len(selected), len(set(selected)))
                owners = {
                    item.nodeid: index
                    for index, shard in enumerate(shards, 1)
                    for item in shard
                }
                for group in _INTACT_GROUPS:
                    self.assertEqual(len({owners[nodeid] for nodeid in group}), 1)
                for shard in shards:
                    nodeids = [item.nodeid for item in shard]
                    self.assertEqual(nodeids, sorted(nodeids))
                shuffled = items[:]
                random.Random(0).shuffle(shuffled)
                again = [
                    [
                        item.nodeid
                        for item in conftest.select_shard_items(shuffled, index, total)
                    ]
                    for index in range(1, total + 1)
                ]
                self.assertEqual(
                    again, [[item.nodeid for item in shard] for shard in shards]
                )
