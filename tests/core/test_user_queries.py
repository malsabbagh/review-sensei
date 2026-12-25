"""Tests for SQLite user query helpers."""

from __future__ import annotations

import sqlite3
import unittest

from tests.fixtures.user_queries import list_users_by_role, lookup_user


class UserQueriesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("CREATE TABLE users (id INTEGER, username TEXT, role TEXT)")
        self.conn.executemany(
            "INSERT INTO users VALUES (?, ?, ?)",
            [(1, "alice", "admin"), (2, "bob", "viewer")],
        )

    def tearDown(self) -> None:
        self.conn.close()

    def test_lookup_user(self) -> None:
        self.assertEqual(lookup_user(self.conn, "alice"), [(1, "alice", "admin")])

    def test_lookup_user_missing_and_injection(self) -> None:
        self.assertEqual(lookup_user(self.conn, "nobody"), [])
        self.assertEqual(lookup_user(self.conn, "' OR '1'='1"), [])

    def test_list_users_by_role(self) -> None:
        self.assertEqual(
            list_users_by_role(self.conn, "viewer"), [(2, "bob", "viewer")]
        )

    def test_list_users_by_role_missing_and_injection(self) -> None:
        self.assertEqual(list_users_by_role(self.conn, "missing"), [])
        self.assertEqual(list_users_by_role(self.conn, "viewer' OR '1'='1"), [])


if __name__ == "__main__":
    unittest.main()
