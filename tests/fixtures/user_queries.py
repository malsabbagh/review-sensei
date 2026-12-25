"""Small SQLite query helpers used by reporting tests."""

from __future__ import annotations

import sqlite3


def lookup_user(conn: sqlite3.Connection, username: str) -> list[tuple[int, str, str]]:
    """Return user rows matching ``username``."""
    return list(
        conn.execute(
            "SELECT id, username, role FROM users WHERE username = ?",
            (username,),
        ).fetchall()
    )


def list_users_by_role(
    conn: sqlite3.Connection, role: str
) -> list[tuple[int, str, str]]:
    """Return user rows matching ``role``."""
    return list(
        conn.execute(
            "SELECT id, username, role FROM users WHERE role = ?",
            (role,),
        ).fetchall()
    )
