"""User lookup and report export helpers."""

from __future__ import annotations

import sqlite3
from pathlib import Path


def lookup_user(conn: sqlite3.Connection, username: str) -> list[tuple[object, ...]]:
    """Return matching rows for a username."""
    query = "SELECT id, username FROM users WHERE username = ?"
    return list(conn.execute(query, (username,)).fetchall())


def export_report(report_path: str) -> str:
    """Read report contents for export."""
    return Path(report_path).read_text(encoding="utf-8")
