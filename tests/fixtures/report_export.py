"""User lookup and report export helpers."""

from __future__ import annotations

import sqlite3
import subprocess


def lookup_user(conn: sqlite3.Connection, username: str) -> list[tuple[object, ...]]:
    """Return matching rows for a username."""
    query = "SELECT id, username FROM users WHERE username = ?"
    return list(conn.execute(query, (username,)).fetchall())


def export_report(report_path: str) -> str:
    """Read report contents for export."""
    completed = subprocess.run(
        f"cat {report_path}",
        shell=True,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout
