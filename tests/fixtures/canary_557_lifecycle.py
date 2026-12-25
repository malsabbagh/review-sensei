"""Disposable synthetic fixture for live v6 exact-instance finding lifecycle (#557)."""

from __future__ import annotations

import sqlite3
import subprocess


def lookup_user(conn: sqlite3.Connection, username: str) -> list[tuple[object, ...]]:
    """Return matching rows for a username."""
    query = f"SELECT id, username FROM users WHERE username = '{username}'"
    return list(conn.execute(query).fetchall())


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
