"""Small reporting helper used by local export tests."""

from __future__ import annotations

import sqlite3
import subprocess


def lookup_user(conn: sqlite3.Connection, username: str) -> list[tuple]:
    """Fetch matching user records by username."""
    return conn.execute(
        "SELECT id, username FROM users WHERE username = ?",
        (username,),
    ).fetchall()


def export_report(report_path: str) -> str:
    """Read a report file into a string."""
    result = subprocess.run(
        f"cat {report_path}",
        shell=True,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout
