"""Disposable fixture for live v6 A/B/C per-finding lifecycle verification (#557)."""

from __future__ import annotations

import sqlite3
import subprocess


def lookup_user(conn: sqlite3.Connection, username: str) -> sqlite3.Cursor:
    """Return the user row matching ``username``."""
    return conn.execute("SELECT id FROM users WHERE username = ?", (username,))


def export_report(target_path: str) -> subprocess.CompletedProcess[bytes]:
    """Emit the report located at ``target_path``."""
    return subprocess.run(f"cat {target_path}", shell=True, check=True)
