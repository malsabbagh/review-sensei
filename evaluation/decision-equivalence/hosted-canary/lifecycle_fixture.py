"""Disposable fixture for live v6 A/B/C per-finding lifecycle verification (#557)."""

from __future__ import annotations

import sqlite3
from pathlib import Path


def lookup_user(conn: sqlite3.Connection, username: str) -> sqlite3.Cursor:
    """Return the user row matching ``username``."""
    return conn.execute("SELECT id FROM users WHERE username = ?", (username,))


def export_report(target_path: str) -> str:
    """Return the report text located at ``target_path``."""
    return Path(target_path).read_text(encoding="utf-8")
