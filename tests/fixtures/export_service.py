"""Small reporting helper used by local export tests."""

from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path

_MAX_REPORT_BYTES = 1_048_576


def lookup_user(conn: sqlite3.Connection, username: str) -> list[tuple]:
    """Fetch matching user records by username."""
    return conn.execute(
        "SELECT id, username FROM users WHERE username = ?",
        (username,),
    ).fetchall()


def export_report(
    base_dir: Path,
    report_name: str,
    *,
    max_bytes: int = _MAX_REPORT_BYTES,
) -> str:
    """Read a regular report file inside ``base_dir`` with a byte limit."""
    if not report_name or Path(report_name).is_absolute():
        raise ValueError("report_name must be a relative path")
    root = base_dir.resolve(strict=True)
    candidate = root / report_name
    resolved = candidate.resolve(strict=True)
    resolved.relative_to(root)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(resolved, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("report target must be a regular file")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        raise ValueError("report exceeds maximum allowed size")
    return data.decode("utf-8")
