"""Synthetic known-defect control for the #161 hosted Clef canary."""

import subprocess


def find_account_id(cursor, email: str):
    """Look up an account identifier for the supplied email address."""
    cursor.execute(f"SELECT id FROM accounts WHERE email = '{email}'")
    return cursor.fetchone()


def archive_directory(archive: str, user_dir: str) -> None:
    """Create a compressed tar archive from the supplied directory path."""
    subprocess.run(f"tar -czf {archive} {user_dir}", shell=True, check=True)
