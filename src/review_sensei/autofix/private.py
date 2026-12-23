"""Exclusive, private files for a cooperative operator outside the checkout."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import stat
from collections.abc import Iterator
from pathlib import Path

from .admission import refuse
from .contract import MAX_DOCUMENT, Document, canonical, parse_document

_UNSAFE_PRIVATE_MODE = stat.S_IRWXG | stat.S_IRWXO | stat.S_ISUID | stat.S_ISGID


def directory(path: Path, *, private: bool = True) -> Path:
    if (
        os.name != "posix"
        or not path.is_absolute()
        or ".." in path.parts
        or path.resolve(strict=True) != path
    ):
        refuse("unsafe_directory")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or (
        private and (info.st_uid != os.getuid() or info.st_mode & _UNSAFE_PRIVATE_MODE)
    ):
        refuse("unsafe_directory")
    return path


def separate(*paths: Path) -> None:
    for i, here in enumerate(paths):
        for there in paths[i + 1 :]:
            if here.is_relative_to(there) or there.is_relative_to(here):
                refuse("overlapping_controls")


def _checked(info: os.stat_result, *, private: bool, maximum: int) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_size > maximum
        or private
        and (
            info.st_uid != os.getuid()
            or info.st_mode & (_UNSAFE_PRIVATE_MODE | stat.S_ISVTX)
        )
    ):
        refuse("unsafe_file")


def read(path: Path, *, maximum: int = MAX_DOCUMENT, private: bool = True) -> bytes:
    directory(path.parent, private=private)
    original = path.lstat()
    _checked(original, private=private, maximum=maximum)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        _checked(before, private=private, maximum=maximum)
        if not os.path.samestat(before, original):
            refuse("file_changed")
        data = stream.read(maximum + 1)
        after = os.fstat(fd)
        _checked(after, private=private, maximum=maximum)
        if (
            len(data) != before.st_size
            or before.st_ctime_ns != after.st_ctime_ns
            or before.st_mtime_ns != after.st_mtime_ns
            or not os.path.samestat(after, path.lstat())
        ):
            refuse("file_changed")
        return data


def exists(path: Path) -> bool:
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def sync_directory(path: Path) -> None:
    fd = os.open(directory(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create(path: Path, data: bytes) -> None:
    """A partial file is retained on failure. Never replace an earlier intent."""
    parent = os.open(
        directory(path.parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )
    try:
        fd = os.open(
            path.name,
            os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY,
            0o600,
            dir_fd=parent,
        )
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(fd, 0o400)
            os.fsync(fd)
        os.fsync(parent)
    finally:
        os.close(parent)
    if read(path, maximum=len(data)) != data:
        refuse("file_changed")


def _record(key: bytes, body: Document) -> Document:
    if len(key) != 32:
        refuse("seal_key_invalid")
    mac = hmac.new(
        key, b"reviewsensei:autofix-journal:1\x00" + canonical(body), hashlib.sha256
    ).hexdigest()
    return {"body": body, "mac_sha256": mac}


def record(path: Path, key: bytes, body: Document) -> None:
    create(path, canonical(_record(key, body)))


def reopen(path: Path, key: bytes) -> Document:
    raw = read(path)
    obj = parse_document(raw)
    body = obj.get("body")
    if type(body) is not dict or not hmac.compare_digest(
        raw, canonical(_record(key, body))
    ):
        refuse("record_changed")
    return body


@contextlib.contextmanager
def exclusive(root: Path) -> Iterator[None]:
    """Use the enrolled directory as the lock, with no replaceable lock file."""
    if os.name != "posix":
        refuse("platform_unsupported")
    import fcntl

    fd = os.open(directory(root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            refuse("operation_in_progress")
        if not os.path.samestat(os.fstat(fd), root.lstat()):
            refuse("control_changed")
        yield
    finally:
        os.close(fd)
