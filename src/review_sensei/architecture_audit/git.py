"""Read local object databases only. Never check out or fetch audited code."""

from __future__ import annotations

import os
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import ExitStack
from functools import cache
from pathlib import Path
from typing import IO

from ..context import MAX_CONTEXT_FILE_BYTES, RepositoryContextStore
from ..stages import ContextDocumentSource
from ..validation import validate_repository_path
from .contract import Record, require

MAX_BLOB = 4 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
_GIT_TIMEOUT = 60
_READ_CHUNK = 65536


class GitOutputLimit(ValueError):
    """A local Git inventory exceeded its byte ceiling."""


@cache
def git_executable() -> str:
    executable = shutil.which("git")
    if not executable:
        raise ValueError("Git unavailable")
    return str(Path(executable).absolute())


def _windows_pipe_reader(fd: int) -> Callable[[int, float], bytes]:
    # Windows selectors cannot wait on pipes. Read only bytes known to be
    # available so an inherited writer can never strand a blocked reader.
    if sys.platform != "win32":
        raise OSError("Windows pipe reader unavailable")
    import ctypes
    import msvcrt
    from ctypes import wintypes

    peek = ctypes.WinDLL("kernel32", use_last_error=True).PeekNamedPipe
    peek.argtypes = (
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
    )
    peek.restype = wintypes.BOOL
    handle = msvcrt.get_osfhandle(fd)

    def read(size: int, deadline: float) -> bytes:
        available = wintypes.DWORD()
        while time.monotonic() < deadline:
            if not peek(handle, None, 0, None, ctypes.byref(available), None):
                error = ctypes.get_last_error()
                if error in (109, 233):  # ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED
                    return b""
                raise ctypes.WinError(error)
            if available.value:
                return os.read(fd, min(size, available.value))
            time.sleep(max(0.0, min(0.001, deadline - time.monotonic())))
        raise TimeoutError

    return read


def _read_bounded(
    read: Callable[[int, float], bytes], limit: int, deadline: float
) -> bytes:
    raw = bytearray()
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError
        remaining = limit - len(raw)
        chunk = read(min(_READ_CHUNK, remaining + 1), deadline)
        if not chunk:
            return bytes(raw)
        if len(chunk) > remaining:
            raise GitOutputLimit("Git inventory over limit")
        raw.extend(chunk)


def _read_stdout(stdout: IO[bytes], limit: int, deadline: float) -> bytes:
    fd = stdout.fileno()
    if sys.platform == "win32":
        return _read_bounded(_windows_pipe_reader(fd), limit, deadline)
    os.set_blocking(fd, False)
    with selectors.DefaultSelector() as ready:
        ready.register(fd, selectors.EVENT_READ)

        def read(size: int, deadline: float) -> bytes:
            while time.monotonic() < deadline:
                if ready.select(max(0.0, deadline - time.monotonic())):
                    try:
                        return os.read(fd, size)
                    except BlockingIOError:
                        continue
            raise TimeoutError

        return _read_bounded(read, limit, deadline)


def git(
    root: Path, *args: str, data: bytes = b"", limit: int = 32 * 1024 * 1024
) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_OPTIONAL_LOCKS="0",
        GIT_ALLOW_PROTOCOL="",
    )
    if limit < 0:
        raise ValueError("invalid Git output limit")
    deadline = time.monotonic() + _GIT_TIMEOUT
    try:
        with ExitStack() as stack:
            stdin: int | IO[bytes] = subprocess.DEVNULL
            if data:
                # Git can emit a batch reply before reading the remaining input.
                batch = stack.enter_context(tempfile.TemporaryFile())
                batch.write(data)
                batch.seek(0)
                stdin = batch
            child = stack.enter_context(
                subprocess.Popen(
                    [git_executable(), *args],
                    cwd=root,
                    stdin=stdin,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    bufsize=0,
                    env=env,
                    start_new_session=sys.platform != "win32",
                )
            )
            try:
                assert child.stdout is not None
                raw = _read_stdout(child.stdout, limit, deadline)
                if child.wait(timeout=max(0.0, deadline - time.monotonic())) != 0:
                    raise ValueError("Git object unavailable")
                return raw
            finally:
                if child.returncode is None:
                    try:
                        if sys.platform != "win32":
                            # Signal the isolated group before reaping its leader.
                            # A descendant may still hold the pipe after it exits.
                            try:
                                os.killpg(child.pid, signal.SIGKILL)
                            except (ProcessLookupError, PermissionError):
                                # Some sandboxes deny group signals. Reap the direct
                                # child without replacing the original read failure.
                                pass
                    finally:
                        if child.poll() is None:
                            child.kill()
                        child.wait()
    except (OSError, TimeoutError, subprocess.SubprocessError):
        raise ValueError("Git object unavailable") from None


def validate_roots(roots: dict[str, Path]) -> None:
    """Never let Git discover an ancestor database for an alleged binding."""
    seen: list[Path] = []
    for root in roots.values():
        path = root.resolve()
        require(
            not any(
                path.is_relative_to(other) or other.is_relative_to(path)
                for other in seen
            ),
            "overlapping repositories",
        )
        seen.append(path)
        if not path.is_dir():
            continue  # Missing objects become explicit coverage gaps.
        try:
            bare = git(path, "rev-parse", "--is-bare-repository").strip() == b"true"
            option = "--absolute-git-dir" if bare else "--show-toplevel"
            top = Path(
                os.fsdecode(git(path, "rev-parse", option).rstrip(b"\n"))
            ).resolve()
        except ValueError:
            raise ValueError("unverified repository root") from None
        require(top == path, "binding is not a repository root")


def entries(
    root: Path, commit: str, tree: str | None = None, path: str | None = None
) -> dict[str, tuple[str, str]]:
    require(git(root, "cat-file", "-t", commit) == b"commit\n", "expected commit")
    if tree is not None:
        require(
            git(root, "rev-parse", commit + "^{tree}").strip() == tree.encode(),
            "wrong tree",
        )
    return literal_entries(root, commit, [path] if path else None)


def literal_entries(
    root: Path, commit: str, paths: list[str] | None
) -> dict[str, tuple[str, str]]:
    if paths == []:
        return {}
    args = ["--", *(":(literal)" + path for path in paths)] if paths else []
    result = {}
    for item in git(root, "ls-tree", "-rz", commit, *args).split(b"\0"):
        if not item:
            continue
        meta, name = item.split(b"\t", 1)
        mode, _, oid = meta.decode().split()
        result[validate_repository_path(name.decode(), allow_glob_chars=True)] = (
            mode,
            oid,
        )
    return dict(sorted(result.items()))


def read_blobs(
    root: Path, ids: list[str], *, total_limit: int = MAX_TOTAL
) -> dict[str, bytes]:
    """Check sizes first and batch object reads without per-file processes."""
    if not ids:
        return {}

    def lines(oids):
        return ("\n".join(oids) + "\n").encode()

    sizes = git(root, "cat-file", "--batch-check", data=lines(ids)).splitlines()
    wanted = []
    total = 0
    for oid, row in zip(ids, sizes, strict=True):
        fields = row.decode().split()
        if len(fields) != 3 or fields[:2] != [oid, "blob"]:
            continue
        size = int(fields[2])
        if size <= MAX_BLOB and total + size <= total_limit:
            wanted.append(oid)
            total += size
    blobs = {}
    for i in range(0, len(wanted), 512):
        chunk = wanted[i : i + 512]
        raw = git(
            root, "cat-file", "--batch", data=lines(chunk), limit=MAX_TOTAL + 65536
        )
        pos = 0
        for oid in chunk:
            end = raw.index(b"\n", pos)
            key, kind, length = raw[pos:end].decode().split()
            require(key == oid and kind == "blob", "unexpected object")
            pos = end + 1 + int(length)
            require(raw[pos : pos + 1] == b"\n", "short object")
            blobs[oid] = raw[end + 1 : pos]
            pos += 1
    return blobs


def policy_text(root: Path, doc: Record) -> str:
    """Stage just the immutable document for the shared required-lens loader."""
    name = validate_repository_path(doc["path"])
    mode, oid = entries(root, doc["commit"], path=name)[name]
    require(
        mode in ("100644", "100755") and name.endswith(".md"), "not a rule document"
    )
    data = git(root, "cat-file", "blob", oid, limit=MAX_CONTEXT_FILE_BYTES)
    with tempfile.TemporaryDirectory() as directory:
        stage = Path(directory).resolve()
        dest = (stage / name).resolve()
        require(dest.is_relative_to(stage), "invalid document path")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        (loaded,) = RepositoryContextStore(stage).for_sources(
            [ContextDocumentSource(path=name, required=True)]
        )
        require(loaded.sha256 == doc["sha256"], "rule digest mismatch")
        for line in loaded.content.splitlines():
            status = line.strip(" -*#").lower().replace("*", "")
            if status.startswith(
                (
                    "status: proposed",
                    "status: superseded",
                    "status: rejected",
                    "status: retired",
                )
            ):
                raise ValueError("inactive policy")
        return loaded.content
