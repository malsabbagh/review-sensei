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
from concurrent.futures import ThreadPoolExecutor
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


def _git_env(*, ceiling: Path | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_OPTIONAL_LOCKS="0",
        GIT_ALLOW_PROTOCOL="",
    )
    if ceiling is not None:
        env["GIT_CEILING_DIRECTORIES"] = str(ceiling)
    return env


def _reap_child(child: subprocess.Popen[bytes]) -> None:
    if child.returncode is not None:
        return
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


def git(
    root: Path,
    *args: str,
    data: bytes = b"",
    limit: int = 32 * 1024 * 1024,
    ceiling: Path | None = None,
) -> bytes:
    env = _git_env(ceiling=ceiling)
    if limit < 0:
        raise ValueError("invalid Git output limit")
    deadline = time.monotonic() + _GIT_TIMEOUT
    try:
        with ExitStack() as stack:
            stdin: int | IO[bytes] = subprocess.DEVNULL
            if data:
                if sys.platform != "win32" and len(data) <= 4096:
                    r_fd, w_fd = os.pipe()
                    stack.callback(os.close, r_fd)
                    try:
                        view = memoryview(data)
                        while view:
                            view = view[os.write(w_fd, view) :]
                    finally:
                        os.close(w_fd)
                    stdin = r_fd
                else:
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
                _reap_child(child)
    except (OSError, TimeoutError, subprocess.SubprocessError):
        raise ValueError("Git object unavailable") from None


def _root_ceiling(path: Path) -> Path | None:
    parent = path.parent
    return parent if parent != path else None


def _check_root_rev_parse(path: Path, raw: bytes) -> None:
    if not raw.endswith(b"\n"):
        raise ValueError("unverified repository root")
    parts = raw[:-1].split(b"\n", 2)
    if len(parts) != 3:
        raise ValueError("unverified repository root")
    bare_flag = parts[0].removesuffix(b"\r")
    inside_flag = parts[1].removesuffix(b"\r")
    rest = parts[2]
    # Non-empty --show-prefix always ends with '/'; empty --show-prefix leaves
    # a single trailing '\n' (or '\r\n') immediately after --absolute-git-dir,
    # even when the repository path itself contains embedded '\n' or '\r'.
    has_empty_prefix = rest.endswith(b"\n")
    abs_git_dir = (
        rest[:-1].removesuffix(b"\r") if has_empty_prefix else rest.rsplit(b"\n", 1)[0]
    )
    if bare_flag == b"true":
        if inside_flag != b"false":
            raise ValueError("unverified repository root")
        try:
            top = Path(os.fsdecode(abs_git_dir)).resolve()
        except OSError:
            raise ValueError("unverified repository root") from None
        require(top == path, "binding is not a repository root")
    elif bare_flag == b"false":
        if inside_flag != b"true":
            raise ValueError("unverified repository root")
        require(has_empty_prefix, "binding is not a repository root")
    else:
        raise ValueError("unverified repository root")


def _validate_single_root(path: Path) -> None:
    try:
        raw = git(
            path,
            "rev-parse",
            "--is-bare-repository",
            "--is-inside-work-tree",
            "--absolute-git-dir",
            "--show-prefix",
            ceiling=_root_ceiling(path),
        )
    except ValueError:
        raise ValueError("unverified repository root") from None
    _check_root_rev_parse(path, raw)


def _resolve_non_overlapping_roots(roots: dict[str, Path]) -> dict[str, Path]:
    seen: list[Path] = []
    resolved: dict[str, Path] = {}
    for repo, root in roots.items():
        path = root.resolve()
        require(
            not any(
                path.is_relative_to(other) or other.is_relative_to(path)
                for other in seen
            ),
            "overlapping repositories",
        )
        seen.append(path)
        resolved[repo] = path
    return resolved


def validate_roots(roots: dict[str, Path]) -> None:
    """Never let Git discover an ancestor database for an alleged binding."""
    resolved = _resolve_non_overlapping_roots(roots)
    dirs = [path for path in resolved.values() if path.is_dir()]
    if len(dirs) <= 1:
        for path in dirs:
            _validate_single_root(path)
        return
    with ThreadPoolExecutor(max_workers=min(4, len(dirs))) as pool:
        futures = [pool.submit(_validate_single_root, path) for path in dirs]
        first_error: BaseException | None = None
        for future in futures:
            try:
                future.result()
            except BaseException as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error


def entries(
    root: Path, commit: str, tree: str | None = None, path: str | None = None
) -> dict[str, tuple[str, str]]:
    if tree is None:
        require(git(root, "cat-file", "-t", commit) == b"commit\n", "expected commit")
    else:
        require(
            bool(commit) and not any(ch.isspace() for ch in commit),
            "expected commit",
        )
        rows = git(
            root,
            "cat-file",
            "--batch-check",
            data=f"{commit}\n{commit}^{{tree}}\n".encode(),
        ).splitlines()
        require(len(rows) == 2, "expected commit")
        commit_fields = rows[0].decode().split()
        require(
            len(commit_fields) == 3 and commit_fields[1] == "commit",
            "expected commit",
        )
        tree_fields = rows[1].decode().split()
        require(
            len(tree_fields) == 3 and tree_fields[:2] == [tree, "tree"],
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


def _parse_batch_blobs(
    raw: bytes,
    chunk: list[str],
    *,
    expected_sizes: dict[str, int] | None = None,
) -> dict[str, bytes]:
    blobs: dict[str, bytes] = {}
    pos = 0
    for oid in chunk:
        end = raw.index(b"\n", pos)
        key, kind, length = raw[pos:end].decode().split()
        size = int(length)
        require(key == oid and kind == "blob", "unexpected object")
        if expected_sizes is not None:
            require(size == expected_sizes[oid], "unexpected object")
        pos = end + 1 + size
        require(raw[pos : pos + 1] == b"\n", "short object")
        blobs[oid] = raw[end + 1 : pos]
        pos += 1
    require(pos == len(raw), "unexpected object")
    return blobs


class _BatchBlobReader:
    """Pre-warmed read-only `git cat-file --batch` session bounded to one root."""

    def __init__(self, root: Path, *, ceiling: Path | None = None) -> None:
        self._root = root
        self._ceiling = ceiling
        self._child: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> _BatchBlobReader:
        try:
            self._child = subprocess.Popen(
                [git_executable(), "cat-file", "--batch"],
                cwd=self._root,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                env=_git_env(ceiling=self._ceiling),
                start_new_session=sys.platform != "win32",
            )
        except OSError:
            self._child = None
        return self

    def read(
        self, wanted: list[str], *, expected_sizes: dict[str, int]
    ) -> dict[str, bytes]:
        if not wanted:
            return {}
        payload = ("\n".join(wanted) + "\n").encode()
        child = self._child
        if child is None or len(wanted) > 512 or len(payload) > 4096:
            self._close_child()
            return _read_blob_chunks(
                self._root,
                wanted,
                expected_sizes=expected_sizes,
                ceiling=self._ceiling,
            )
        chunk_limit = min(
            MAX_TOTAL + 65536,
            sum(expected_sizes[oid] for oid in wanted) + len(wanted) * 128,
        )
        deadline = time.monotonic() + _GIT_TIMEOUT
        try:
            assert child.stdin is not None and child.stdout is not None
            try:
                child.stdin.write(payload)
            finally:
                child.stdin.close()
            raw = _read_stdout(child.stdout, chunk_limit, deadline)
            if child.wait(timeout=max(0.0, deadline - time.monotonic())) != 0:
                raise ValueError("Git object unavailable")
        except (OSError, TimeoutError, subprocess.SubprocessError):
            raise ValueError("Git object unavailable") from None
        finally:
            self._close_child()
        return _parse_batch_blobs(raw, wanted, expected_sizes=expected_sizes)

    def _close_child(self) -> None:
        child = self._child
        if child is None:
            return
        self._child = None
        try:
            if child.stdin is not None and not child.stdin.closed:
                try:
                    child.stdin.close()
                except OSError:
                    pass
            _reap_child(child)
        finally:
            if child.stdout is not None and not child.stdout.closed:
                try:
                    child.stdout.close()
                except OSError:
                    pass

    def __exit__(self, *exc: object) -> None:
        self._close_child()


def _read_blob_chunks(
    root: Path,
    wanted: list[str],
    *,
    expected_sizes: dict[str, int] | None = None,
    ceiling: Path | None = None,
) -> dict[str, bytes]:
    if not wanted:
        return {}

    def lines(oids: list[str]) -> bytes:
        return ("\n".join(oids) + "\n").encode()

    blobs: dict[str, bytes] = {}
    for i in range(0, len(wanted), 512):
        chunk = wanted[i : i + 512]
        if expected_sizes is not None:
            chunk_limit = min(
                MAX_TOTAL + 65536,
                sum(expected_sizes[oid] for oid in chunk) + len(chunk) * 128,
            )
        else:
            chunk_limit = MAX_TOTAL + 65536
        raw = git(
            root,
            "cat-file",
            "--batch",
            data=lines(chunk),
            limit=chunk_limit,
            ceiling=ceiling,
        )
        blobs.update(_parse_batch_blobs(raw, chunk, expected_sizes=expected_sizes))
    return blobs


def read_blobs(
    root: Path, ids: list[str], *, total_limit: int = MAX_TOTAL
) -> dict[str, bytes]:
    """Check sizes first and batch object reads without per-file processes."""
    if not ids:
        return {}

    sizes = git(
        root, "cat-file", "--batch-check", data=("\n".join(ids) + "\n").encode()
    ).splitlines()
    wanted: list[str] = []
    expected_sizes: dict[str, int] = {}
    total = 0
    for oid, row in zip(ids, sizes, strict=True):
        fields = row.decode().split()
        if len(fields) != 3 or fields[:2] != [oid, "blob"]:
            continue
        size = int(fields[2])
        if size <= MAX_BLOB and total + size <= total_limit:
            wanted.append(oid)
            expected_sizes[oid] = size
            total += size
    return _read_blob_chunks(root, wanted, expected_sizes=expected_sizes)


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
