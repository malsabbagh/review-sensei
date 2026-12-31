"""Read local object databases only. Never check out or fetch audited code."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from functools import cache
from pathlib import Path

from ..context import MAX_CONTEXT_FILE_BYTES, RepositoryContextStore
from ..stages import ContextDocumentSource
from ..validation import validate_repository_path
from .contract import Record, require

MAX_BLOB = 4 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024


class GitOutputLimit(ValueError):
    """A local Git inventory exceeded its byte ceiling."""


@cache
def git_executable() -> str:
    executable = shutil.which("git")
    if not executable:
        raise ValueError("Git unavailable")
    return str(Path(executable).absolute())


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
    with tempfile.TemporaryFile() as output:
        try:
            subprocess.run(
                [git_executable(), *args],
                cwd=root,
                input=data,
                stdout=output,
                stderr=subprocess.DEVNULL,
                check=True,
                env=env,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            raise ValueError("Git object unavailable") from None
        output.seek(0)
        raw = output.read(limit + 1)
    if len(raw) > limit:
        raise GitOutputLimit("Git inventory over limit")
    return raw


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
