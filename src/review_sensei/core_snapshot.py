"""Read explicitly supplied knowledge.v1 data against an independent local grant."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections import defaultdict
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TypeVar

from .architecture_audit import git as _audit_git
from .architecture_audit.contract import Record, parse
from .architecture_audit.git import (
    MAX_BLOB,
    MAX_TOTAL,
    _BatchBlobReader,
    _check_root_rev_parse,
    _read_blob_chunks,
    _resolve_non_overlapping_roots,
    _root_ceiling,
    git,
    validate_roots,
)
from .architecture_audit.inventory import source_exclusion

_DEFAULT_GIT = git
_DEFAULT_VALIDATE_ROOTS = validate_roots

MAX_ARTIFACT_BYTES = 1_048_576
MAX_FACTS = 2_048
SCHEMA = "sensei.knowledge/1"

_IDENT = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
_DIGEST = re.compile(r"[a-f0-9]{64}")
_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")
_PIN_FIELDS = {"id", "commit", "tree"}
_TRUST_FIELDS = {
    "producer",
    "extractor",
    "scope_digest",
    "policy_digest",
    "repositories",
}
_FACT_FIELDS = {
    "id",
    "repo",
    "path",
    "blob",
    "start",
    "end",
    "kind",
    "subject",
    "target",
    "origin",
    "confidence",
    "evidence_digest",
}
_KINDS = {
    "symbol": ("observed", "exact"),
    "call": ("observed", "exact"),
    "import": ("observed", "exact"),
    "test": ("observed", "exact"),
    "rule": ("declared", "exact"),
    "hint": ("generated", "advisory"),
}


@dataclass(frozen=True)
class SnapshotAdmission:
    status: str
    reason: str
    facts: tuple[Record, ...] = ()
    omissions: int = 0

    def summary(self) -> Record:
        return dict(
            status=self.status,
            reason=self.reason,
            verified_facts=len(self.facts),
            omissions=self.omissions,
        )


class _Refusal(ValueError):
    def __init__(self, status: str, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _require(valid: object, reason: str, *, status: str = "invalid") -> None:
    if not valid:
        raise _Refusal(status, reason)


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _path(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= 512
        and all(_COMPONENT.fullmatch(part) for part in value.split("/"))
    )


def _fields(obj: object, names: set[str], reason: str) -> None:
    _require(isinstance(obj, dict) and obj.keys() == names, reason)


def _digest(obj: Record, omit: str) -> str:
    value = {key: val for key, val in obj.items() if key != omit}
    raw = json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _pins(rows: object) -> dict[str, Record]:
    _require(isinstance(rows, list) and 1 <= len(rows) <= 16, "repository_vector")
    assert isinstance(rows, list)
    result: dict[str, Record] = {}
    for row in rows:
        _fields(row, _PIN_FIELDS, "repository_vector")
        _require(
            _matches(_IDENT, row["id"])
            and _matches(_OID, row["commit"])
            and _matches(_OID, row["tree"])
            and len(row["commit"]) == len(row["tree"])
            and row["id"] not in result,
            "repository_vector",
        )
        result[row["id"]] = row
    _require(list(result) == sorted(result), "repository_vector")
    return result


def _trust_fields(obj: Record) -> dict[str, Record]:
    _require(
        _matches(_IDENT, obj["producer"])
        and _matches(_IDENT, obj["extractor"])
        and _matches(_DIGEST, obj["scope_digest"])
        and _matches(_DIGEST, obj["policy_digest"]),
        "trust_fields",
    )
    return _pins(obj["repositories"])


def _authorized_paths(grant: Record, pins: dict[str, Record]) -> dict[str, set[str]]:
    paths = grant["paths"]
    _fields(paths, set(pins), "grant_paths")
    allowed = {}
    for repo, names in paths.items():
        _require(
            isinstance(names, list) and all(_path(p) for p in names), "grant_paths"
        )
        allowed[repo] = set(names)
        _require(len(allowed[repo]) == len(names), "grant_paths")
    return allowed


def _fact(fact: Record, allowed: dict[str, set[str]], pins: dict[str, Record]) -> None:
    _fields(fact, _FACT_FIELDS, "fact_fields")
    _require(
        _matches(_DIGEST, fact["id"])
        and _matches(_DIGEST, fact["evidence_digest"])
        and _matches(_IDENT, fact["repo"])
        and _path(fact["path"])
        and _matches(_OID, fact["blob"])
        and _matches(_SYMBOL, fact["subject"])
        and (fact["target"] == "" or _matches(_SYMBOL, fact["target"]))
        and type(fact["start"]) is int
        and type(fact["end"]) is int
        and 1 <= fact["start"] <= fact["end"] <= 10_000_000,
        "fact_values",
    )
    repo, path = fact["repo"], fact["path"]
    _require(
        repo in allowed and path in allowed[repo], "outside_grant", status="denied"
    )
    _require(not source_exclusion(path), "restricted_path", status="denied")
    _require(len(fact["blob"]) == len(pins[repo]["tree"]), "blob_identifier")
    kind = fact["kind"]
    _require(
        isinstance(kind, str) and kind in _KINDS, "fact_kind", status="incompatible"
    )
    _require((fact["origin"], fact["confidence"]) == _KINDS[kind], "fact_provenance")
    _require(_digest(fact, "id") == fact["id"], "fact_digest")


def _source_lines(data: bytes) -> int:
    _require(b"\0" not in data, "unsupported_blob", status="incompatible")
    data.decode("utf-8")
    return (
        data.count(b"\n")
        + data.count(b"\r")
        - data.count(b"\r\n")
        + bool(data and not data.endswith((b"\n", b"\r")))
    )


_T = TypeVar("_T")


def _run_ordered(
    tasks: list[Callable[[], _T]],
    *,
    max_workers: int = 4,
    pool: ThreadPoolExecutor | None = None,
) -> list[_T]:
    """Execute independent read-only tasks concurrently with deterministic error order."""
    if len(tasks) <= 1:
        return [task() for task in tasks]

    def _collect(executor: ThreadPoolExecutor) -> list[_T]:
        results: list[_T] = []
        first_error: BaseException | None = None
        futures = [executor.submit(task) for task in tasks]
        for future in futures:
            try:
                value = future.result()
            except BaseException as exc:
                if first_error is None:
                    first_error = exc
            else:
                if first_error is None:
                    results.append(value)
        if first_error is not None:
            raise first_error
        return results

    if pool is not None:
        return _collect(pool)
    with ThreadPoolExecutor(max_workers=min(max_workers, len(tasks))) as local_pool:
        return _collect(local_pool)


def _cited_blob_batches(cited: dict[str, list[Record]]) -> list[set[str]]:
    # Even nonrecursive ls-tree can expand a directory if another pathspec
    # names its descendant. Never place an ancestor prefix and descendant in
    # the same batch; disjoint paths at different depths cannot expand one another.
    batches: list[set[str]] = []
    batch_prefixes: list[tuple[str, ...]] = []
    for path in sorted(cited):
        prefix = path + "/"
        placed = False
        for idx, batch in enumerate(batches):
            if len(batch) >= 24:
                continue
            prefixes = batch_prefixes[idx]
            if any(
                path.startswith(existing_prefix) or existing.startswith(prefix)
                for existing, existing_prefix in zip(batch, prefixes, strict=True)
            ):
                continue
            batch.add(path)
            batch_prefixes[idx] = (*prefixes, prefix)
            placed = True
            break
        if not placed:
            batches.append({path})
            batch_prefixes.append((prefix,))
    return batches


def _cited_blob_batch(
    root: Path, commit: str, batch: set[str], cited: dict[str, list[Record]]
) -> tuple[dict[str, str], dict[str, int]]:
    raw = git(
        root,
        "ls-tree",
        "-z",
        "-l",
        "--full-tree",
        commit,
        "--",
        *(":(literal)" + path for path in sorted(batch)),
        # Allow one header with up to a 64-hex object ID and decimal size per path.
        limit=sum(len(path) + 128 for path in batch),
        ceiling=_root_ceiling(root),
    )
    found: dict[str, str] = {}
    sizes: dict[str, int] = {}
    for row in raw.split(b"\0"):
        if not row:
            continue
        header, name = row.split(b"\t", 1)
        path = name.decode("ascii")
        _require(
            path in batch and path not in found,
            "local_pin_unavailable",
            status="stale",
        )
        parts = header.decode("ascii").split()
        _require(len(parts) == 4, "local_pin_unavailable", status="stale")
        mode, kind, oid, size_text = parts
        _require(
            mode in {"100644", "100755"} and kind == "blob",
            "restricted_object",
            status="denied",
        )
        _require(
            all(fact["blob"] == oid for fact in cited[path]),
            "blob_pin_mismatch",
            status="stale",
        )
        _require(
            size_text.isdigit(),
            "source_limit_or_missing",
            status="incomplete",
        )
        size = int(size_text)
        _require(0 <= size <= MAX_BLOB, "source_limit_or_missing", status="incomplete")
        _require(
            oid not in sizes or sizes[oid] == size,
            "local_pin_unavailable",
            status="stale",
        )
        found[path] = oid
        sizes[oid] = size
    _require(batch <= found.keys(), "source_unavailable", status="stale")
    return found, sizes


def _cited_blobs(
    root: Path, commit: str, cited: dict[str, list[Record]]
) -> dict[str, str]:
    blobs: dict[str, str] = {}
    for batch in _cited_blob_batches(cited):
        found, _ = _cited_blob_batch(root, commit, batch, cited)
        blobs.update(found)
    return blobs


def _run_cited_batch(
    repo: str,
    root: Path,
    commit: str,
    batch: set[str],
    cited: dict[str, list[Record]],
) -> tuple[str, dict[str, str], dict[str, int]]:
    found, sizes = _cited_blob_batch(root, commit, batch, cited)
    return repo, found, sizes


def _verify_root_and_pin(
    path: Path, commit: str, expected_tree: str, *, root_already_validated: bool
) -> None:
    _require(path.is_dir(), "local_pin_unavailable", status="stale")
    if root_already_validated:
        raw = git(
            path,
            "rev-parse",
            commit + "^{commit}",
            commit + "^{tree}",
            ceiling=_root_ceiling(path),
        )
        lines = raw.splitlines()
        _require(
            len(lines) == 2
            and lines[0] == commit.encode("ascii")
            and lines[1] == expected_tree.encode("ascii"),
            "local_pin_unavailable",
            status="stale",
        )
        return
    raw = git(
        path,
        "rev-parse",
        "--is-bare-repository",
        "--is-inside-work-tree",
        "--absolute-git-dir",
        "--show-prefix",
        commit + "^{commit}",
        commit + "^{tree}",
        ceiling=_root_ceiling(path),
    )
    _require(raw.endswith(b"\n"), "local_pin_unavailable", status="stale")
    tail = raw[:-1].rsplit(b"\n", 2)
    _require(len(tail) == 3, "local_pin_unavailable", status="stale")
    root_body, commit_line, tree_line = tail
    _check_root_rev_parse(path, root_body + b"\n")
    _require(
        commit_line.removesuffix(b"\r") == commit.encode("ascii")
        and tree_line.removesuffix(b"\r") == expected_tree.encode("ascii"),
        "local_pin_unavailable",
        status="stale",
    )


def _verify_repo_blobs(
    root: Path,
    listing: dict[str, str],
    ids: list[str],
    sizes: dict[str, int],
    cited: dict[str, list[Record]],
    *,
    reader: _BatchBlobReader | None = None,
) -> None:
    if not ids:
        return
    if reader is not None:
        blobs = reader.read(ids, expected_sizes=sizes)
    else:
        blobs = _read_blob_chunks(
            root, ids, expected_sizes=sizes, ceiling=_root_ceiling(root)
        )
    _require(len(blobs) == len(ids), "source_limit_or_missing", status="incomplete")
    evidence = {
        oid: (hashlib.sha256(data).hexdigest(), _source_lines(data))
        for oid, data in blobs.items()
    }
    for path, oid in listing.items():
        signature, lines = evidence[oid]
        _require(
            all(
                f["evidence_digest"] == signature and f["end"] <= lines
                for f in cited[path]
            ),
            "source_evidence",
        )


def _verify_source(
    pins: dict[str, Record], roots: dict[str, Path], facts: list[Record]
) -> None:
    per_repo: dict[str, dict[str, list[Record]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for fact in facts:
        per_repo[fact["repo"]][fact["path"]].append(fact)
    repo_order = list(pins)
    try:
        custom_validator = validate_roots is not _DEFAULT_VALIDATE_ROOTS
        if custom_validator:
            validate_roots(roots)
            resolved_roots = {repo: roots[repo].resolve() for repo in repo_order}
        else:
            resolved_roots = _resolve_non_overlapping_roots(roots)

        # Wave 1: validate repository root boundaries, commit/tree pins, and
        # cited blob metadata/sizes concurrently with strict ceiling isolation.
        # Keep deterministic per-repo priority: root+pin checks before ls-tree.
        wave1_tasks: list[
            Callable[[], tuple[str, dict[str, str], dict[str, int]] | None]
        ] = []
        for repo in repo_order:
            path = resolved_roots[repo]
            pin = pins[repo]
            commit = pin["commit"]
            expected_tree = pin["tree"]
            wave1_tasks.append(
                partial(
                    _verify_root_and_pin,
                    path,
                    commit,
                    expected_tree,
                    root_already_validated=custom_validator,
                )
            )
        for repo in repo_order:
            path = resolved_roots[repo]
            if not path.is_dir():
                continue
            commit = pins[repo]["commit"]
            cited = per_repo[repo]
            for batch in _cited_blob_batches(cited):
                wave1_tasks.append(
                    partial(_run_cited_batch, repo, path, commit, batch, cited)
                )

        listings: dict[str, dict[str, str]] = {repo: {} for repo in repo_order}
        repo_sizes: dict[str, dict[str, int]] = {repo: {} for repo in repo_order}
        max_pool = min(6, max(len(wave1_tasks), 1))
        can_prespawn = (
            not custom_validator
            and git is _DEFAULT_GIT
            and _audit_git.git is _DEFAULT_GIT
        )
        with ExitStack() as stack:
            # Pre-warm ceiling-bounded `cat-file --batch` readers for repos
            # with cited facts so process startup overlaps Wave 1 verification.
            # No OID is written or blob byte read until Wave 1 + MAX_TOTAL pass;
            # on any refusal, ExitStack immediately closes stdin and reaps them.
            readers: dict[str, _BatchBlobReader] = {}
            if can_prespawn:
                for repo in repo_order:
                    if not per_repo[repo]:
                        continue
                    path = resolved_roots[repo]
                    if path.is_dir():
                        readers[repo] = stack.enter_context(
                            _BatchBlobReader(path, ceiling=_root_ceiling(path))
                        )
            pool = (
                stack.enter_context(ThreadPoolExecutor(max_workers=max_pool))
                if max_pool > 1
                else None
            )
            for outcome in _run_ordered(wave1_tasks, pool=pool):
                if outcome is None:
                    continue
                repo, found, sizes = outcome
                listings[repo].update(found)
                for oid, size in sizes.items():
                    _require(
                        oid not in repo_sizes[repo] or repo_sizes[repo][oid] == size,
                        "local_pin_unavailable",
                        status="stale",
                    )
                    repo_sizes[repo][oid] = size

            repo_ids = {
                repo: sorted(set(listings[repo].values())) for repo in repo_order
            }
            remaining = MAX_TOTAL
            for repo in repo_order:
                sizes = repo_sizes[repo]
                for oid in repo_ids[repo]:
                    size = sizes[oid]
                    _require(
                        size <= remaining,
                        "source_limit_or_missing",
                        status="incomplete",
                    )
                    remaining -= size

            # Wave 2: read verified blobs concurrently across repos after enforcing
            # per-blob and cumulative MAX_TOTAL limits.
            wave2_tasks: list[Callable[[], None]] = [
                partial(
                    _verify_repo_blobs,
                    resolved_roots[repo],
                    listings[repo],
                    repo_ids[repo],
                    repo_sizes[repo],
                    per_repo[repo],
                    reader=readers.get(repo),
                )
                for repo in repo_order
                if repo_ids[repo]
            ]
            _run_ordered(wave2_tasks, pool=pool)
    except _Refusal:
        raise
    except UnicodeError:
        raise _Refusal("incompatible", "unsupported_blob") from None
    except (OSError, ValueError, RuntimeError):
        raise _Refusal("stale", "local_pin_unavailable") from None


def read_snapshot_file(path: Path) -> bytes:
    flags = os.O_RDONLY
    for flag in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, flag, 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("expected regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_ARTIFACT_BYTES + 1)
        if len(raw) > MAX_ARTIFACT_BYTES:
            raise ValueError("input exceeds byte limit")
        return raw
    finally:
        os.close(fd)


def read_snapshot_grant(path: Path) -> Record:
    return parse(read_snapshot_file(path).decode("utf-8"))


def admit_snapshot(
    raw: bytes, *, grant: Record, roots: Mapping[str, Path | str]
) -> SnapshotAdmission:
    """Admit a local projection. Internal facts are still only candidate leads."""
    try:
        _require(
            isinstance(raw, bytes) and len(raw) <= MAX_ARTIFACT_BYTES, "artifact_size"
        )
        snapshot = parse(raw.decode("utf-8"))
        _require(snapshot.get("schema") == SCHEMA, "schema", status="incompatible")
        _fields(
            snapshot,
            _TRUST_FIELDS
            | {"schema", "coverage", "redaction", "omissions", "facts", "digest"},
            "manifest_fields",
        )
        _fields(grant, _TRUST_FIELDS | {"paths", "snapshot_digest"}, "grant_fields")
        expected = _trust_fields(grant)
        pins = _trust_fields(snapshot)
        allowed = _authorized_paths(grant, expected)
        _require(
            isinstance(roots, Mapping) and roots.keys() == expected.keys(),
            "root_bindings",
        )
        _require(
            all(isinstance(root, (str, Path)) and root for root in roots.values()),
            "root_bindings",
        )
        _require(snapshot["producer"] == grant["producer"], "producer", status="denied")
        _require(
            snapshot["extractor"] == grant["extractor"] == "python-ast.v1",
            "extractor",
            status="incompatible",
        )
        _require(
            snapshot["scope_digest"] == grant["scope_digest"],
            "grant_changed",
            status="denied",
        )
        _require(
            snapshot["policy_digest"] == grant["policy_digest"],
            "policy_pin_mismatch",
            status="stale",
        )
        _require(pins == expected, "repository_pin_mismatch", status="stale")
        _require(snapshot["redaction"] == "passed", "redaction", status="denied")
        facts, omissions = snapshot["facts"], snapshot["omissions"]
        _require(
            isinstance(facts, list)
            and len(facts) <= MAX_FACTS
            and type(omissions) is int
            and 0 <= omissions <= 1_000_000
            and (
                (snapshot["coverage"] == "complete" and facts and omissions == 0)
                or (snapshot["coverage"] == "incomplete" and omissions > 0)
            ),
            "coverage",
        )
        _require(
            _matches(_DIGEST, grant["snapshot_digest"])
            and _matches(_DIGEST, snapshot["digest"]),
            "snapshot_digest",
        )
        ids = []
        # Complete preflight before accessing any repository or traversing edges.
        for fact in facts:
            _fact(fact, allowed, pins)
            ids.append(fact["id"])
        _require(ids == sorted(set(ids)), "fact_order")
        _require(
            snapshot["digest"]
            == grant["snapshot_digest"]
            == _digest(snapshot, "digest"),
            "snapshot_digest",
        )
        _verify_source(pins, {repo: Path(root) for repo, root in roots.items()}, facts)
        if omissions:
            return SnapshotAdmission(
                "incomplete", "omitted_facts", tuple(facts), omissions
            )
        return SnapshotAdmission("verified", "source_pins_verified", tuple(facts))
    except _Refusal as exc:
        return SnapshotAdmission(exc.status, exc.reason)
    except (ValueError, TypeError, RecursionError):
        return SnapshotAdmission("invalid", "artifact_encoding")


def verify_snapshot(
    raw: bytes, *, grant: Record, roots: Mapping[str, Path | str]
) -> Record:
    """Return a redacted preview. The grant and roots come from the caller."""
    return admit_snapshot(raw, grant=grant, roots=roots).summary()
