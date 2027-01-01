"""Isolated read-only 3-snapshot verifier for deterministic generated mirrors."""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Mapping, Sequence

from .errors import ReviewInputError
from .evidence import evidence_digest
from .mirror_sandbox import run_mirror_generator, sandbox_generator_command
from .validation import validate_repository_path

if TYPE_CHECKING:
    from .configuration import GeneratedMirrorRule

MAX_MIRROR_TREE_FILES = 20_000
MAX_MIRROR_SINGLE_FILE_BYTES = 16 * 1024 * 1024
MAX_MIRROR_TREE_TOTAL_BYTES = 128 * 1024 * 1024
_ALLOWED_GIT_MODES = frozenset({"100644", "100755"})
_GIT_OBJECT_ID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")


def mirror_path_matches(path: str, prefix: str) -> bool:
    """Return True when ``path`` equals or resides beneath ``prefix``."""
    normalized_path = path.replace("\\", "/").strip("/")
    normalized_prefix = prefix.replace("\\", "/").strip("/")
    if not normalized_path or not normalized_prefix:
        return False
    return normalized_path == normalized_prefix or normalized_path.startswith(
        normalized_prefix + "/"
    )


def _path_intersects_prefixes(path: str, prefixes: Sequence[str]) -> bool:
    return any(
        mirror_path_matches(path, prefix) or mirror_path_matches(prefix, path)
        for prefix in prefixes
    )


@dataclass(frozen=True)
class SnapshotMirrorVerification:
    """Verification outcome for one immutable git snapshot."""

    snapshot: str
    tree_oid: str
    verified: bool
    reason: str | None = None
    checked_files: tuple[str, ...] = ()
    mirror_digests: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.snapshot not in {"base", "head", "merge"}:
            raise ReviewInputError("snapshot mirror verification name is invalid")
        if not isinstance(self.verified, bool):
            raise ReviewInputError("snapshot mirror verified flag must be a boolean")


@dataclass(frozen=True)
class VerifiedMirrorAttestation:
    """Host-computed 3-snapshot deterministic mirror attestation."""

    rule_name: str
    policy_commit: str
    base_sha: str
    head_sha: str
    canonical_sources: tuple[str, ...]
    mirror_paths: tuple[str, ...]
    generator_sources: tuple[str, ...]
    snapshots: tuple[SnapshotMirrorVerification, ...]
    reason: str | None = None

    @property
    def verified(self) -> bool:
        return (
            self.reason is None
            and len(self.snapshots) == 3
            and {item.snapshot for item in self.snapshots} == {"base", "head", "merge"}
            and all(item.verified for item in self.snapshots)
        )

    def digest(self) -> str:
        return evidence_digest(
            {
                "rule_name": self.rule_name,
                "policy_commit": self.policy_commit,
                "base_sha": self.base_sha,
                "head_sha": self.head_sha,
                "canonical_sources": list(self.canonical_sources),
                "mirror_paths": list(self.mirror_paths),
                "generator_sources": list(self.generator_sources),
                "reason": self.reason,
                "verified": self.verified,
                "snapshots": [
                    {
                        "snapshot": item.snapshot,
                        "tree_oid": item.tree_oid,
                        "verified": item.verified,
                        "reason": item.reason,
                        "checked_files": list(item.checked_files),
                        "mirror_digests": [list(pair) for pair in item.mirror_digests],
                    }
                    for item in self.snapshots
                ],
            }
        )


def _git_command(
    repo_root: Path,
    args: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    input_bytes: bytes | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[bytes]:
    # Synthetic merge objects live in the disposable Git repository.
    run_env = os.environ.copy() if env is None else dict(env)
    return subprocess.run(
        [
            "git",
            "--no-replace-objects",
            "-C",
            str(repo_root),
            "-c",
            "core.hooksPath=",
            *args,
        ],
        capture_output=True,
        env=run_env,
        input=input_bytes,
        timeout=timeout,
        check=False,
    )


def _git_objects_directory(repo_root: Path) -> Path | None:
    proc = _git_command(repo_root, ("rev-parse", "--git-path", "objects"))
    if proc.returncode != 0:
        return None
    raw = proc.stdout.decode("utf-8", errors="replace").strip()
    if not raw:
        return None
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = repo_root / candidate
    return candidate.resolve()


def _merge_environment(
    repo_root: Path, objects_dir: Path, merge_repo: Path, head_tree: str
) -> dict[str, str] | None:
    # A fresh bare repository gives merge-tree access to Git objects only.
    # Repository or user configuration could otherwise select a process-based
    # merge driver when snapshot paths are combined.
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_LAZY_FETCH": "1",
    }
    init = _git_command(
        merge_repo,
        (
            "init",
            "--bare",
            "--template=",
            f"--object-format={'sha256' if len(head_tree) == 64 else 'sha1'}",
        ),
        env=env,
    )
    if init.returncode != 0:
        return None
    env["GIT_DIR"] = str(merge_repo)
    env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = str(objects_dir)
    shallow = _git_command(
        repo_root, ("rev-parse", "--path-format=absolute", "--git-path", "shallow")
    )
    if shallow.returncode == 0:
        env["GIT_SHALLOW_FILE"] = os.fsdecode(shallow.stdout).rstrip("\r\n")
    return env


def _resolve_tree_oid(
    repo_root: Path, ref: str, *, env: Mapping[str, str] | None = None
) -> str | None:
    proc = _git_command(
        repo_root,
        ("rev-parse", "--verify", "--end-of-options", f"{ref}^{{tree}}"),
        env=env,
    )
    if proc.returncode != 0:
        return None
    tree_oid = proc.stdout.decode("utf-8", errors="replace").strip()
    return tree_oid or None


def _trusted_policy_tree(repo_root: Path, policy_commit: str) -> str | None:
    if not _GIT_OBJECT_ID.fullmatch(policy_commit):
        return None
    commit = _git_command(repo_root, ("cat-file", "-t", policy_commit))
    if commit.returncode != 0 or commit.stdout.strip() != b"commit":
        return None
    return _resolve_tree_oid(repo_root, policy_commit)


def load_pinned_mirror_rules(
    repo_root: Path, config_path: Path, policy_commit: str
) -> tuple[GeneratedMirrorRule, ...]:
    """Load mirror policy from a tracked configuration at an immutable revision."""
    from .configuration import (
        MAX_CONFIG_BYTES,
        ConfigurationError,
        parse_configuration_text,
    )

    try:
        path = config_path.resolve().relative_to(repo_root.resolve()).as_posix()
        validate_repository_path(path, allow_glob_chars=True)
        policy_tree = _trusted_policy_tree(repo_root, policy_commit)
        if policy_tree is None:
            return ()
        object_name = f"{policy_tree}:{path}"
        size = _git_command(repo_root, ("cat-file", "-s", object_name))
        size_text = size.stdout.strip()
        if (
            size.returncode
            or not size_text.isdigit()
            or int(size_text) > MAX_CONFIG_BYTES
        ):
            return ()
        config = _git_command(repo_root, ("cat-file", "blob", object_name))
        if config.returncode != 0:
            return ()
        return parse_configuration_text(
            config.stdout.decode("utf-8"), source=path, root=config_path.parent
        ).advanced.generated_mirrors
    except (ConfigurationError, OSError, ReviewInputError, ValueError):
        return ()


def _is_safe_relpath(raw_path: str) -> bool:
    try:
        validate_repository_path(raw_path, allow_glob_chars=True)
    except ReviewInputError:
        return False
    return all(part.casefold() != ".git" for part in raw_path.split("/"))


@dataclass(frozen=True)
class _TreeBlob:
    oid: str
    size: int
    executable: bool


def _inspect_tree_entries(
    repo_root: Path,
    tree_oid: str,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[dict[str, _TreeBlob] | None, str | None]:
    proc = _git_command(
        repo_root,
        ("ls-tree", "-r", "-z", "-l", "--full-tree", tree_oid),
        env=env,
    )
    if proc.returncode != 0:
        return None, "tree-inspection-failed"
    entries: dict[str, _TreeBlob] = {}
    total_bytes = 0
    for raw_record in proc.stdout.split(b"\x00"):
        if not raw_record:
            continue
        header_bytes, sep, path_bytes = raw_record.partition(b"\t")
        if not sep:
            return None, "tree-inspection-failed"
        header_parts = header_bytes.decode("ascii", errors="strict").split()
        if len(header_parts) < 4:
            return None, "tree-inspection-failed"
        mode, obj_type, blob_oid, size_text = header_parts[:4]
        if mode not in _ALLOWED_GIT_MODES or obj_type != "blob":
            return None, "unsupported-tree-entry"
        if not size_text.isdigit():
            return None, "tree-inspection-failed"
        size = int(size_text)
        if size > MAX_MIRROR_SINGLE_FILE_BYTES:
            return None, "tree-size-limit-exceeded"
        total_bytes += size
        if total_bytes > MAX_MIRROR_TREE_TOTAL_BYTES:
            return None, "tree-size-limit-exceeded"
        if len(entries) >= MAX_MIRROR_TREE_FILES:
            return None, "tree-file-limit-exceeded"
        try:
            path = path_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None, "unsafe-tree-path"
        if not _is_safe_relpath(path):
            return None, "unsafe-tree-path"
        entries[path] = _TreeBlob(blob_oid, size, mode == "100755")
    return entries, None


def _stage_tree_files(
    repo_root: Path,
    work_dir: Path,
    entries: Mapping[str, _TreeBlob],
    *,
    executable: bool = False,
    env: Mapping[str, str] | None = None,
) -> str | None:
    if not entries:
        return None
    # ls-tree bounds the response. Reading exact blobs preserves tracked files
    # that a repository might intentionally exclude from its release archives.
    proc = _git_command(
        repo_root,
        ("cat-file", "--batch"),
        env=env,
        input_bytes="".join(f"{blob.oid}\n" for blob in entries.values()).encode(),
    )
    if proc.returncode != 0:
        return "blob-read-failed"
    try:
        with io.BytesIO(proc.stdout) as blobs:
            for path, blob in entries.items():
                if blobs.readline() != f"{blob.oid} blob {blob.size}\n".encode():
                    return "blob-read-failed"
                data = blobs.read(blob.size)
                if len(data) != blob.size or blobs.read(1) != b"\n":
                    return "blob-read-failed"
                destination = work_dir / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                with destination.open("xb") as out_file:
                    out_file.write(data)
                if executable and blob.executable:
                    destination.chmod(0o755)
            if blobs.read(1):
                return "blob-read-failed"
    except OSError:
        return "tree-staging-failed"
    return None


def _hash_matching_files(
    work_dir: Path, prefixes: Sequence[str]
) -> tuple[dict[str, str] | None, str | None]:
    hashes: dict[str, str] = {}
    total_bytes = 0
    for root, dirs, files in os.walk(work_dir, followlinks=False):
        root_path = Path(root)
        rel_root = root_path.relative_to(work_dir)
        for dname in list(dirs):
            dpath = root_path / dname
            rel_dir = (rel_root / dname).as_posix() if rel_root != Path(".") else dname
            if dpath.is_symlink() and _path_intersects_prefixes(rel_dir, prefixes):
                return None, "symlink-detected"
            if dpath.is_symlink():
                dirs.remove(dname)
        for fname in files:
            fpath = root_path / fname
            rel_file = (rel_root / fname).as_posix() if rel_root != Path(".") else fname
            if not _path_intersects_prefixes(rel_file, prefixes):
                continue
            try:
                info = fpath.lstat()
                if stat.S_ISLNK(info.st_mode):
                    return None, "symlink-detected"
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    return None, "unsupported-generator-output"
                total_bytes += info.st_size
                if (
                    info.st_size > MAX_MIRROR_SINGLE_FILE_BYTES
                    or total_bytes > MAX_MIRROR_TREE_TOTAL_BYTES
                    or len(hashes) >= MAX_MIRROR_TREE_FILES
                ):
                    return None, "generator-output-limit-exceeded"
                hashes[rel_file] = hashlib.sha256(fpath.read_bytes()).hexdigest()
            except OSError:
                return None, "mirror-read-error"
    return hashes, None


def _verify_snapshot(
    repo_root: Path,
    *,
    snapshot_name: str,
    tree_oid: str,
    rule: GeneratedMirrorRule,
    command: Sequence[str],
    policy_dir: Path,
    git_env: Mapping[str, str] | None = None,
) -> SnapshotMirrorVerification:
    # `git_env` must be `merge_env` when inspecting the synthetic `merge` tree
    # so ls-tree and cat-file can read its ephemeral tree/blob OIDs.
    entries, inspect_error = _inspect_tree_entries(repo_root, tree_oid, env=git_env)
    if inspect_error is not None or entries is None:
        return SnapshotMirrorVerification(
            snapshot=snapshot_name,
            tree_oid=tree_oid,
            verified=False,
            reason=inspect_error or "tree-inspection-failed",
        )
    expected_blobs = {
        path: blob.oid
        for path, blob in sorted(entries.items())
        if any(mirror_path_matches(path, prefix) for prefix in rule.mirror_paths)
    }
    canonical_paths = {
        path: blob
        for path, blob in entries.items()
        if any(mirror_path_matches(path, prefix) for prefix in rule.canonical_sources)
    }
    with tempfile.TemporaryDirectory(prefix="rs-mirror-") as tmp_root:
        outer = Path(tmp_root)
        work_dir = outer / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        # Each snapshot starts with canonical inputs only. Expected mirror
        # files stay in Git until fresh outputs are ready for comparison.
        extract_error = _stage_tree_files(
            repo_root,
            work_dir,
            canonical_paths,
            env=git_env,
        )
        if extract_error is not None:
            return SnapshotMirrorVerification(
                snapshot=snapshot_name,
                tree_oid=tree_oid,
                verified=False,
                reason=extract_error,
            )
        pre_protected, pre_err = _hash_matching_files(work_dir, rule.canonical_sources)
        if pre_err is not None or pre_protected is None:
            return SnapshotMirrorVerification(
                snapshot=snapshot_name,
                tree_oid=tree_oid,
                verified=False,
                reason=pre_err or "protected-input-error",
            )
        run_error = run_mirror_generator(
            command,
            policy_dir=policy_dir,
            work_dir=work_dir,
            timeout=rule.timeout_seconds,
        )
        if run_error is not None:
            return SnapshotMirrorVerification(
                snapshot=snapshot_name,
                tree_oid=tree_oid,
                verified=False,
                reason=run_error,
            )
        post_protected, post_err = _hash_matching_files(
            work_dir, rule.canonical_sources
        )
        if post_err is not None or post_protected != pre_protected:
            return SnapshotMirrorVerification(
                snapshot=snapshot_name,
                tree_oid=tree_oid,
                verified=False,
                reason=post_err or "canonical-or-generator-mutated",
            )
        actual_mirrors, mirror_err = _hash_matching_files(work_dir, rule.mirror_paths)
        if mirror_err is not None or actual_mirrors is None:
            return SnapshotMirrorVerification(
                snapshot=snapshot_name,
                tree_oid=tree_oid,
                verified=False,
                reason=mirror_err or "mirror-read-error",
            )
        if set(actual_mirrors) != set(expected_blobs):
            return SnapshotMirrorVerification(
                snapshot=snapshot_name,
                tree_oid=tree_oid,
                verified=False,
                reason="mirror-file-set-mismatch",
                checked_files=tuple(sorted(set(actual_mirrors) | set(expected_blobs))),
            )
        digests: list[tuple[str, str]] = []
        for path, blob_oid in sorted(expected_blobs.items()):
            blob_proc = _git_command(
                repo_root, ("cat-file", "blob", blob_oid), env=git_env
            )
            if blob_proc.returncode != 0:
                return SnapshotMirrorVerification(
                    snapshot=snapshot_name,
                    tree_oid=tree_oid,
                    verified=False,
                    reason="blob-read-failed",
                )
            if (work_dir / path).read_bytes() != blob_proc.stdout:
                return SnapshotMirrorVerification(
                    snapshot=snapshot_name,
                    tree_oid=tree_oid,
                    verified=False,
                    reason="mirror-content-mismatch",
                    checked_files=tuple(sorted(expected_blobs)),
                )
            digests.append((path, actual_mirrors[path]))
        return SnapshotMirrorVerification(
            snapshot=snapshot_name,
            tree_oid=tree_oid,
            verified=True,
            checked_files=tuple(sorted(expected_blobs)),
            mirror_digests=tuple(digests),
        )


def _verify_rule(
    repo_root: Path,
    rule: GeneratedMirrorRule,
    *,
    policy_entries: Mapping[str, _TreeBlob],
    base_tree: str,
    head_tree: str,
    merge_tree: str,
    merge_env: Mapping[str, str],
) -> tuple[tuple[SnapshotMirrorVerification, ...], str | None]:
    declared_files = {
        path
        for path in policy_entries
        if any(mirror_path_matches(path, prefix) for prefix in rule.generator_sources)
    }
    command = sandbox_generator_command(rule.generator_command, declared_files)
    if command is None:
        return (), "trusted-generator-unavailable"

    with tempfile.TemporaryDirectory(prefix="rs-mirror-policy-") as tmp:
        policy_dir = Path(tmp) / "generator"
        policy_dir.mkdir()
        error = _stage_tree_files(
            repo_root,
            policy_dir,
            policy_entries,
            executable=True,
        )
        if error is not None:
            return (), "trusted-generator-unavailable"
        snapshots = tuple(
            _verify_snapshot(
                repo_root,
                snapshot_name=name,
                tree_oid=tree_oid,
                rule=rule,
                command=command,
                policy_dir=policy_dir,
                git_env=merge_env if name == "merge" else None,
            )
            for name, tree_oid in (
                ("base", base_tree),
                ("head", head_tree),
                ("merge", merge_tree),
            )
        )
    return snapshots, next(
        (snap.reason for snap in snapshots if not snap.verified), None
    )


def verify_generated_mirrors(
    repo_root: Path,
    *,
    rules: Sequence[GeneratedMirrorRule],
    base_sha: str,
    head_sha: str,
    policy_commit: str,
    changed_paths: Sequence[str],
) -> tuple[VerifiedMirrorAttestation, ...]:
    """Verify snapshots as data using the caller's immutable trusted policy commit."""
    relevant_rules = [
        rule
        for rule in rules
        if any(
            mirror_path_matches(changed, mirror)
            for changed in changed_paths
            for mirror in rule.mirror_paths
        )
    ]
    if not relevant_rules:
        return ()
    root_path = Path(repo_root)
    base_tree = _resolve_tree_oid(root_path, base_sha)
    head_tree = _resolve_tree_oid(root_path, head_sha)
    policy_tree = _trusted_policy_tree(root_path, policy_commit)
    policy_entries, _ = (
        _inspect_tree_entries(root_path, policy_tree)
        if policy_tree and policy_tree != head_tree
        else (None, None)
    )
    objects_dir = _git_objects_directory(root_path)

    attestations: list[VerifiedMirrorAttestation] = []
    with tempfile.TemporaryDirectory(prefix="rs-merge-objs-") as merge_obj_dir:
        merge_env: dict[str, str] | None = None
        merge_tree: str | None = None
        merge_failure = "merge-isolation-unavailable"
        for rule in relevant_rules:
            snapshots: tuple[SnapshotMirrorVerification, ...] = ()
            reason: str | None
            if any(
                _path_intersects_prefixes(changed, rule.generator_sources)
                for changed in changed_paths
            ):
                reason = "untrusted-generator-change"
            elif not base_tree or not head_tree or objects_dir is None:
                reason = "snapshot-unavailable"
            elif policy_tree == head_tree:
                reason = "untrusted-policy-revision"
            elif policy_tree is None or policy_entries is None:
                reason = "trusted-generator-unavailable"
            else:
                if merge_tree is None:
                    merge_env = _merge_environment(
                        root_path, objects_dir, Path(merge_obj_dir), head_tree
                    )
                    merge_tree = ""
                    if merge_env is not None:
                        try:
                            merge_proc = _git_command(
                                root_path,
                                (
                                    "merge-tree",
                                    "--write-tree",
                                    "--",
                                    base_sha,
                                    head_sha,
                                ),
                                env=merge_env,
                                timeout=30,
                            )
                        except subprocess.TimeoutExpired:
                            merge_failure = "merge-tree-timeout"
                        else:
                            candidate = merge_proc.stdout.split(b"\n", 1)[0].decode(
                                "ascii", errors="replace"
                            )
                            if merge_proc.returncode == 0 and _GIT_OBJECT_ID.fullmatch(
                                candidate
                            ):
                                merge_tree = candidate
                            elif merge_proc.returncode == 1:
                                merge_failure = "merge-conflict"
                            else:
                                merge_failure = "merge-tree-unavailable"
                if merge_tree and merge_env is not None:
                    snapshots, reason = _verify_rule(
                        root_path,
                        rule,
                        policy_entries=policy_entries,
                        base_tree=base_tree,
                        head_tree=head_tree,
                        merge_tree=merge_tree,
                        merge_env=merge_env,
                    )
                else:
                    reason = merge_failure
            attestations.append(
                VerifiedMirrorAttestation(
                    rule_name=rule.name,
                    policy_commit=policy_commit,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    canonical_sources=rule.canonical_sources,
                    mirror_paths=rule.mirror_paths,
                    generator_sources=rule.generator_sources,
                    snapshots=snapshots,
                    reason=reason,
                )
            )
    return tuple(attestations)


__all__ = [
    "MAX_MIRROR_SINGLE_FILE_BYTES",
    "MAX_MIRROR_TREE_FILES",
    "MAX_MIRROR_TREE_TOTAL_BYTES",
    "SnapshotMirrorVerification",
    "VerifiedMirrorAttestation",
    "load_pinned_mirror_rules",
    "mirror_path_matches",
    "verify_generated_mirrors",
]
