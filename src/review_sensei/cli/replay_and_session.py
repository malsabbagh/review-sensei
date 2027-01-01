"""ReviewSensei CLI subpackage module."""

# mypy: disable-error-code=override

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import sys
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path
from typing import NoReturn

from ..errors import ReviewInputError
from ..models import (
    ReviewRequest,
)
from ..planning import DEFAULT_TOTAL_WORK_BUDGET
from ..providers import ProviderSettings
from ..providers.profiles import get_provider_profile
from ..validation import read_bounded_utf8
from .inference_config import (
    DEFAULT_LOCAL_SESSION_SLOT,
    _explicit_cli_options,
    _facade,
)


class _SemanticsScanError(Exception):
    """Internal: the quiet scanner below rejected the invocation."""


class _QuietArgumentParser(argparse.ArgumentParser):
    """Argument parser that reports failures without writing to stderr."""

    def error(self, message: str) -> NoReturn:
        raise _SemanticsScanError(message)


def _operational_exit_semantics(argv: list[str]) -> bool:
    """Detect the operational contract when the flags could not be parsed.

    A dedicated scanner resolves the option the same way the review parser
    would, so abbreviations and ``--exit-semantics=operational`` spellings
    stay classified even when the review invocation itself was rejected.
    """

    scanner = _QuietArgumentParser(add_help=False)
    scanner.add_argument("--exit-semantics", choices=("review", "operational"))
    try:
        namespace, _ = scanner.parse_known_args(argv)
    except _SemanticsScanError:
        return False
    return namespace.exit_semantics == "operational"


def _local_session_repository() -> str:
    """Return the local session identity for the current working copy.

    The identity follows the working copy root's directory name, so renaming
    or moving that directory starts a new durable session.  Inside a Git
    checkout the root is the directory that holds ``.git``, which keeps one
    identity when the CLI is invoked from a subdirectory.
    """

    root = Path.cwd()
    for candidate in (root, *root.parents):
        if (candidate / ".git").exists():
            root = candidate
            break
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", root.name).strip("-._")
    return f"local/{(slug or 'workspace')[:90]}"


_LOCAL_REVISION = re.compile(r"^[a-f0-9]{40}$")


def _local_change_revision(label: str, content: str) -> str:
    """Return the derived 40-character revision for one local change.

    The value is a truncated SHA-256 over the label and content, not a Git
    object id.  The transaction gate, the durable session ledger, and the
    context snapshots all validate identity as 40 lowercase hexadecimal
    characters, so the derived shape is deliberate and validated here: a
    future change to the derivation fails at its source instead of surfacing
    as a misleading commit-SHA error from the transaction gate.
    """

    payload = (label + "\0" + content).encode("utf-8")
    # Not a Git object id; the 40-hex shape is the ledger's identity contract.
    revision = hashlib.sha256(payload).hexdigest()[:40]
    if _LOCAL_REVISION.fullmatch(revision) is None:
        raise ReviewInputError(
            "the derived local session revision is not a 40-character "
            "lowercase hexadecimal identity"
        )
    return revision


_SKIP_REPLAY_DIRS = frozenset(
    {".git", "__pycache__", ".venv", "node_modules", ".mypy_cache", ".ruff_cache"}
)
_MAX_REPLAY_FILE_BYTES = 4 * 1024 * 1024
_MAX_REPLAY_TREE_FILES = 2048
_MAX_REPLAY_TREE_BYTES = 16 * 1024 * 1024
_REPLAY_READ_CHUNK_BYTES = 65536


def _replay_file_digest(
    path: Path,
    *,
    max_bytes: int | None = None,
) -> str | None:
    effective_max_bytes = (
        _facade()._MAX_REPLAY_FILE_BYTES if max_bytes is None else max_bytes
    )
    try:
        if path.is_file() and not path.is_symlink():
            hasher = hashlib.sha256()
            total_bytes = 0
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(_REPLAY_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > effective_max_bytes:
                        return "unbounded:byte_budget:" + os.urandom(16).hex()
                    hasher.update(chunk)
            return hasher.hexdigest()
    except OSError:
        return "unreadable:" + os.urandom(16).hex()
    return None


def _replay_tree_digest(
    root: Path,
    *,
    ignore_names: frozenset[str] = frozenset(),
    max_files: int | None = None,
    max_bytes: int | None = None,
) -> str | None:
    effective_max_files = (
        _facade()._MAX_REPLAY_TREE_FILES if max_files is None else max_files
    )
    effective_max_bytes = (
        _facade()._MAX_REPLAY_TREE_BYTES if max_bytes is None else max_bytes
    )
    try:
        if not root.exists() or root.is_symlink():
            return None
        if root.is_file():
            if root.name in ignore_names:
                return None
            return _replay_file_digest(root, max_bytes=effective_max_bytes)
        if not root.is_dir():
            return None
        hasher = hashlib.sha256()
        file_count = 0
        total_bytes = 0
        pending = [root]
        entries: list[tuple[str, Path]] = []
        while pending:
            current = pending.pop()
            for child in sorted(current.iterdir(), key=lambda p: p.name):
                if child.is_symlink():
                    continue
                if child.is_dir():
                    if child.name not in _SKIP_REPLAY_DIRS:
                        if len(pending) >= effective_max_files:
                            return "unbounded:file_count:" + os.urandom(16).hex()
                        pending.append(child)
                elif child.is_file():
                    if child.name in ignore_names:
                        continue
                    if len(entries) >= effective_max_files:
                        return "unbounded:file_count:" + os.urandom(16).hex()
                    rel = child.relative_to(root).as_posix()
                    entries.append((rel, child))
        for rel, file_path in sorted(entries, key=lambda item: item[0]):
            file_count += 1
            hasher.update(rel.encode("utf-8") + b"\0")
            with file_path.open("rb") as handle:
                while True:
                    chunk = handle.read(_REPLAY_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > effective_max_bytes:
                        return "unbounded:byte_budget:" + os.urandom(16).hex()
                    hasher.update(chunk)
            hasher.update(b"\0")
        return hasher.hexdigest() if file_count or entries else None
    except OSError:
        return "unreadable:" + os.urandom(16).hex()


def _record_replay_disabled_reason(args: argparse.Namespace, digest: str) -> None:
    if getattr(args, "replay_disabled_reason", None) is not None:
        return
    if digest.startswith("unbounded:file_count:"):
        args.replay_disabled_reason = "file_count_exceeded"
    elif digest.startswith("unbounded:"):
        args.replay_disabled_reason = "byte_budget_exceeded"
    elif digest.startswith("unreadable:"):
        args.replay_disabled_reason = "io_error"


def _local_session_replay_context(args: argparse.Namespace) -> str:
    """Return a deterministic replay-context suffix for local session revisions."""

    fields: dict[str, object] = {}
    for key in (
        "config",
        "profile",
        "provider",
        "base_url",
        "model",
        "max_calls",
        "timeout_seconds",
        "max_retries",
        "max_output_tokens",
        "context_output_reserve_tokens",
        "review_mode",
        "instructions",
        "learning_root",
        "context_root",
        "categories_dir",
        "stages_dir",
        "enable_symbol_context",
        "orchestrate_large_changes",
    ):
        value = getattr(args, key, None)
        if value is not None and value is not False and value != "":
            fields[key] = str(value) if isinstance(value, Path) else value
    raw_config = getattr(args, "config", None)
    if isinstance(raw_config, Path):
        active_config = raw_config
    elif isinstance(raw_config, str) and raw_config.strip():
        active_config = Path(raw_config)
    else:
        active_config = Path(".reviewsensei.yml")
    digest = _replay_file_digest(active_config)
    if digest is not None:
        fields["config_sha256"] = digest
        _record_replay_disabled_reason(args, digest)
    for dir_key in ("learning_root", "context_root", "categories_dir", "stages_dir"):
        raw_dir = getattr(args, dir_key, None)
        if isinstance(raw_dir, (Path, str)) and str(raw_dir).strip():
            ignored = (
                frozenset({".reviewsensei.yml"})
                if dir_key in {"context_root", "learning_root"}
                else frozenset()
            )
            tree_digest = _replay_tree_digest(Path(raw_dir), ignore_names=ignored)
            if tree_digest is not None:
                fields[f"{dir_key}_sha256"] = tree_digest
                _record_replay_disabled_reason(args, tree_digest)
    disabled_reason = getattr(args, "replay_disabled_reason", None)
    if isinstance(disabled_reason, str) and disabled_reason:
        fields["replay_disabled_reason"] = disabled_reason
    if not fields:
        return ""
    return "\0" + json.dumps(fields, sort_keys=True, separators=(",", ":"))


def _prepare_local_session(
    args: argparse.Namespace, *, hosted_session_ledger: bool
) -> None:
    """Fill in the identity and storage a persistent local session needs.

    A local session reuses the durable session/transaction state under the
    platform per-user state directory, so the caller never has to supply a
    ledger path, a pull-request identity, or commit SHAs.  The head revision
    is derived from the supplied diff and effective replay context, so the
    same change stays stable across repeated local runs and an edited diff or
    changed review configuration/model/policy starts a distinct revision.
    """

    if hosted_session_ledger:
        raise ReviewInputError(
            "--local-session cannot be combined with --github-session-ledger"
        )
    from ..session import default_local_session_root

    if args.session_ledger is None:
        args.session_ledger = default_local_session_root()
    if not args.repository:
        args.repository = _local_session_repository()
    if args.pull_request is None:
        args.pull_request = DEFAULT_LOCAL_SESSION_SLOT
    replay_context = _local_session_replay_context(args)
    if args.head_sha is None:
        diff = read_bounded_utf8(
            args.diff,
            maximum=DEFAULT_TOTAL_WORK_BUDGET.max_total_diff_bytes,
            label="diff",
        )
        args.head_sha = _local_change_revision(
            "review-sensei-local-head", diff + replay_context
        )
    if args.base_sha is None:
        args.base_sha = _local_change_revision(
            "review-sensei-local-base", args.repository + replay_context
        )


def _checkpoint_cache_request(
    request: ReviewRequest,
    *,
    base_sha: str | None,
    head_sha: str | None,
) -> ReviewRequest:
    """Return the request the durable checkpoint binds to the trusted SHAs.

    The live inference request deliberately stays unbound: ADR 0053 keeps F2 off
    the inference path, so `service.run` must never derive coverage or cache
    identity from the trusted SHAs. Only this copy carries them, and it is used
    solely to derive the checkpoint cache key, which keeps the invariant in one
    place instead of depending on where a caller happens to build the key.
    """

    return replace(
        request,
        base_sha=(base_sha or "").strip().lower() or None,
        head_sha=(head_sha or "").strip().lower() or None,
    )


def _transaction_provider_identity(
    settings: ProviderSettings,
) -> tuple[dict[str, object], str | None]:
    """Return secret-free provider identity and the effective model.

    ``ProviderSettings`` is the same normalized object passed to stage
    routing. Named profiles intentionally leave omitted fields as ``None`` in
    that object, so fill those values from the immutable profile definition
    before hashing. Credentials are deliberately excluded.
    """

    provider_name = settings.name.strip().lower()
    profile = get_provider_profile(settings.profile) if settings.profile else None
    model = settings.model
    base_url = settings.base_url or (profile.base_url if profile is not None else None)
    timeout_seconds = settings.timeout_seconds
    max_output_tokens = settings.wire_output_tokens
    allow_custom_endpoint = settings.allow_custom_endpoint
    routing_policy = settings.openrouter_policy
    if profile is not None:
        timeout_seconds = (
            settings.timeout_seconds
            if settings.timeout_seconds is not None
            else profile.timeout_seconds
        )
        max_output_tokens = (
            settings.max_output_tokens
            if settings.max_output_tokens is not None
            else profile.max_output_tokens
        )
        allow_custom_endpoint = settings.allow_custom_endpoint
        routing_policy = settings.openrouter_policy or profile.openrouter_policy
    provider_identity: dict[str, object] = {
        "name": provider_name,
        "profile": profile.name if profile is not None else None,
        "base_url": base_url,
        "timeout_seconds": timeout_seconds,
        "max_output_tokens": max_output_tokens,
        "allow_custom_endpoint": allow_custom_endpoint,
        "openrouter_policy": (
            dict(routing_policy.identity_fields())
            if routing_policy is not None
            else None
        ),
    }
    if settings.native_cli_binding is not None:
        # The frozen context shape already has one opaque destination identity.
        # Bind the executable, operator home and effort without retaining paths.
        provider_identity["base_url"] = settings.native_cli_binding.route_identity(
            provider_name, settings.reasoning_effort
        )
    return provider_identity, model


class _ProviderArgumentParser(argparse.ArgumentParser):
    """Remember explicitly supplied flags without inventing an inference route."""

    def parse_args(
        self,
        args: Iterable[str] | None = None,
        namespace: argparse.Namespace | None = None,
    ) -> argparse.Namespace:
        raw_arguments = list(args) if args is not None else sys.argv[1:]
        parsed = super().parse_args(args, namespace)
        parsed._explicit_cli_options = _explicit_cli_options(self, raw_arguments)
        return parsed


def _package_version() -> str:
    try:
        return importlib.metadata.version("review-sensei")
    except importlib.metadata.PackageNotFoundError as exc:
        raise ReviewInputError("review-sensei package metadata is unavailable") from exc
