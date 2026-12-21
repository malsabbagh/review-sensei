"""Additive portable candidate v2 (``sensei.candidate/2.0``) binding and diff correspondence (#683).

Preserves ``sensei.candidate/1.0``, ``review-correspondence/2``, and all archived
v1 records untouched while generalizing offline diff correspondence to bind
``SourceSubject``, ``VerificationContract``, and component ``ExecutionBinding``
identities with explicit generation profiles and original digests.

This module performs read-only verification against immutable Git objects and
never imports peer packages, invokes inference, mutates Git refs, or authorizes
delivery/publication.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from io import StringIO
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .diff import DiffFileRecord, analyze_diff, analyze_materialized_file_diff
from .diff_inventory import build_diff_inventory
from .errors import ReviewInputError
from .primary_diff_planner import compute_hunk_id

SOURCE_SUBJECT_SCHEMA = "sensei.source-subject/2.0"
VERIFICATION_CONTRACT_SCHEMA = "sensei.verification-contract/2.0"
EXECUTION_BINDING_SCHEMA = "sensei.execution-binding/2.0"
CANDIDATE_V2_SCHEMA = "sensei.candidate/2.0"
CANDIDATE_V1_SCHEMA = "sensei.candidate/1.0"

ALLOWED_ROLES = frozenset({"code", "manager", "qa", "review"})
_SOURCE_SUBJECT_KEYS = frozenset(
    {
        "schema",
        "repository_id",
        "base_commit",
        "merge_base_commit",
        "commit",
        "tree",
        "diff_sha256",
        "dirty",
        "untracked_sha256",
    }
)
_VERIFICATION_CONTRACT_KEYS = frozenset(
    {
        "schema",
        "policy_sha256",
        "suite_id",
        "oracle_sha256",
        "fixture_sha256",
        "required_roles",
    }
)
_EXECUTION_BINDING_KEYS = frozenset(
    {
        "schema",
        "component",
        "execution_id",
        "workspace_digest",
        "environment_sha256",
        "tool_version",
        "generation_profile",
    }
)
_CANDIDATE_V2_KEYS = frozenset(
    {
        "schema",
        "source_subject",
        "source_subject_sha256",
        "verification_contract",
        "verification_contract_sha256",
        "portable_identity_sha256",
        "execution_binding",
        "execution_binding_sha256",
        "v1_projection_sha256",
    }
)
_CANDIDATE_V1_KEYS = frozenset(
    {
        "schema",
        "repository",
        "base_commit",
        "commit",
        "tree",
        "dirty",
        "untracked_sha256",
        "diff_sha256",
        "fixture_sha256",
        "environment_sha256",
    }
)

_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REPO_SLUG_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)+$"
)
_SCP_URI_RE = re.compile(
    r"^git@[A-Za-z0-9.-]+:[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)+(?:\.git)?$"
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_INDEX_RE = re.compile(
    r"^index ([0-9a-f]{4,40})\.\.([0-9a-f]{4,40})(?: (100644|100755))?$"
)
_NO_NEWLINE = "\\ No newline at end of file"

_ALLOWED_URI_SCHEMES = frozenset(
    {"https", "http", "ssh", "git", "git+https", "git+ssh"}
)
_MAX_ARTIFACT_BYTES = 1 << 20
_MAX_TOTAL_BLOB_BYTES = 8 * _MAX_ARTIFACT_BYTES
_MAX_CHANGED_FILES = 32
_MAX_STRING_BYTES = 256
_MAX_DIFF_BYTES = 4 * _MAX_ARTIFACT_BYTES
_GIT_FAILURE_CODES = {
    "rev-parse": "git-rev-parse-failed",
    "merge-base": "git-merge-base-failed",
    "diff-tree": "git-diff-tree-failed",
    "cat-file": "git-cat-file-failed",
}


class PortableV2Error(ReviewInputError):
    """Fixed diagnostic failure for portable v2 validation or correspondence.

    Messages are bounded diagnostic codes and never include raw source, local
    filesystem paths, or credentials.
    """


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise PortableV2Error(reason)


def canonical_json(obj: Any) -> bytes:
    """Encode a JSON object deterministically using the shared canonical v2 format."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    """Return lowercase 64-hex SHA-256 of ``canonical_json(obj)``."""
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def bytes_sha256(raw: bytes) -> str:
    """Return lowercase 64-hex SHA-256 of raw bytes."""
    return hashlib.sha256(raw).hexdigest()


def _is_sha1(value: Any) -> bool:
    return type(value) is str and _SHA1_RE.fullmatch(value) is not None


def _is_sha256(value: Any) -> bool:
    return type(value) is str and _SHA256_RE.fullmatch(value) is not None


def _is_bounded_text(value: Any) -> bool:
    if type(value) is not str:
        return False
    if not value or value != value.strip():
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    return len(value.encode("utf-8")) <= _MAX_STRING_BYTES


def validate_repository_id(value: Any) -> str:
    """Validate that ``repository_id`` is a logical repo slug or URI, never a local path."""
    _require(_is_bounded_text(value), "invalid-repository-id")
    assert isinstance(value, str)
    _require(
        not value.startswith(("/", "\\", "~", "./", "../", ".\\"))
        and value not in {".", ".."}
        and _WINDOWS_DRIVE_RE.match(value) is None
        and "\\" not in value
        and not any(ch.isspace() for ch in value),
        "local-path-repository-id",
    )
    if "://" in value:
        try:
            parsed = urlsplit(value)
        except ValueError as exc:
            raise PortableV2Error("invalid-repository-id") from exc
        _require(
            parsed.scheme.lower() in _ALLOWED_URI_SCHEMES
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and not parsed.query
            and not parsed.fragment
            and bool(parsed.path.strip("/")),
            "invalid-repository-id",
        )
        segments = [seg for seg in parsed.path.split("/") if seg]
        _require(
            len(segments) >= 2 and all(seg not in {".", ".."} for seg in segments),
            "invalid-repository-id",
        )
        return value
    if value.startswith("git@"):
        _require(_SCP_URI_RE.fullmatch(value) is not None, "invalid-repository-id")
        return value
    _require(
        _REPO_SLUG_RE.fullmatch(value) is not None
        and all(seg not in {".", ".."} for seg in value.split("/")),
        "invalid-repository-id",
    )
    return value


def validate_source_subject(subject: Any) -> dict[str, Any]:
    """Validate a closed ``sensei.source-subject/2.0`` dictionary."""
    _require(
        type(subject) is dict and set(subject) == _SOURCE_SUBJECT_KEYS,
        "source-subject-keys",
    )
    _require(subject["schema"] == SOURCE_SUBJECT_SCHEMA, "source-subject-schema")
    validate_repository_id(subject["repository_id"])
    for key in ("base_commit", "merge_base_commit", "commit", "tree"):
        _require(_is_sha1(subject[key]), f"source-subject-{key}")
    _require(_is_sha256(subject["diff_sha256"]), "source-subject-diff-sha256")
    _require(subject["dirty"] is False, "source-subject-dirty")
    _require(_is_sha256(subject["untracked_sha256"]), "source-subject-untracked-sha256")
    return dict(subject)


def build_source_subject(
    *,
    repository_id: str,
    base_commit: str,
    merge_base_commit: str,
    commit: str,
    tree: str,
    diff_sha256: str,
    dirty: bool = False,
    untracked_sha256: str | None = None,
) -> dict[str, Any]:
    """Build and validate a closed ``sensei.source-subject/2.0`` object."""
    obj: dict[str, Any] = {
        "schema": SOURCE_SUBJECT_SCHEMA,
        "repository_id": repository_id,
        "base_commit": base_commit,
        "merge_base_commit": merge_base_commit,
        "commit": commit,
        "tree": tree,
        "diff_sha256": diff_sha256,
        "dirty": dirty,
        "untracked_sha256": (
            bytes_sha256(b"[]") if untracked_sha256 is None else untracked_sha256
        ),
    }
    return validate_source_subject(obj)


def validate_verification_contract(contract: Any) -> dict[str, Any]:
    """Validate a closed ``sensei.verification-contract/2.0`` dictionary."""
    _require(
        type(contract) is dict and set(contract) == _VERIFICATION_CONTRACT_KEYS,
        "verification-contract-keys",
    )
    _require(
        contract["schema"] == VERIFICATION_CONTRACT_SCHEMA,
        "verification-contract-schema",
    )
    for key in ("policy_sha256", "oracle_sha256", "fixture_sha256"):
        _require(_is_sha256(contract[key]), f"verification-contract-{key}")
    _require(_is_bounded_text(contract["suite_id"]), "verification-contract-suite-id")
    roles = contract["required_roles"]
    _require(
        type(roles) is list
        and bool(roles)
        and all(type(role) is str and role in ALLOWED_ROLES for role in roles)
        and len(roles) == len(set(roles))
        and roles == sorted(roles),
        "verification-contract-roles",
    )
    return {**contract, "required_roles": list(roles)}


def build_verification_contract(
    *,
    policy_sha256: str,
    suite_id: str,
    oracle_sha256: str,
    fixture_sha256: str,
    required_roles: Sequence[str],
) -> dict[str, Any]:
    """Build and validate a closed ``sensei.verification-contract/2.0`` object."""
    obj: dict[str, Any] = {
        "schema": VERIFICATION_CONTRACT_SCHEMA,
        "policy_sha256": policy_sha256,
        "suite_id": suite_id,
        "oracle_sha256": oracle_sha256,
        "fixture_sha256": fixture_sha256,
        "required_roles": list(required_roles),
    }
    return validate_verification_contract(obj)


def validate_execution_binding(binding: Any) -> dict[str, Any]:
    """Validate a closed ``sensei.execution-binding/2.0`` dictionary."""
    _require(
        type(binding) is dict and set(binding) == _EXECUTION_BINDING_KEYS,
        "execution-binding-keys",
    )
    _require(binding["schema"] == EXECUTION_BINDING_SCHEMA, "execution-binding-schema")
    _require(
        type(binding["component"]) is str and binding["component"] in ALLOWED_ROLES,
        "execution-binding-component",
    )
    for key in ("execution_id", "tool_version", "generation_profile"):
        _require(_is_bounded_text(binding[key]), f"execution-binding-{key}")
    for key in ("workspace_digest", "environment_sha256"):
        _require(_is_sha256(binding[key]), f"execution-binding-{key}")
    return dict(binding)


def build_execution_binding(
    *,
    component: str,
    execution_id: str,
    workspace_digest: str,
    environment_sha256: str,
    tool_version: str,
    generation_profile: str,
) -> dict[str, Any]:
    """Build and validate a closed ``sensei.execution-binding/2.0`` object."""
    obj: dict[str, Any] = {
        "schema": EXECUTION_BINDING_SCHEMA,
        "component": component,
        "execution_id": execution_id,
        "workspace_digest": workspace_digest,
        "environment_sha256": environment_sha256,
        "tool_version": tool_version,
        "generation_profile": generation_profile,
    }
    return validate_execution_binding(obj)


def compute_portable_identity_sha256(
    source_subject_sha256: str,
    verification_contract_sha256: str,
) -> str:
    """Compute the shared portable identity digest across workspaces and components."""
    _require(_is_sha256(source_subject_sha256), "source-subject-digest")
    _require(_is_sha256(verification_contract_sha256), "verification-contract-digest")
    return canonical_sha256(
        {
            "source_subject_sha256": source_subject_sha256,
            "verification_contract_sha256": verification_contract_sha256,
        }
    )


def project_v1_candidate_digest(v1_candidate: Mapping[str, Any]) -> str:
    """Return canonical SHA-256 of an archived ``sensei.candidate/1.0`` record.

    Leaves the input record unmodified and never alters v1 validators.
    """
    _require(
        isinstance(v1_candidate, Mapping)
        and set(v1_candidate) == _CANDIDATE_V1_KEYS
        and v1_candidate.get("schema") == CANDIDATE_V1_SCHEMA
        and v1_candidate.get("dirty") is False,
        "invalid-v1-projection",
    )
    for key in ("base_commit", "commit", "tree"):
        _require(_is_sha1(v1_candidate[key]), "invalid-v1-projection")
    for key in (
        "untracked_sha256",
        "diff_sha256",
        "fixture_sha256",
        "environment_sha256",
    ):
        _require(_is_sha256(v1_candidate[key]), "invalid-v1-projection")
    _require(_is_bounded_text(v1_candidate["repository"]), "invalid-v1-projection")
    return canonical_sha256(dict(v1_candidate))


def build_candidate_v2(
    *,
    source_subject: Mapping[str, Any],
    verification_contract: Mapping[str, Any],
    execution_binding: Mapping[str, Any],
    v1_projection_sha256: str | None = None,
) -> dict[str, Any]:
    """Construct and validate a closed ``sensei.candidate/2.0`` envelope."""
    valid_subject = validate_source_subject(dict(source_subject))
    valid_contract = validate_verification_contract(dict(verification_contract))
    valid_binding = validate_execution_binding(dict(execution_binding))
    subject_digest = canonical_sha256(valid_subject)
    contract_digest = canonical_sha256(valid_contract)
    binding_digest = canonical_sha256(valid_binding)
    envelope: dict[str, Any] = {
        "schema": CANDIDATE_V2_SCHEMA,
        "source_subject": valid_subject,
        "source_subject_sha256": subject_digest,
        "verification_contract": valid_contract,
        "verification_contract_sha256": contract_digest,
        "portable_identity_sha256": compute_portable_identity_sha256(
            subject_digest, contract_digest
        ),
        "execution_binding": valid_binding,
        "execution_binding_sha256": binding_digest,
        "v1_projection_sha256": v1_projection_sha256,
    }
    return validate_candidate_v2(envelope)


def validate_candidate_v2(envelope: Any) -> dict[str, Any]:
    """Validate a closed ``sensei.candidate/2.0`` envelope and all embedded digests."""
    _require(
        type(envelope) is dict and set(envelope) == _CANDIDATE_V2_KEYS,
        "candidate-v2-keys",
    )
    _require(envelope["schema"] == CANDIDATE_V2_SCHEMA, "candidate-v2-schema")
    valid_subject = validate_source_subject(envelope["source_subject"])
    valid_contract = validate_verification_contract(envelope["verification_contract"])
    valid_binding = validate_execution_binding(envelope["execution_binding"])

    subject_digest = canonical_sha256(valid_subject)
    contract_digest = canonical_sha256(valid_contract)
    binding_digest = canonical_sha256(valid_binding)
    portable_digest = compute_portable_identity_sha256(subject_digest, contract_digest)

    _require(
        envelope["source_subject_sha256"] == subject_digest,
        "candidate-v2-source-digest",
    )
    _require(
        envelope["verification_contract_sha256"] == contract_digest,
        "candidate-v2-contract-digest",
    )
    _require(
        envelope["portable_identity_sha256"] == portable_digest,
        "candidate-v2-portable-digest",
    )
    _require(
        envelope["execution_binding_sha256"] == binding_digest,
        "candidate-v2-execution-digest",
    )
    v1_proj = envelope["v1_projection_sha256"]
    _require(v1_proj is None or _is_sha256(v1_proj), "candidate-v2-v1-projection")
    return {
        "schema": CANDIDATE_V2_SCHEMA,
        "source_subject": valid_subject,
        "source_subject_sha256": subject_digest,
        "verification_contract": valid_contract,
        "verification_contract_sha256": contract_digest,
        "portable_identity_sha256": portable_digest,
        "execution_binding": valid_binding,
        "execution_binding_sha256": binding_digest,
        "v1_projection_sha256": v1_proj,
    }


def verify_shared_portable_identity(
    first: Mapping[str, Any],
    second: Mapping[str, Any],
) -> dict[str, Any]:
    """Verify two ``sensei.candidate/2.0`` envelopes share one portable identity.

    Demonstrates workspace independence: ``workspace_digest``, ``execution_id``,
    ``environment_sha256``, ``tool_version``, and ``generation_profile`` live in
    ``execution_binding`` and may differ while ``portable_identity_sha256`` matches.
    """
    a = validate_candidate_v2(dict(first))
    b = validate_candidate_v2(dict(second))
    _require(
        a["portable_identity_sha256"] == b["portable_identity_sha256"],
        "portable-identity-mismatch",
    )
    return {
        "schema": "review-sensei.portable-identity-check/2.0",
        "portable_identity_sha256": a["portable_identity_sha256"],
        "source_subject_sha256": a["source_subject_sha256"],
        "verification_contract_sha256": a["verification_contract_sha256"],
        "distinct_workspace": (
            a["execution_binding"]["workspace_digest"]
            != b["execution_binding"]["workspace_digest"]
        ),
        "distinct_execution": (
            a["execution_binding"]["execution_id"]
            != b["execution_binding"]["execution_id"]
        ),
        "execution_bindings": [
            {
                "component": a["execution_binding"]["component"],
                "execution_id": a["execution_binding"]["execution_id"],
                "workspace_digest": a["execution_binding"]["workspace_digest"],
                "generation_profile": a["execution_binding"]["generation_profile"],
                "execution_binding_sha256": a["execution_binding_sha256"],
            },
            {
                "component": b["execution_binding"]["component"],
                "execution_id": b["execution_binding"]["execution_id"],
                "workspace_digest": b["execution_binding"]["workspace_digest"],
                "generation_profile": b["execution_binding"]["generation_profile"],
                "execution_binding_sha256": b["execution_binding_sha256"],
            },
        ],
        "delivery_authorized": False,
        "publication": None,
        "fabricated_passes": 0,
    }


class _BlobLineEvidence:
    """Self-contained reconciliation of one unified diff record against Git blobs."""

    def __init__(self, base_text: str | None, head_text: str | None) -> None:
        self.base = list(StringIO(base_text or "", newline="\n"))
        self.head = list(StringIO(head_text or "", newline="\n"))

    def matches(self, record: DiffFileRecord) -> bool:
        if record.binary:
            return False
        old = new = 0
        for hunk in record.hunks:
            old_start = hunk.old_start - int(hunk.old_count != 0)
            new_start = hunk.new_start - int(hunk.new_count != 0)
            gap = old_start - old
            if (
                gap < 0
                or gap != new_start - new
                or old_start + hunk.old_count > len(self.base)
                or new_start + hunk.new_count > len(self.head)
                or self.base[old:old_start] != self.head[new:new_start]
            ):
                return False
            old, new = old_start, new_start
            rows = hunk.text.removesuffix("\n").split("\n")
            i = 1
            while i < len(rows):
                row = rows[i]
                i += 1
                if not row or row[0] not in " +-":
                    return False
                content = row[1:]
                if i < len(rows) and rows[i] == _NO_NEWLINE:
                    i += 1
                else:
                    content += "\n"
                if row[0] in " -":
                    if old >= len(self.base) or self.base[old] != content:
                        return False
                    old += 1
                if row[0] in " +":
                    if new >= len(self.head) or self.head[new] != content:
                        return False
                    new += 1
            if old != old_start + hunk.old_count or new != new_start + hunk.new_count:
                return False
        return self.base[old:] == self.head[new:]

    def unified_diff(self, fromfile: str, tofile: str) -> str:
        return "".join(
            row if row.endswith("\n") else f"{row}\n{_NO_NEWLINE}\n"
            for row in difflib.unified_diff(
                self.base, self.head, fromfile=fromfile, tofile=tofile
            )
        )


def _git_readonly(repo: Path, *args: str) -> bytes:
    """Run a bounded read-only Git object query against a trusted mirror.

    Caller must supply a trusted checkout/mirror (never an attacker-controlled
    ``.git`` directory). Ambient ``GIT_DIR`` / ``GIT_WORK_TREE`` variables are
    excluded, system/global configs and attributes are disabled, and filters,
    external diffs, hooks, fsmonitor, and pagers are neutralized. Stdout is
    capped at ``_MAX_ARTIFACT_BYTES`` (1 MiB per Git call).
    """
    env = {
        k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TMPDIR") if k in os.environ
    }
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_ALLOW_PROTOCOL="",
        GIT_TERMINAL_PROMPT="0",
    )
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(
            [
                "git",
                "--no-optional-locks",
                "-c",
                "core.hooksPath=" + os.devnull,
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.attributesFile=" + os.devnull,
                "-c",
                "core.pager=cat",
                "-c",
                "diff.external=",
                "-c",
                "filter.lfs.smudge=",
                "-c",
                "filter.lfs.clean=",
                "-C",
                str(repo),
                *args,
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdout=output,
            timeout=10,
            check=False,
        )
        if result.returncode:
            raise PortableV2Error(_GIT_FAILURE_CODES.get(args[0], "git-command-failed"))
        _require(output.tell() <= _MAX_ARTIFACT_BYTES, "git-output-limit")
        output.seek(0)
        return output.read()


def _parse_diff_records(text: str) -> dict[str, DiffFileRecord]:
    analysis = analyze_diff(text)
    rows = {r.canonical_path: r for r in analysis.file_records if r.canonical_path}
    _require(
        analysis.enumeration_complete
        and not analysis.binary_paths
        and not analysis.renamed_paths
        and len(rows) == len(analysis.file_records)
        and bool(rows)
        and "".join(r.text for r in rows.values()) == text
        and all(
            r.hunks
            and r.header.startswith("diff --git ")
            and all(h.added_lines or h.deleted_lines for h in r.hunks)
            for r in rows.values()
        ),
        "unsupported-diff",
    )
    return rows


def _verify_record_metadata(
    record: DiffFileRecord,
    *,
    kind: str,
    mode: str,
    old_oid: str,
    new_oid: str,
    require_extra: bool,
) -> None:
    lines = record.header.rstrip("\n").split("\n")
    _require(
        len(lines) >= 3
        and lines[-2].startswith("--- ")
        and lines[-1].startswith("+++ "),
        "diff-metadata",
    )
    extra = lines[1:-2]
    _require(
        all(
            line.startswith(("new file mode ", "deleted file mode ", "index "))
            for line in extra
        ),
        "diff-metadata",
    )
    if not extra and not require_extra:
        return
    if kind != "M":
        prefix = "new" if kind == "A" else "deleted"
        _require(
            bool(extra) and extra.pop(0) == f"{prefix} file mode {mode}",
            "diff-mode",
        )
    _require(len(extra) == 1, "diff-metadata")
    match = _INDEX_RE.fullmatch(extra[0])
    _require(
        match is not None
        and old_oid.startswith(match.group(1))
        and new_oid.startswith(match.group(2))
        and (kind != "M" or match.group(3) == mode),
        "diff-blob-id",
    )


def _validate_local_coverage(
    local_inventory: dict[str, Any],
    covered_paths: Sequence[str] | None,
    covered_hunks: int | Sequence[dict[str, Any]] | None,
) -> tuple[list[str], int]:
    expected_paths = list(local_inventory["paths"])
    expected_hunks = list(local_inventory["hunks"])
    if covered_paths is None:
        return expected_paths, len(expected_hunks)
    _require(
        isinstance(covered_paths, Sequence)
        and not isinstance(covered_paths, (str, bytes))
        and all(type(p) is str and bool(p) for p in covered_paths),
        "local-coverage-paths",
    )
    paths_list = list(covered_paths)
    _require(
        len(paths_list) == len(set(paths_list)) and paths_list == expected_paths,
        "local-coverage-mismatch",
    )
    if covered_hunks is None:
        return paths_list, len(expected_hunks)
    if type(covered_hunks) is int:
        _require(covered_hunks == len(expected_hunks), "local-coverage-hunks")
        return paths_list, covered_hunks
    _require(
        isinstance(covered_hunks, Sequence)
        and not isinstance(covered_hunks, (str, bytes))
        and list(covered_hunks) == expected_hunks,
        "local-coverage-hunks",
    )
    return paths_list, len(expected_hunks)


def _validate_hosted_coverage(
    hosted_rows: dict[str, DiffFileRecord],
    hosted_covered_hunk_ids: Sequence[str] | None,
) -> list[str]:
    expected_ids: list[str] = []
    for path, record in hosted_rows.items():
        file_hunks = analyze_materialized_file_diff(record.text).hunk_records
        expected_ids.extend(compute_hunk_id(path, h) for h in file_hunks)
    _require(
        len(expected_ids) == len(set(expected_ids)),
        "ambiguous-hosted-hunk-ids",
    )
    if hosted_covered_hunk_ids is None:
        return expected_ids
    _require(
        isinstance(hosted_covered_hunk_ids, Sequence)
        and not isinstance(hosted_covered_hunk_ids, (str, bytes))
        and all(type(hid) is str and bool(hid) for hid in hosted_covered_hunk_ids),
        "hosted-coverage-hunks",
    )
    actual_ids = list(hosted_covered_hunk_ids)
    _require(
        len(actual_ids) == len(set(actual_ids))
        and set(actual_ids) == set(expected_ids),
        "hosted-coverage-mismatch",
    )
    return actual_ids


def compare_portable_v2_correspondence(
    repo: Path,
    *,
    local_candidate: Mapping[str, Any],
    hosted_candidate: Mapping[str, Any],
    local_diff: bytes,
    hosted_diff: bytes,
    local_covered_paths: Sequence[str] | None = None,
    local_covered_hunks: int | Sequence[dict[str, Any]] | None = None,
    hosted_covered_hunk_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compare local Git and reconstructed hosted diffs under ``sensei.candidate/2.0``.

    Generalizes ``#733``/``#775`` offline correspondence:
    - Validates both closed ``sensei.candidate/2.0`` envelopes and requires
      ``component == "review"`` plus identical ``VerificationContract`` and
      immutable Git subject (``repository_id``, ``base_commit``,
      ``merge_base_commit``, ``commit``, ``tree``, ``dirty=False``,
      ``untracked_sha256``).
    - Retains both raw diff digests and both ``generation_profile`` values.
    - Reconciles every changed regular file against immutable Git blobs and
      modes from ``repo`` (rejecting missing, extra, ambiguous, binary, renamed,
      or mode-changed entries).
    - Verifies independent local and hosted coverage inventories.
    - Always reports ``delivery_authorized: False``, ``publication: None``, and
      ``fabricated_passes: 0``.
    - Enforces bounded read-only limits: at most 32 changed paths, 1 MiB per
      artifact or blob, and 8 MiB total changed blob bytes. ``repo`` must be a
      trusted Git mirror/checkout.
    """
    _require(
        type(local_diff) is bytes and 0 < len(local_diff) <= _MAX_DIFF_BYTES,
        "local-diff-size",
    )
    _require(
        type(hosted_diff) is bytes and 0 < len(hosted_diff) <= _MAX_DIFF_BYTES,
        "hosted-diff-size",
    )
    local_env = validate_candidate_v2(dict(local_candidate))
    hosted_env = validate_candidate_v2(dict(hosted_candidate))

    local_exec = local_env["execution_binding"]
    hosted_exec = hosted_env["execution_binding"]
    _require(local_exec["component"] == "review", "local-component-not-review")
    _require(hosted_exec["component"] == "review", "hosted-component-not-review")
    _require(
        local_env["verification_contract_sha256"]
        == hosted_env["verification_contract_sha256"],
        "verification-contract-mismatch",
    )

    ls = local_env["source_subject"]
    hs = hosted_env["source_subject"]
    for key in (
        "repository_id",
        "base_commit",
        "merge_base_commit",
        "commit",
        "tree",
        "dirty",
        "untracked_sha256",
    ):
        _require(ls[key] == hs[key], f"subject-mismatch-{key}")

    local_diff_sha256 = bytes_sha256(local_diff)
    hosted_diff_sha256 = bytes_sha256(hosted_diff)
    _require(ls["diff_sha256"] == local_diff_sha256, "local-diff-digest-mismatch")
    _require(hs["diff_sha256"] == hosted_diff_sha256, "hosted-diff-digest-mismatch")

    try:
        local_text = local_diff.decode("utf-8")
        hosted_text = hosted_diff.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PortableV2Error("invalid-diff-utf8") from exc

    local_rows = _parse_diff_records(local_text)
    hosted_rows = _parse_diff_records(hosted_text)
    local_inventory = build_diff_inventory(local_text)

    covered_paths, covered_hunk_count = _validate_local_coverage(
        local_inventory, local_covered_paths, local_covered_hunks
    )
    hosted_hunk_ids = _validate_hosted_coverage(hosted_rows, hosted_covered_hunk_ids)

    repo_path = Path(repo)
    _require(repo_path.is_dir(), "git-repository-missing")
    _require(
        _git_readonly(repo_path, "rev-parse", "--is-shallow-repository").strip()
        == b"false",
        "git-shallow-repository",
    )
    merge_bases = _git_readonly(
        repo_path, "merge-base", "--all", ls["base_commit"], ls["commit"]
    ).splitlines()
    _require(merge_bases == [ls["merge_base_commit"].encode("ascii")], "git-merge-base")
    tree_sha = (
        _git_readonly(repo_path, "rev-parse", "--verify", ls["commit"] + "^{tree}")
        .strip()
        .decode("ascii")
    )
    _require(tree_sha == ls["tree"], "git-tree-mismatch")

    metadata = (
        _git_readonly(
            repo_path,
            "diff-tree",
            "-r",
            "-z",
            "--raw",
            "--no-commit-id",
            "--no-abbrev",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            "--no-renames",
            ls["merge_base_commit"],
            ls["commit"],
            "--",
        )
        .decode("utf-8")
        .split("\0")
    )
    _require(
        3 <= len(metadata) <= (2 * _MAX_CHANGED_FILES + 1)
        and metadata[-1] == ""
        and len(metadata) % 2 == 1,
        "git-change-limit",
    )

    remaining = _MAX_TOTAL_BLOB_BYTES

    def load_blob(oid: str) -> str | None:
        nonlocal remaining
        if oid == "0" * 40:
            return None
        raw_size = _git_readonly(repo_path, "cat-file", "-s", oid).strip()
        _require(raw_size.isdigit(), "git-blob-size-invalid")
        size = int(raw_size)
        _require(0 <= size <= min(remaining, _MAX_ARTIFACT_BYTES), "git-blob-limit")
        remaining -= size
        data = _git_readonly(repo_path, "cat-file", "blob", oid)
        _require(
            len(data) == size
            and b"\0" not in data
            and hashlib.sha1(
                f"blob {size}\0".encode("ascii") + data,
                usedforsecurity=False,
            ).hexdigest()
            == oid,
            "git-blob-mismatch",
        )
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PortableV2Error("git-blob-utf8") from exc

    seen: set[str] = set()
    for i in range(0, len(metadata) - 1, 2):
        before, after, old_oid, new_oid, kind = metadata[i].removeprefix(":").split()
        path = metadata[i + 1]
        _require(
            kind in ("A", "D", "M")
            and path not in seen
            and path in local_rows
            and path in hosted_rows,
            "changed-path-mismatch",
        )
        seen.add(path)
        mode = after if kind != "D" else before
        _require(
            mode in ("100644", "100755") and (kind != "M" or before == after),
            "diff-mode",
        )
        witness = _BlobLineEvidence(load_blob(old_oid), load_blob(new_oid))
        local_rec = local_rows[path]
        hosted_rec = hosted_rows[path]
        for rec, require_extra in ((local_rec, True), (hosted_rec, False)):
            _require(
                rec.old_path == (None if kind == "A" else path)
                and rec.new_path == (None if kind == "D" else path)
                and witness.matches(rec),
                "blob-mismatch",
            )
            _verify_record_metadata(
                rec,
                kind=kind,
                mode=mode,
                old_oid=old_oid,
                new_oid=new_oid,
                require_extra=require_extra,
            )
        _require(
            local_rec.added_lines == hosted_rec.added_lines
            and local_rec.deleted_lines == hosted_rec.deleted_lines,
            "edit-map-mismatch",
        )

    _require(seen == set(local_rows) == set(hosted_rows), "changed-path-mismatch")
    mapping = "identical" if local_diff == hosted_diff else "same-blob-edits"
    return {
        "schema": "review-sensei.portable-correspondence/2.0",
        "status": "corresponds",
        "mapping": mapping,
        "repository_id": ls["repository_id"],
        "base_commit": ls["base_commit"],
        "merge_base_commit": ls["merge_base_commit"],
        "commit": ls["commit"],
        "tree": ls["tree"],
        "portable_identity_equal": (
            local_env["portable_identity_sha256"]
            == hosted_env["portable_identity_sha256"]
        ),
        "local": {
            "portable_identity_sha256": local_env["portable_identity_sha256"],
            "source_subject_sha256": local_env["source_subject_sha256"],
            "execution_binding_sha256": local_env["execution_binding_sha256"],
            "execution_id": local_exec["execution_id"],
            "workspace_digest": local_exec["workspace_digest"],
            "generation_profile": local_exec["generation_profile"],
            "diff_sha256": local_diff_sha256,
            "inventory_sha256": canonical_sha256(local_inventory),
            "covered_paths": covered_paths,
            "covered_hunks": covered_hunk_count,
            "v1_projection_sha256": local_env["v1_projection_sha256"],
        },
        "hosted": {
            "portable_identity_sha256": hosted_env["portable_identity_sha256"],
            "source_subject_sha256": hosted_env["source_subject_sha256"],
            "execution_binding_sha256": hosted_env["execution_binding_sha256"],
            "execution_id": hosted_exec["execution_id"],
            "workspace_digest": hosted_exec["workspace_digest"],
            "generation_profile": hosted_exec["generation_profile"],
            "diff_sha256": hosted_diff_sha256,
            "covered_paths": list(hosted_rows),
            "covered_hunk_ids": hosted_hunk_ids,
            "v1_projection_sha256": hosted_env["v1_projection_sha256"],
        },
        "verification_contract_sha256": local_env["verification_contract_sha256"],
        "changed_paths": sorted(seen),
        "delivery_authorized": False,
        "publication": None,
        "fabricated_passes": 0,
    }
