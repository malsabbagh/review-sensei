"""Deterministic delivery-integrity assessment for ReviewSensei (#864).

Compares an explicit ``sensei.review.integrity-input/1.0`` contract against an
exact base/head-pinned Git diff-tree inventory, untrusted delivery claims, and
independently verified native CI, QA ``verify-export``, native ReviewSensei
``sensei.review/1.0``, and optional passive P-Stack ``prove-it-works``
receipts.

This module is pure, read-only, and deterministic: it makes zero network calls,
zero model calls, and never borrows Code or QA execution methods.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import ReviewInputError
from .schemas import validate_public_document
from .validation import validate_repository_path

DIFF_TREE_INVENTORY_SCHEMA = "sensei.review.diff-tree-inventory/1.0"
INTEGRITY_INPUT_SCHEMA = "sensei.review.integrity-input/1.0"
DELIVERY_ASSESSMENT_SCHEMA = "sensei.review.delivery-assessment/1.0"
STAGE_RECEIPT_SCHEMA = "sensei.review.stage-receipt/1.0"

DIFF_TREE_INVENTORY_SCHEMA_NAME = "diff-tree-inventory-1.0"
INTEGRITY_INPUT_SCHEMA_NAME = "integrity-input-1.0"
DELIVERY_ASSESSMENT_SCHEMA_NAME = "delivery-assessment-1.0"
STAGE_RECEIPT_SCHEMA_NAME = "stage-receipt-1.0"

QA_EXPORT_SCHEMA = "sensei.qa/2.0"
QA_REPORT_SCHEMA = "sensei.qa.report/2.0"
CODE_BUILD_RECEIPT_SCHEMA = "sensei.code.build-receipt/1.0"
REVIEW_RESULT_SCHEMA = "sensei.review/1.0"

_HEX_40 = re.compile(r"^[0-9a-f]{40}$")
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_VALID_CHANGE_KINDS = frozenset({"A", "M", "D", "R", "C", "T"})
_STATUS_ORDER = {
    "supported": 0,
    "unknown": 1,
    "missing": 2,
    "contradicted": 3,
}
_POSITIVE_CLAIM_STATUSES = frozenset(
    {
        "implemented",
        "complete",
        "completed",
        "done",
        "tested",
        "passed",
        "pass",
        "supported",
        "verified",
        "in_scope",
        "satisfied",
    }
)
_CI_MISSING_CONCLUSIONS = frozenset({"skipped", "cancelled", "neutral", "stale"})
_CI_FAILED_CONCLUSIONS = frozenset(
    {"failure", "timed_out", "action_required", "startup_failure"}
)
_CI_PENDING_STATUSES = frozenset(
    {"queued", "in_progress", "pending", "waiting", "requested"}
)

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Deterministic delivery-integrity assessment verifies declared contract scope, exact Git diff-tree transitions, explicit claim consistency, and exact-subject receipt bindings.",
    "It cannot prove total detection of semantic bugs, undeclared requirements, or external effects outside the declared contract and observed receipts.",
    "approval_eligible is contingent on out-of-band authentication of caller-supplied review_receipt, qa_export, build_receipt, and ci_receipt inputs (consistent with ADR 0152). Caller-supplied inventories without Git recomputation are not Git-reverified.",
)


def _safe_token(value: object, *, max_len: int = 64) -> str:
    """Sanitize and bound untrusted receipt values before echoing in messages."""
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not isinstance(value, str):
        return "<non-string>"
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in value).strip()
    if not cleaned:
        return "<empty>"
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


def _is_blocking(finding: Mapping[str, Any]) -> bool:
    """Return True iff a finding record is explicitly marked blocking."""
    return finding.get("blocking") is True


def _canonical_sha256(value: object) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _bytes_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _is_hex40(value: object) -> bool:
    return isinstance(value, str) and bool(_HEX_40.match(value))


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and bool(_HEX_64.match(value))


def _worst_status(statuses: Iterable[str]) -> str:
    worst = "supported"
    worst_rank = _STATUS_ORDER[worst]
    for status in statuses:
        rank = _STATUS_ORDER.get(status, _STATUS_ORDER["unknown"])
        if rank > worst_rank:
            worst = status if status in _STATUS_ORDER else "unknown"
            worst_rank = rank
    return worst


def _run_git(repo_path: Path, args: Sequence[str], *, label: str) -> bytes:
    command = ["git", "-C", str(repo_path), *args]
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = ""
    env.pop("GIT_EXTERNAL_DIFF", None)
    try:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            env=env,
        )
    except OSError as exc:
        raise ReviewInputError(
            f"git command failed for {label}: {_safe_token(str(exc), max_len=256)}"
        ) from exc
    if completed.returncode != 0:
        raw_detail = completed.stderr.decode("utf-8", errors="replace").strip()
        detail = _safe_token(raw_detail, max_len=256)
        raise ReviewInputError(
            f"git command failed for {label} (exit {completed.returncode}): {detail}"
        )
    return completed.stdout


def _resolve_commit(repo_path: Path, ref: str, *, label: str) -> str:
    if not isinstance(ref, str) or not ref.strip():
        raise ReviewInputError(f"{label} must be a non-empty Git commit or ref")
    out = _run_git(
        repo_path, ["rev-parse", "--verify", f"{ref}^{{commit}}"], label=label
    )
    sha = out.decode("utf-8", errors="strict").strip()
    if not _is_hex40(sha):
        raise ReviewInputError(f"{label} did not resolve to a 40-char commit SHA")
    return sha


def _parse_diff_tree_raw_z(raw: bytes) -> list[dict[str, Any]]:
    if not raw:
        return []
    tokens = raw.split(b"\x00")
    entries: list[dict[str, Any]] = []
    idx = 0
    while idx < len(tokens):
        header_bytes = tokens[idx]
        idx += 1
        if not header_bytes:
            continue
        if not header_bytes.startswith(b":"):
            raise ReviewInputError(
                f"unexpected git diff-tree raw header: {header_bytes!r}"
            )
        header = header_bytes[1:].decode("utf-8", errors="strict")
        parts = header.split(" ")
        if len(parts) != 5:
            raise ReviewInputError(f"malformed git diff-tree raw header: {header!r}")
        old_mode, new_mode, old_oid, new_oid, status_token = parts
        status = status_token[:1]
        if status not in _VALID_CHANGE_KINDS:
            raise ReviewInputError(f"unsupported git diff-tree status: {status!r}")
        similarity: int | None = None
        if status in {"R", "C"}:
            score_text = status_token[1:]
            if score_text:
                try:
                    similarity = int(score_text)
                except ValueError as exc:
                    raise ReviewInputError(
                        f"malformed git diff-tree similarity score: {_safe_token(status_token)!r}"
                    ) from exc
            if idx + 1 >= len(tokens):
                raise ReviewInputError(
                    "truncated git diff-tree raw output for rename/copy"
                )
            old_path_bytes = tokens[idx]
            new_path_bytes = tokens[idx + 1]
            if not old_path_bytes or not new_path_bytes:
                raise ReviewInputError(
                    "malformed git diff-tree raw output: empty rename/copy path token"
                )
            idx += 2
            if idx < len(tokens) and tokens[idx] and not tokens[idx].startswith(b":"):
                raise ReviewInputError(
                    "misaligned git diff-tree raw output after rename/copy entry"
                )
            old_path_raw = old_path_bytes.decode("utf-8", errors="strict")
            new_path_raw = new_path_bytes.decode("utf-8", errors="strict")
            old_path: str | None = validate_repository_path(
                old_path_raw, allow_glob_chars=False, label="diff-tree old_path"
            )
            new_path: str | None = validate_repository_path(
                new_path_raw, allow_glob_chars=False, label="diff-tree new_path"
            )
        else:
            if idx >= len(tokens):
                raise ReviewInputError("truncated git diff-tree raw output for path")
            path_bytes = tokens[idx]
            if not path_bytes:
                raise ReviewInputError(
                    "malformed git diff-tree raw output: empty path token"
                )
            idx += 1
            if idx < len(tokens) and tokens[idx] and not tokens[idx].startswith(b":"):
                raise ReviewInputError(
                    "misaligned git diff-tree raw output after entry"
                )
            path_raw = path_bytes.decode("utf-8", errors="strict")
            validated = validate_repository_path(
                path_raw, allow_glob_chars=False, label="diff-tree path"
            )
            if status == "A":
                old_path, new_path = None, validated
            elif status == "D":
                old_path, new_path = validated, None
            else:
                old_path, new_path = validated, validated

        if status in {"A", "D"}:
            mode_changed = False
            type_changed = False
        else:
            mode_changed = old_mode != new_mode
            type_changed = (old_mode[:3] != new_mode[:3]) or status == "T"
        content_changed = old_oid != new_oid

        entries.append(
            {
                "status": status,
                "old_mode": old_mode,
                "new_mode": new_mode,
                "old_oid": old_oid,
                "new_oid": new_oid,
                "old_path": old_path,
                "new_path": new_path,
                "similarity": similarity,
                "mode_changed": mode_changed,
                "type_changed": type_changed,
                "content_changed": content_changed,
            }
        )

    entries.sort(
        key=lambda item: (
            item["new_path"] or "",
            item["old_path"] or "",
            item["status"],
            item["old_mode"],
            item["new_mode"],
        )
    )
    return entries


def _parse_porcelain_z(raw: bytes) -> list[dict[str, Any]]:
    if not raw:
        return []
    tokens = raw.split(b"\x00")
    entries: list[dict[str, Any]] = []
    idx = 0
    while idx < len(tokens):
        record = tokens[idx]
        idx += 1
        if not record:
            continue
        decoded = record.decode("utf-8", errors="strict")
        if len(decoded) < 4 or decoded[2] != " ":
            raise ReviewInputError(
                f"malformed git status porcelain record: {decoded!r}"
            )
        xy = decoded[:2]
        path_raw = decoded[3:]
        if xy[0] in {"R", "C"} or xy[1] in {"R", "C"}:
            # Consume the trailing original-path token in porcelain v1 -z.
            if idx < len(tokens) and tokens[idx]:
                idx += 1
        path = validate_repository_path(
            path_raw, allow_glob_chars=True, label="working-tree path"
        )
        untracked = xy == "??"
        staged = (not untracked) and xy[0] != " "
        unstaged = (not untracked) and xy[1] != " "
        entries.append(
            {
                "status": xy.strip() or "?",
                "path": path,
                "staged": staged,
                "unstaged": unstaged,
                "untracked": untracked,
            }
        )
    entries.sort(key=lambda item: (item["path"], item["status"]))
    return entries


def build_git_diff_tree_inventory(
    repo_path: Path,
    *,
    base_sha: str,
    head_sha: str,
    include_working_tree: bool = False,
) -> dict[str, Any]:
    """Build an exact base/head-pinned ``sensei.review.diff-tree-inventory/1.0``."""
    repo = Path(repo_path)
    if not repo.is_dir():
        raise ReviewInputError(f"repository path does not exist: {repo}")
    resolved_base = _resolve_commit(repo, base_sha, label="base_sha")
    resolved_head = _resolve_commit(repo, head_sha, label="head_sha")
    merge_base = (
        _run_git(repo, ["merge-base", resolved_base, resolved_head], label="merge-base")
        .decode("utf-8", errors="strict")
        .strip()
    )
    if not _is_hex40(merge_base):
        raise ReviewInputError("git merge-base did not return a 40-char commit SHA")
    head_tree = (
        _run_git(
            repo,
            ["rev-parse", "--verify", f"{resolved_head}^{{tree}}"],
            label="head_tree",
        )
        .decode("utf-8", errors="strict")
        .strip()
    )
    if not _is_hex40(head_tree):
        raise ReviewInputError("head tree did not resolve to a 40-char tree SHA")

    raw_diff_tree = _run_git(
        repo,
        [
            "-c",
            "core.quotepath=false",
            "diff-tree",
            "-r",
            "--no-commit-id",
            "--raw",
            "-z",
            "-M",
            "-C",
            "--full-index",
            resolved_base,
            resolved_head,
        ],
        label="diff-tree",
    )
    entries = _parse_diff_tree_raw_z(raw_diff_tree)

    raw_diff = _run_git(
        repo,
        [
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.safecrlf=false",
            "-c",
            "core.quotepath=false",
            "diff",
            "--binary",
            "--no-textconv",
            "--no-ext-diff",
            resolved_base,
            resolved_head,
        ],
        label="diff",
    )
    diff_sha256 = _bytes_sha256(raw_diff)

    uncommitted_entries: list[dict[str, Any]] = []
    if include_working_tree:
        raw_status = _run_git(
            repo,
            ["status", "--porcelain=v1", "-z", "-uall"],
            label="status",
        )
        uncommitted_entries = _parse_porcelain_z(raw_status)

    body: dict[str, Any] = {
        "schema": DIFF_TREE_INVENTORY_SCHEMA,
        "base_sha": resolved_base,
        "merge_base_sha": merge_base,
        "head_sha": resolved_head,
        "head_tree_sha": head_tree,
        "diff_sha256": diff_sha256,
        "entries": entries,
        "working_tree_observed": bool(include_working_tree),
        "uncommitted_entries": uncommitted_entries,
    }
    inventory: dict[str, Any] = {
        **body,
        "inventory_sha256": _canonical_sha256(body),
    }
    validate_public_document(inventory, DIFF_TREE_INVENTORY_SCHEMA_NAME)
    return inventory


def _receipt_id_from(receipt: Mapping[str, Any], default: str) -> str:
    for key in ("check_id", "receipt_id", "name", "id"):
        value = receipt.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return default


def verify_native_ci_receipt(
    receipt: Mapping[str, Any],
    *,
    expected_head_sha: str,
    expected_base_sha: str | None = None,
    expected_repository: str | None = None,
) -> dict[str, Any]:
    """Verify one native CI check receipt against exact candidate subject."""
    if not isinstance(receipt, Mapping):
        return {
            "receipt_id": "unknown-ci",
            "source": "native_ci",
            "status": "unknown",
            "head_sha": None,
            "conclusion": None,
            "evidence_ref": "ci:unreadable",
            "reason": "Native CI receipt is not a JSON object.",
        }
    receipt_id = _receipt_id_from(receipt, "ci-check")
    evidence_ref = f"ci:{receipt_id}"
    raw_head = receipt.get("head_sha")
    head_sha = raw_head if _is_hex40(raw_head) else None
    raw_conclusion = receipt.get("conclusion")
    conclusion = (
        raw_conclusion.strip().lower()
        if isinstance(raw_conclusion, str) and raw_conclusion.strip()
        else None
    )
    raw_status = receipt.get("status")
    run_status = (
        raw_status.strip().lower()
        if isinstance(raw_status, str) and raw_status.strip()
        else None
    )
    if "authenticated" in receipt and receipt["authenticated"] is not None:
        raw_auth = receipt["authenticated"]
        if not isinstance(raw_auth, bool):
            return {
                "receipt_id": receipt_id,
                "source": "native_ci",
                "status": "contradicted",
                "head_sha": head_sha,
                "conclusion": conclusion,
                "evidence_ref": evidence_ref,
                "reason": "Native CI receipt authenticated field must be a boolean.",
            }
        if raw_auth is False:
            return {
                "receipt_id": receipt_id,
                "source": "native_ci",
                "status": "contradicted",
                "head_sha": head_sha,
                "conclusion": conclusion,
                "evidence_ref": evidence_ref,
                "reason": "Native CI receipt is explicitly unauthenticated.",
            }

    if head_sha is None:
        return {
            "receipt_id": receipt_id,
            "source": "native_ci",
            "status": "unknown",
            "head_sha": None,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": "Native CI receipt is missing a valid 40-char head_sha.",
        }
    if head_sha != expected_head_sha:
        return {
            "receipt_id": receipt_id,
            "source": "native_ci",
            "status": "contradicted",
            "head_sha": head_sha,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": (
                f"Native CI receipt head_sha {head_sha} does not match "
                f"expected head_sha {expected_head_sha}."
            ),
        }
    if (
        expected_base_sha is not None
        and receipt.get("base_sha") is not None
        and receipt.get("base_sha") != expected_base_sha
    ):
        return {
            "receipt_id": receipt_id,
            "source": "native_ci",
            "status": "contradicted",
            "head_sha": head_sha,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": "Native CI receipt base_sha does not match expected base_sha.",
        }
    if (
        expected_repository is not None
        and receipt.get("repository") is not None
        and receipt.get("repository") != expected_repository
    ):
        return {
            "receipt_id": receipt_id,
            "source": "native_ci",
            "status": "contradicted",
            "head_sha": head_sha,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": "Native CI receipt repository does not match expected repository.",
        }
    if run_status in _CI_PENDING_STATUSES:
        return {
            "receipt_id": receipt_id,
            "source": "native_ci",
            "status": "unknown",
            "head_sha": head_sha,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": f"Native CI check is not completed (status={_safe_token(run_status)!r}).",
        }
    if run_status != "completed":
        return {
            "receipt_id": receipt_id,
            "source": "native_ci",
            "status": "unknown",
            "head_sha": head_sha,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": f"Native CI check has unreadable/incomplete status ({_safe_token(run_status)!r}).",
        }
    if conclusion == "success":
        return {
            "receipt_id": receipt_id,
            "source": "native_ci",
            "status": "supported",
            "head_sha": head_sha,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": "Native CI check completed with success at exact head.",
        }
    if conclusion in _CI_MISSING_CONCLUSIONS:
        return {
            "receipt_id": receipt_id,
            "source": "native_ci",
            "status": "missing",
            "head_sha": head_sha,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": f"Native CI check did not execute required proof (conclusion={_safe_token(conclusion)!r}).",
        }
    if conclusion in _CI_FAILED_CONCLUSIONS:
        return {
            "receipt_id": receipt_id,
            "source": "native_ci",
            "status": "contradicted",
            "head_sha": head_sha,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": f"Native CI check failed at exact head (conclusion={_safe_token(conclusion)!r}).",
        }
    return {
        "receipt_id": receipt_id,
        "source": "native_ci",
        "status": "unknown",
        "head_sha": head_sha,
        "conclusion": conclusion,
        "evidence_ref": evidence_ref,
        "reason": f"Native CI check has unrecognized conclusion ({_safe_token(conclusion)!r}).",
    }


def _extract_criterion_results(report_doc: Mapping[str, Any] | None) -> dict[str, str]:
    if not isinstance(report_doc, Mapping):
        return {}
    raw = report_doc.get("criterion_results")
    if raw is None:
        raw = report_doc.get("criteria")
    results: dict[str, str] = {}
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            if isinstance(key, str) and isinstance(value, str):
                results[key] = value.strip().lower()
            elif isinstance(key, str) and isinstance(value, Mapping):
                status = value.get("status") or value.get("verdict")
                if isinstance(status, str):
                    results[key] = status.strip().lower()
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            cid = item.get("criterion_id") or item.get("id")
            status = item.get("status") or item.get("verdict")
            if isinstance(cid, str) and isinstance(status, str):
                results[cid] = status.strip().lower()
    return results


def verify_qa_verify_export_receipt(
    export_doc: Mapping[str, Any],
    *,
    report_doc: Mapping[str, Any] | None = None,
    build_receipt: Mapping[str, Any] | None = None,
    expected_export_sha256: str | None = None,
    raw_export_sha256: str | None = None,
    expected_head_sha: str,
    expected_base_sha: str,
    expected_tree_sha: str,
    expected_diff_sha256: str,
) -> dict[str, Any]:
    """Verify a ``sensei.qa/2.0`` verify-export receipt with exact subject binding."""
    if not isinstance(export_doc, Mapping):
        return {
            "receipt_id": "qa-verify",
            "source": "qa_verify_export",
            "status": "unknown",
            "head_sha": None,
            "conclusion": None,
            "evidence_ref": "qa:unreadable",
            "reason": "QA verify-export receipt is not a JSON object.",
            "criterion_results": {},
        }
    receipt_id = _receipt_id_from(export_doc, "qa-verify")
    evidence_ref = f"qa:{receipt_id}"
    raw_head = export_doc.get("head_sha")
    if raw_head is None and isinstance(build_receipt, Mapping):
        raw_head = build_receipt.get("commit")
    head_sha = raw_head if _is_hex40(raw_head) else None
    raw_verdict = export_doc.get("verdict")
    verdict = (
        raw_verdict.strip().lower()
        if isinstance(raw_verdict, str) and raw_verdict.strip()
        else None
    )
    criterion_results = _extract_criterion_results(report_doc)

    def _result(status: str, reason: str) -> dict[str, Any]:
        return {
            "receipt_id": receipt_id,
            "source": "qa_verify_export",
            "status": status,
            "head_sha": head_sha,
            "conclusion": verdict,
            "evidence_ref": evidence_ref,
            "reason": reason,
            "criterion_results": criterion_results,
        }

    if export_doc.get("schema") != QA_EXPORT_SCHEMA:
        return _result(
            "contradicted",
            f"QA export schema {_safe_token(export_doc.get('schema'))!r} != {QA_EXPORT_SCHEMA!r}.",
        )

    if expected_export_sha256 is not None:
        if not _is_hex64(expected_export_sha256):
            return _result(
                "contradicted",
                "Expected QA export sha256 is not a valid 64-char hex digest.",
            )
        # Never trust a self-reported export_sha256 field or re-serialized JSON
        # digest when raw export file bytes were not supplied.
        if raw_export_sha256 is None:
            return _result(
                "unknown",
                "Raw QA export byte digest is required to verify expected_export_sha256.",
            )
        if not _is_hex64(raw_export_sha256):
            return _result(
                "contradicted",
                "Observed raw QA export sha256 is not a valid 64-char hex digest.",
            )
        if raw_export_sha256 != expected_export_sha256:
            return _result(
                "contradicted",
                "QA export digest does not match expected_export_sha256.",
            )

    # Check direct subject hints on export_doc if present.
    for field, expected in (
        ("head_sha", expected_head_sha),
        ("base_sha", expected_base_sha),
        ("tree_sha", expected_tree_sha),
        ("diff_sha256", expected_diff_sha256),
    ):
        observed = export_doc.get(field)
        if observed is not None and observed != expected:
            return _result(
                "contradicted",
                f"QA export {field} {_safe_token(observed)!r} does not match expected {expected!r}.",
            )

    # Check optional QA report envelope if provided.
    if report_doc is not None:
        if (
            not isinstance(report_doc, Mapping)
            or report_doc.get("schema") != QA_REPORT_SCHEMA
        ):
            return _result(
                "contradicted",
                f"QA report schema is invalid (expected {QA_REPORT_SCHEMA!r}).",
            )
        for field, expected in (
            ("head_sha", expected_head_sha),
            ("base_sha", expected_base_sha),
            ("tree_sha", expected_tree_sha),
            ("diff_sha256", expected_diff_sha256),
        ):
            observed = report_doc.get(field)
            if observed is not None and observed != expected:
                return _result(
                    "contradicted",
                    f"QA report {field} {_safe_token(observed)!r} does not match expected {expected!r}.",
                )

    # Build-receipt exact subject binding is mandatory to establish freshness.
    if build_receipt is None:
        return _result(
            "unknown",
            "Missing sensei.code.build-receipt/1.0 subject binding for QA verify-export.",
        )
    if (
        not isinstance(build_receipt, Mapping)
        or build_receipt.get("schema") != CODE_BUILD_RECEIPT_SCHEMA
    ):
        return _result(
            "contradicted",
            f"Build receipt schema is invalid (expected {CODE_BUILD_RECEIPT_SCHEMA!r}).",
        )
    if build_receipt.get("authenticated") is False:
        return _result(
            "contradicted",
            "Build receipt is explicitly unauthenticated.",
        )
    if build_receipt.get("authenticated") is not True:
        return _result(
            "unknown",
            "Build receipt authentication status is missing or unverified.",
        )
    for field, expected in (
        ("commit", expected_head_sha),
        ("base_commit", expected_base_sha),
        ("tree", expected_tree_sha),
        ("diff_sha256", expected_diff_sha256),
    ):
        observed = build_receipt.get(field)
        if observed is None:
            return _result(
                "unknown",
                f"Build receipt is missing required subject field {field!r}.",
            )
        if observed != expected:
            return _result(
                "contradicted",
                f"Build receipt {field} {_safe_token(observed)!r} does not match expected {expected!r}.",
            )

    observed_artifact = export_doc.get("observed_artifact_sha256")
    if observed_artifact is None:
        observed_artifact = export_doc.get("artifact_sha256")
    output_sha256 = build_receipt.get("output_sha256")
    if observed_artifact is None or output_sha256 is None:
        return _result(
            "unknown",
            "Missing artifact digest binding between QA export and build receipt.",
        )
    if output_sha256 != observed_artifact:
        return _result(
            "contradicted",
            "Build receipt output_sha256 does not match QA observed artifact digest.",
        )

    # Check QA export evidence and lineage gates.
    evidence_integrity = export_doc.get("evidence_integrity")
    if evidence_integrity == "failed":
        return _result("contradicted", "QA export evidence_integrity failed.")
    if evidence_integrity != "passed":
        return _result(
            "unknown",
            f"QA export evidence_integrity is not passed ({_safe_token(evidence_integrity)!r}).",
        )

    execution_status = export_doc.get("execution_status")
    if execution_status in {"skipped", "cancelled"}:
        return _result(
            "missing",
            f"QA execution did not complete ({_safe_token(execution_status)!r}).",
        )
    if execution_status == "failed":
        return _result("contradicted", "QA execution failed.")
    if execution_status != "completed":
        return _result(
            "unknown",
            f"QA execution status is incomplete ({_safe_token(execution_status)!r}).",
        )

    if export_doc.get("lineage_verified") is False:
        return _result("contradicted", "QA export lineage_verified is false.")
    if export_doc.get("lineage_verified") is not True:
        return _result("unknown", "QA export lineage_verified is missing.")

    lineage_status = export_doc.get("lineage_status")
    if lineage_status in {"failed", "mismatch", "stale"}:
        return _result(
            "contradicted",
            f"QA export lineage_status is {_safe_token(lineage_status)!r}.",
        )
    if lineage_status != "verified":
        return _result(
            "unknown",
            f"QA export lineage_status is not verified ({_safe_token(lineage_status)!r}).",
        )

    if export_doc.get("artifact_match") is False:
        return _result("contradicted", "QA export artifact_match is false.")
    if export_doc.get("artifact_match") is not True:
        return _result("unknown", "QA export artifact_match is missing.")

    if verdict == "passed":
        return _result(
            "supported",
            "QA verify-export and build receipt verified for exact candidate subject.",
        )
    if verdict in {"skipped", "cancelled"}:
        return _result("missing", f"QA verdict is {_safe_token(verdict)!r}.")
    if verdict in {"failed", "contradicted", "changes_requested"}:
        return _result("contradicted", f"QA verdict is {_safe_token(verdict)!r}.")
    return _result("unknown", f"QA verdict is unverified ({_safe_token(verdict)!r}).")


def verify_native_review_receipt(
    review_receipt: Mapping[str, Any],
    *,
    expected_base_sha: str,
    expected_merge_base_sha: str,
    expected_head_sha: str,
    expected_diff_sha256: str,
    expected_decisions_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify a native ``sensei.review/1.0`` review receipt distinctly from CI."""
    if not isinstance(review_receipt, Mapping):
        return {
            "receipt_id": "review-native",
            "status": "unknown",
            "native_review": None,
            "reason": "Native ReviewSensei receipt is not a JSON object.",
        }
    receipt_id = _receipt_id_from(review_receipt, "review-native")
    review_id = review_receipt.get("review_id")
    check_run_id = review_receipt.get("check_run_id")
    raw_verdict = review_receipt.get("verdict")
    verdict = raw_verdict if isinstance(raw_verdict, str) and raw_verdict else "unknown"
    coverage_complete = review_receipt.get("coverage_complete") is True
    raw_result_sha = review_receipt.get("result_sha256")
    result_sha256 = raw_result_sha if _is_hex64(raw_result_sha) else ("0" * 64)

    native_summary: dict[str, Any] | None = None
    if _is_hex64(raw_result_sha) and isinstance(raw_verdict, str) and raw_verdict:
        native_summary = {
            "review_id": (
                review_id
                if isinstance(review_id, (str, int)) and not isinstance(review_id, bool)
                else None
            ),
            "check_run_id": (
                check_run_id
                if isinstance(check_run_id, (str, int))
                and not isinstance(check_run_id, bool)
                else None
            ),
            "verdict": verdict,
            "coverage_complete": coverage_complete,
            "result_sha256": result_sha256,
        }

    def _result(status: str, reason: str) -> dict[str, Any]:
        return {
            "receipt_id": receipt_id,
            "status": status,
            "native_review": native_summary,
            "reason": reason,
        }

    if review_receipt.get("schema") != REVIEW_RESULT_SCHEMA:
        return _result(
            "contradicted",
            f"Native review schema {_safe_token(review_receipt.get('schema'))!r} != {REVIEW_RESULT_SCHEMA!r}.",
        )
    candidate = review_receipt.get("candidate")
    if not isinstance(candidate, Mapping):
        return _result("unknown", "Native review receipt is missing candidate object.")
    for field, expected in (
        ("base_sha", expected_base_sha),
        ("merge_base_sha", expected_merge_base_sha),
        ("head_sha", expected_head_sha),
        ("diff_sha256", expected_diff_sha256),
    ):
        observed = candidate.get(field)
        if observed is None:
            return _result("unknown", f"Native review candidate missing {field!r}.")
        if observed != expected:
            return _result(
                "contradicted",
                f"Native review candidate.{field} {_safe_token(observed)!r} != expected {expected!r}.",
            )

    verification = review_receipt.get("verification")
    if not isinstance(verification, Mapping):
        return _result("unknown", "Native review receipt missing verification object.")
    if expected_decisions_sha256 is not None:
        if not _is_hex64(expected_decisions_sha256):
            return _result(
                "contradicted",
                "Expected decisions_sha256 is not a valid 64-char hex digest.",
            )
        observed_decisions_sha = verification.get("decisions_sha256")
        if observed_decisions_sha != expected_decisions_sha256:
            return _result(
                "contradicted",
                "Native review verification.decisions_sha256 does not match expected digest.",
            )
    ver_status = verification.get("status")
    unresolved_blocking = verification.get("unresolved_blocking")

    if not coverage_complete:
        return _result("unknown", "Native ReviewSensei coverage is incomplete.")
    if isinstance(unresolved_blocking, int) and not isinstance(
        unresolved_blocking, bool
    ):
        if unresolved_blocking > 0:
            return _result(
                "contradicted",
                f"Native ReviewSensei has {unresolved_blocking} unresolved blocking finding(s).",
            )
    else:
        return _result(
            "unknown", "Native ReviewSensei unresolved_blocking count is missing."
        )
    if ver_status in {"incomplete", "held"} or verdict in {"incomplete", "held"}:
        return _result(
            "unknown",
            f"Native ReviewSensei verification is incomplete/held (status={_safe_token(ver_status)!r}, verdict={_safe_token(verdict)!r}).",
        )
    if ver_status == "failed" or verdict in {"failed", "changes_requested"}:
        return _result(
            "contradicted",
            f"Native ReviewSensei did not approve (status={_safe_token(ver_status)!r}, verdict={_safe_token(verdict)!r}).",
        )
    if ver_status == "verified" and verdict == "approved" and _is_hex64(raw_result_sha):
        return _result(
            "supported",
            "Native ReviewSensei review verified complete and approved for exact candidate.",
        )
    return _result(
        "unknown",
        f"Native ReviewSensei receipt is not verified approved (status={_safe_token(ver_status)!r}, verdict={_safe_token(verdict)!r}).",
    )


def verify_pstack_receipt(
    receipt: Mapping[str, Any],
    *,
    expected_head_sha: str,
    expected_diff_sha256: str,
    expected_method_pin: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify an optional passive P-Stack ``prove-it-works`` review receipt.

    Passive P-Stack receipts record supplemental evidence only and never confer
    standalone approval authority.
    """
    if not isinstance(receipt, Mapping):
        return {
            "receipt_id": "pstack-prove-it-works",
            "source": "pstack_prove_it_works",
            "status": "unknown",
            "head_sha": None,
            "conclusion": None,
            "evidence_ref": "pstack:unreadable",
            "reason": "P-Stack receipt is not a JSON object.",
        }
    receipt_id = _receipt_id_from(receipt, "pstack-prove-it-works")
    evidence_ref = f"pstack:{receipt_id}"
    raw_head = receipt.get("head_sha")
    head_sha = raw_head if _is_hex40(raw_head) else None
    raw_exit = receipt.get("exit_code")
    exit_code = (
        raw_exit
        if isinstance(raw_exit, int) and not isinstance(raw_exit, bool)
        else None
    )
    conclusion = f"exit_{exit_code}" if exit_code is not None else None

    def _result(status: str, reason: str) -> dict[str, Any]:
        return {
            "receipt_id": receipt_id,
            "source": "pstack_prove_it_works",
            "status": status,
            "head_sha": head_sha,
            "conclusion": conclusion,
            "evidence_ref": evidence_ref,
            "reason": reason,
        }

    if receipt.get("role") != "review":
        return _result(
            "contradicted",
            f"P-Stack receipt role must be 'review', got {_safe_token(receipt.get('role'))!r}.",
        )
    if expected_method_pin is not None:
        for field in ("tool", "skill", "version"):
            if receipt.get(field) != expected_method_pin.get(field):
                return _result(
                    "contradicted",
                    f"P-Stack receipt {field} {_safe_token(receipt.get(field))!r} does not match method_pin {_safe_token(expected_method_pin.get(field))!r}.",
                )
    if head_sha is None:
        return _result("unknown", "P-Stack receipt missing valid head_sha.")
    if head_sha != expected_head_sha:
        return _result(
            "contradicted",
            f"P-Stack receipt head_sha {head_sha} != expected {expected_head_sha}.",
        )
    raw_diff = receipt.get("diff_sha256")
    if raw_diff is None:
        return _result("unknown", "P-Stack receipt missing diff_sha256.")
    if raw_diff != expected_diff_sha256:
        return _result(
            "contradicted",
            "P-Stack receipt diff_sha256 does not match expected candidate diff.",
        )
    if exit_code is None:
        return _result("unknown", "P-Stack receipt missing integer exit_code.")
    if exit_code != 0:
        return _result(
            "contradicted", f"P-Stack receipt failed (exit_code={exit_code})."
        )
    if receipt.get("observed") is False:
        return _result("missing", "P-Stack receipt marked not observed.")
    if receipt.get("observed") is not True:
        return _result("unknown", "P-Stack receipt missing observed=true marker.")
    return _result(
        "supported",
        "Passive P-Stack prove-it-works receipt matched exact head/diff (supplemental only).",
    )


def _path_matches(path: str, pattern: str) -> bool:
    if pattern.endswith("/"):
        return path.startswith(pattern)
    if any(token in pattern for token in ("*", "?", "[")):
        return fnmatch.fnmatchcase(path, pattern)
    return path == pattern


def _entry_paths(entry: Mapping[str, Any]) -> list[str]:
    paths: list[str] = []
    for key in ("old_path", "new_path"):
        value = entry.get(key)
        if isinstance(value, str) and value and value not in paths:
            paths.append(value)
    return paths


def _public_receipt(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "receipt_id": item["receipt_id"],
        "source": item["source"],
        "status": item["status"],
        "head_sha": item["head_sha"],
        "conclusion": item["conclusion"],
        "evidence_ref": item["evidence_ref"],
        "reason": item["reason"],
    }


def _normalize_qa_bundle(
    item: Mapping[str, Any],
    *,
    expected_head_sha: str,
    expected_base_sha: str,
    expected_tree_sha: str,
    expected_diff_sha256: str,
) -> dict[str, Any]:
    if "export_doc" in item and isinstance(item["export_doc"], Mapping):
        return verify_qa_verify_export_receipt(
            item["export_doc"],
            report_doc=item.get("report_doc"),
            build_receipt=item.get("build_receipt"),
            expected_export_sha256=item.get("expected_export_sha256"),
            raw_export_sha256=item.get("raw_export_sha256"),
            expected_head_sha=expected_head_sha,
            expected_base_sha=expected_base_sha,
            expected_tree_sha=expected_tree_sha,
            expected_diff_sha256=expected_diff_sha256,
        )
    return verify_qa_verify_export_receipt(
        item,
        report_doc=None,
        build_receipt=None,
        expected_export_sha256=None,
        expected_head_sha=expected_head_sha,
        expected_base_sha=expected_base_sha,
        expected_tree_sha=expected_tree_sha,
        expected_diff_sha256=expected_diff_sha256,
    )


def assess_delivery_integrity(
    *,
    contract: Mapping[str, Any],
    inventory: Mapping[str, Any],
    claims: Sequence[Mapping[str, Any]] = (),
    ci_receipts: Sequence[Mapping[str, Any]] = (),
    qa_receipts: Sequence[Mapping[str, Any]] = (),
    review_receipt: Mapping[str, Any] | None = None,
    pstack_receipts: Sequence[Mapping[str, Any]] = (),
    prior_assessment: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Produce a closed ``sensei.review.delivery-assessment/1.0`` document."""
    del prior_assessment  # Reserved for future lineage notes; no hidden carry-over.
    validate_public_document(dict(contract), INTEGRITY_INPUT_SCHEMA_NAME)
    validate_public_document(dict(inventory), DIFF_TREE_INVENTORY_SCHEMA_NAME)

    inventory_body = {k: v for k, v in inventory.items() if k != "inventory_sha256"}
    expected_inventory_sha = _canonical_sha256(inventory_body)
    if inventory["inventory_sha256"] != expected_inventory_sha:
        raise ReviewInputError(
            "inventory_sha256 does not match canonical inventory body digest"
        )

    for id_list_key, id_field, label in (
        ("requirements", "requirement_id", "requirement_id"),
        ("non_goals", "non_goal_id", "non_goal_id"),
        ("mandatory_checks", "check_id", "check_id"),
    ):
        seen_ids: set[str] = set()
        for entry in contract[id_list_key]:
            ident = entry[id_field]
            if ident in seen_ids:
                raise ReviewInputError(
                    f"duplicate {label} in contract.{id_list_key}: {_safe_token(ident)!r}"
                )
            seen_ids.add(ident)

    subject = contract["subject"]
    for field in ("base_sha", "merge_base_sha", "head_sha"):
        if subject[field] != inventory[field]:
            raise ReviewInputError(
                f"contract subject.{field} {subject[field]!r} does not match "
                f"inventory.{field} {inventory[field]!r}"
            )

    expected_base = subject["base_sha"]
    expected_merge_base = subject["merge_base_sha"]
    expected_head = subject["head_sha"]
    expected_tree = inventory["head_tree_sha"]
    expected_diff = inventory["diff_sha256"]
    expected_repo = subject["repository"]

    findings: list[dict[str, Any]] = []

    def _add_finding(
        *,
        category: str,
        severity: str,
        blocking: bool,
        classification: str,
        path: str | None,
        change_kind: str | None,
        requirement_id: str | None,
        evidence_refs: Sequence[str],
        summary: str,
    ) -> None:
        dedup_refs = list(dict.fromkeys(evidence_refs))
        fid_digest = _canonical_sha256(
            {
                "category": category,
                "classification": classification,
                "path": path,
                "change_kind": change_kind,
                "requirement_id": requirement_id,
                "evidence_refs": sorted(dedup_refs),
                "summary": summary,
            }
        )[:16]
        findings.append(
            {
                "finding_id": f"di-{fid_digest}",
                "category": category,
                "severity": severity,
                "blocking": blocking,
                "classification": classification,
                "path": path,
                "change_kind": change_kind,
                "requirement_id": requirement_id,
                "evidence_refs": dedup_refs,
                "summary": summary,
            }
        )

    # 1. Scope evaluation across diff-tree entries (including both rename/copy paths).
    allowed_paths: list[str] = list(contract["allowed_paths"])
    allowed_kinds: set[str] = set(contract["allowed_change_kinds"])
    allow_mode_changes: bool = bool(contract["allow_mode_changes"])
    allow_type_changes: bool = bool(contract["allow_type_changes"])
    non_goals: list[Mapping[str, Any]] = list(contract["non_goals"])

    in_scope_paths: list[str] = []
    out_of_scope_entries: list[dict[str, Any]] = []
    non_goal_violations: list[dict[str, Any]] = []
    active_changed_paths: list[str] = []

    for entry in inventory["entries"]:
        status = entry["status"]
        paths = _entry_paths(entry)
        entry_ok = True
        if status != "D":
            new_p = entry.get("new_path")
            if isinstance(new_p, str) and new_p not in active_changed_paths:
                active_changed_paths.append(new_p)

        if status not in allowed_kinds:
            entry_ok = False
            primary_path = entry.get("new_path") or entry.get("old_path") or "<unknown>"
            reason = f"Change kind {status!r} is not in allowed_change_kinds."
            out_of_scope_entries.append(
                {"path": primary_path, "change_kind": status, "reason": reason}
            )
            _add_finding(
                category="scope_change_kind",
                severity="high",
                blocking=True,
                classification="out_of_scope",
                path=primary_path,
                change_kind=status,
                requirement_id=None,
                evidence_refs=[f"diff:{primary_path}"],
                summary=reason,
            )

        if entry["mode_changed"] and not allow_mode_changes:
            entry_ok = False
            primary_path = entry.get("new_path") or entry.get("old_path") or "<unknown>"
            reason = (
                f"Mode change {entry['old_mode']}->{entry['new_mode']} is disallowed."
            )
            out_of_scope_entries.append(
                {"path": primary_path, "change_kind": "mode_change", "reason": reason}
            )
            _add_finding(
                category="scope_mode_change",
                severity="high",
                blocking=True,
                classification="out_of_scope",
                path=primary_path,
                change_kind="mode_change",
                requirement_id=None,
                evidence_refs=[f"diff:{primary_path}"],
                summary=reason,
            )

        if entry["type_changed"] and not allow_type_changes:
            entry_ok = False
            primary_path = entry.get("new_path") or entry.get("old_path") or "<unknown>"
            reason = (
                f"Type change {entry['old_mode']}->{entry['new_mode']} is disallowed."
            )
            out_of_scope_entries.append(
                {"path": primary_path, "change_kind": "type_change", "reason": reason}
            )
            _add_finding(
                category="scope_type_change",
                severity="high",
                blocking=True,
                classification="out_of_scope",
                path=primary_path,
                change_kind="type_change",
                requirement_id=None,
                evidence_refs=[f"diff:{primary_path}"],
                summary=reason,
            )

        for path in paths:
            if not any(_path_matches(path, pat) for pat in allowed_paths):
                entry_ok = False
                reason = f"Path {path!r} is outside allowed_paths."
                out_of_scope_entries.append(
                    {"path": path, "change_kind": status, "reason": reason}
                )
                _add_finding(
                    category="scope_path",
                    severity="high",
                    blocking=True,
                    classification="out_of_scope",
                    path=path,
                    change_kind=status,
                    requirement_id=None,
                    evidence_refs=[f"diff:{path}"],
                    summary=reason,
                )

            for ng in non_goals:
                forbidden_paths = ng.get("forbidden_paths") or []
                forbidden_kinds = ng.get("forbidden_change_kinds") or []
                path_hit = any(_path_matches(path, pat) for pat in forbidden_paths)
                kind_hit = status in forbidden_kinds
                violated = False
                if forbidden_paths and forbidden_kinds:
                    violated = path_hit and kind_hit
                elif forbidden_paths:
                    violated = path_hit
                elif forbidden_kinds:
                    violated = kind_hit
                if violated:
                    entry_ok = False
                    reason = (
                        f"Violates non-goal {ng['non_goal_id']}: {ng['description']}"
                    )
                    non_goal_violations.append(
                        {
                            "non_goal_id": ng["non_goal_id"],
                            "path": path,
                            "change_kind": status,
                            "reason": reason,
                        }
                    )
                    _add_finding(
                        category="non_goal_violation",
                        severity="high",
                        blocking=True,
                        classification="contradicted",
                        path=path,
                        change_kind=status,
                        requirement_id=None,
                        evidence_refs=[f"diff:{path}", f"non_goal:{ng['non_goal_id']}"],
                        summary=reason,
                    )

        if entry_ok:
            for path in paths:
                if path not in in_scope_paths:
                    in_scope_paths.append(path)

    uncommitted_entries = list(inventory["uncommitted_entries"])
    for item in uncommitted_entries:
        reason = f"Uncommitted working-tree entry detected ({item['status']}): {item['path']}."
        _add_finding(
            category="workspace_drift",
            severity="high",
            blocking=True,
            classification="out_of_scope",
            path=item["path"],
            change_kind="uncommitted",
            requirement_id=None,
            evidence_refs=[f"wt:{item['path']}"],
            summary=reason,
        )

    scope_status = (
        "contradicted"
        if (out_of_scope_entries or non_goal_violations or uncommitted_entries)
        else "supported"
    )

    # 2. Independent exact-subject receipt verification.
    verified_ci = [
        verify_native_ci_receipt(
            item,
            expected_head_sha=expected_head,
            expected_base_sha=expected_base,
            expected_repository=expected_repo,
        )
        for item in ci_receipts
    ]
    verified_qa = [
        _normalize_qa_bundle(
            item,
            expected_head_sha=expected_head,
            expected_base_sha=expected_base,
            expected_tree_sha=expected_tree,
            expected_diff_sha256=expected_diff,
        )
        for item in qa_receipts
    ]
    verified_pstack = [
        verify_pstack_receipt(
            item,
            expected_head_sha=expected_head,
            expected_diff_sha256=expected_diff,
            expected_method_pin=contract.get("method_pin"),
        )
        for item in pstack_receipts
    ]
    verified_review = (
        verify_native_review_receipt(
            review_receipt,
            expected_base_sha=expected_base,
            expected_merge_base_sha=expected_merge_base,
            expected_head_sha=expected_head,
            expected_diff_sha256=expected_diff,
        )
        if review_receipt is not None
        else None
    )

    native_review_obj = (
        verified_review["native_review"] if verified_review is not None else None
    )
    native_review_verified = (
        verified_review is not None and verified_review["status"] == "supported"
    )

    def _index_worst(items: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        indexed: dict[str, dict[str, Any]] = {}
        for item in items:
            rid = item["receipt_id"]
            prev = indexed.get(rid)
            if prev is None or _STATUS_ORDER.get(
                item["status"], _STATUS_ORDER["unknown"]
            ) > _STATUS_ORDER.get(prev["status"], _STATUS_ORDER["unknown"]):
                indexed[rid] = item
        return indexed

    ci_by_id = _index_worst(verified_ci)
    qa_by_id = _index_worst(verified_qa)
    pstack_by_id = _index_worst(verified_pstack)

    # 3. Mandatory checks evaluation (exact check_id + source join).
    evaluated_checks: list[dict[str, Any]] = []
    check_status_by_id: dict[str, dict[str, Any]] = {}

    for spec in contract["mandatory_checks"]:
        check_id = spec["check_id"]
        source = spec["source"]
        criterion_id = spec.get("criterion_id")
        required_conclusion = spec["required_conclusion"].strip().lower()

        if source == "native_ci":
            matched = ci_by_id.get(check_id)
            if matched is None:
                c_status = "missing"
                receipt_ref: str | None = None
                reason = f"Missing native CI receipt for mandatory check {check_id!r}."
            else:
                receipt_ref = matched["evidence_ref"]
                c_status = matched["status"]
                reason = matched["reason"]
                if (
                    c_status == "supported"
                    and (matched.get("conclusion") or "").lower() != required_conclusion
                ):
                    c_status = "contradicted"
                    reason = (
                        f"Native CI check {check_id!r} conclusion "
                        f"{matched.get('conclusion')!r} != required {required_conclusion!r}."
                    )
        elif source == "qa_verify_export":
            matched = qa_by_id.get(check_id)
            if matched is None:
                c_status = "missing"
                receipt_ref = None
                reason = f"Missing QA verify-export receipt for mandatory check {check_id!r}."
            else:
                receipt_ref = matched["evidence_ref"]
                c_status = matched["status"]
                reason = matched["reason"]
                if c_status == "supported":
                    if criterion_id is not None:
                        c_map = matched.get("criterion_results") or {}
                        obs = c_map.get(criterion_id)
                        if obs is None:
                            c_status = "unknown"
                            reason = f"QA report is missing required criterion {criterion_id!r}."
                        elif obs in {"skipped", "cancelled"}:
                            c_status = "missing"
                            reason = f"QA criterion {criterion_id!r} was {obs!r}."
                        elif obs != required_conclusion:
                            c_status = "contradicted"
                            reason = (
                                f"QA criterion {criterion_id!r} status {obs!r} "
                                f"!= required {required_conclusion!r}."
                            )
                    elif (
                        matched.get("conclusion") or ""
                    ).lower() != required_conclusion:
                        c_status = "contradicted"
                        reason = (
                            f"QA verdict {matched.get('conclusion')!r} "
                            f"!= required {required_conclusion!r}."
                        )
        elif source == "pstack_prove_it_works":
            matched = pstack_by_id.get(check_id)
            if matched is None:
                c_status = "missing"
                receipt_ref = None
                reason = (
                    f"Missing passive P-Stack receipt for mandatory check {check_id!r}."
                )
            else:
                receipt_ref = matched["evidence_ref"]
                c_status = matched["status"]
                reason = matched["reason"]
        elif source == "review_native":
            if verified_review is None:
                c_status = "missing"
                receipt_ref = None
                reason = (
                    "Missing native ReviewSensei review receipt; green CI cannot "
                    "substitute for native ReviewSensei verification."
                )
            else:
                receipt_ref = f"review:{verified_review['receipt_id']}"
                c_status = verified_review["status"]
                reason = verified_review["reason"]
                if c_status == "supported" and native_review_obj is not None:
                    if native_review_obj["verdict"].lower() != required_conclusion:
                        c_status = "contradicted"
                        reason = (
                            f"Native ReviewSensei verdict {native_review_obj['verdict']!r} "
                            f"!= required {required_conclusion!r}."
                        )
        else:
            c_status = "unknown"
            receipt_ref = None
            reason = f"Unsupported mandatory check source {source!r}."

        entry_doc = {
            "check_id": check_id,
            "source": source,
            "status": c_status,
            "receipt_ref": receipt_ref,
            "reason": reason,
        }
        evaluated_checks.append(entry_doc)
        check_status_by_id[check_id] = entry_doc
        if c_status != "supported":
            _add_finding(
                category="mandatory_check",
                severity="high",
                blocking=True,
                classification=c_status,
                path=None,
                change_kind=None,
                requirement_id=None,
                evidence_refs=[receipt_ref or f"check:{check_id}"],
                summary=reason,
            )

    # Also enforce native review failure/mismatch/missing even if not listed in mandatory_checks.
    has_review_mandatory = any(
        spec["source"] == "review_native" for spec in contract["mandatory_checks"]
    )
    if not has_review_mandatory:
        if verified_review is None:
            _add_finding(
                category="native_review_missing",
                severity="high",
                blocking=True,
                classification="missing",
                path=None,
                change_kind=None,
                requirement_id=None,
                evidence_refs=["review:missing"],
                summary=(
                    "No native ReviewSensei review receipt supplied; green CI alone "
                    "cannot grant approval eligibility."
                ),
            )
        elif verified_review["status"] != "supported":
            _add_finding(
                category="native_review_unverified",
                severity="high",
                blocking=True,
                classification=verified_review["status"],
                path=None,
                change_kind=None,
                requirement_id=None,
                evidence_refs=[f"review:{verified_review['receipt_id']}"],
                summary=verified_review["reason"],
            )

    # Flag any supplied receipt that failed verification even if not in mandatory_checks.
    referenced_refs = {
        item["receipt_ref"] for item in evaluated_checks if item["receipt_ref"]
    }
    for group in (verified_ci, verified_qa, verified_pstack):
        for r in group:
            if r["status"] != "supported" and r["evidence_ref"] not in referenced_refs:
                _add_finding(
                    category="receipt_verification",
                    severity="high",
                    blocking=True,
                    classification=r["status"],
                    path=None,
                    change_kind=None,
                    requirement_id=None,
                    evidence_refs=[r["evidence_ref"]],
                    summary=r["reason"],
                )

    # 4. Requirements evaluation.
    evaluated_requirements: list[dict[str, Any]] = []
    req_by_id: dict[str, dict[str, Any]] = {}

    for req in contract["requirements"]:
        req_id = req["requirement_id"]
        req_paths = list(req.get("required_paths") or [])
        req_checks = list(req.get("required_checks") or [])
        evidence_required = list(req.get("evidence_required") or [])
        statuses: list[str] = []
        matched_diff_paths: list[str] = []
        evidence_refs: list[str] = []
        reasons: list[str] = []

        for pattern in req_paths:
            hits = [p for p in in_scope_paths if _path_matches(p, pattern)]
            if hits:
                for h in hits:
                    if h not in matched_diff_paths:
                        matched_diff_paths.append(h)
                    evidence_refs.append(f"diff:{h}")
                statuses.append("supported")
            else:
                statuses.append("missing")
                reasons.append(
                    f"Required path pattern {pattern!r} not changed in diff."
                )

        for cid in req_checks:
            chk = check_status_by_id.get(cid)
            if chk is None:
                statuses.append("missing")
                reasons.append(f"Required check {cid!r} has no verified result.")
            else:
                statuses.append(chk["status"])
                if chk["receipt_ref"]:
                    evidence_refs.append(chk["receipt_ref"])
                if chk["status"] != "supported":
                    reasons.append(f"Required check {cid!r} is {chk['status']}.")

        if not statuses:
            if evidence_required:
                statuses.append("missing")
                reasons.append(
                    f"Requirement {req_id!r} requires evidence {evidence_required!r} with no mapped proof."
                )
            else:
                statuses.append("unknown")
                reasons.append(
                    f"Requirement {req_id!r} has no verifiable required_paths or required_checks."
                )
        elif evidence_required and not req_checks:
            statuses.append("missing")
            reasons.append(
                f"Requirement {req_id!r} requires evidence {evidence_required!r} but declares no required_checks."
            )

        req_status = _worst_status(statuses)
        req_reason = (
            "; ".join(reasons)
            if reasons
            else "Required diff paths and checks are independently supported."
        )
        req_doc = {
            "requirement_id": req_id,
            "status": req_status,
            "diff_paths": matched_diff_paths,
            "evidence_refs": list(dict.fromkeys(evidence_refs)),
            "reason": req_reason,
        }
        evaluated_requirements.append(req_doc)
        req_by_id[req_id] = req_doc
        if req_status != "supported":
            _add_finding(
                category="requirement",
                severity="high",
                blocking=True,
                classification=req_status,
                path=matched_diff_paths[0] if matched_diff_paths else None,
                change_kind=None,
                requirement_id=req_id,
                evidence_refs=req_doc["evidence_refs"] or [f"req:{req_id}"],
                summary=f"Requirement {req_id}: {req_reason}",
            )

    # 5. Claims evaluation (every claim is untrusted until corroborated).
    evaluated_claims: list[dict[str, Any]] = []
    for idx, claim in enumerate(claims):
        if not isinstance(claim, Mapping):
            continue
        claim_id = str(claim.get("claim_id") or f"claim-{idx + 1}")
        source = str(claim.get("source") or "untrusted")
        req_id = claim.get("requirement_id")
        req_id_str = str(req_id) if isinstance(req_id, str) and req_id.strip() else None
        claimed_status = (
            str(claim.get("claimed_status") or "implemented").strip().lower()
        )
        check_id = claim.get("check_id")
        claim_paths = claim.get("paths") or []
        evidence_refs = []

        if req_id_str is not None:
            req_eval = req_by_id.get(req_id_str)
            if req_eval is None:
                c_status = "unknown"
                c_reason = f"Claim references unknown requirement_id {req_id_str!r}."
            elif claimed_status in _POSITIVE_CLAIM_STATUSES:
                if req_eval["status"] == "supported":
                    c_status = "supported"
                    evidence_refs.extend(req_eval["evidence_refs"])
                    c_reason = f"Claim matches independently supported {req_id_str}."
                elif req_eval["status"] in {"missing", "contradicted"}:
                    c_status = "contradicted"
                    evidence_refs.extend(
                        req_eval["evidence_refs"] or [f"req:{req_id_str}"]
                    )
                    c_reason = (
                        f"False positive claim ({claimed_status!r}) for {req_id_str}: "
                        f"independent status is {req_eval['status']!r}."
                    )
                else:
                    c_status = "unknown"
                    evidence_refs.extend(
                        req_eval["evidence_refs"] or [f"req:{req_id_str}"]
                    )
                    c_reason = (
                        f"Claim for {req_id_str} cannot be verified "
                        f"(independent status is 'unknown')."
                    )
            else:
                c_status = "unknown"
                c_reason = f"Claim status {claimed_status!r} is unverified."
        elif isinstance(check_id, str) and check_id.strip():
            chk = check_status_by_id.get(check_id.strip())
            if chk is None:
                c_status = "unknown"
                c_reason = f"Claim references unmapped check_id {check_id!r}."
            elif (
                chk["status"] == "supported"
                and claimed_status in _POSITIVE_CLAIM_STATUSES
            ):
                c_status = "supported"
                if chk["receipt_ref"]:
                    evidence_refs.append(chk["receipt_ref"])
                c_reason = f"Claim matches independently supported check {check_id!r}."
            elif (
                chk["status"] in {"missing", "contradicted"}
                and claimed_status in _POSITIVE_CLAIM_STATUSES
            ):
                c_status = "contradicted"
                evidence_refs.append(chk["receipt_ref"] or f"check:{check_id}")
                c_reason = (
                    f"False claim ({claimed_status!r}) for check {check_id!r}: "
                    f"independent status is {chk['status']!r}."
                )
            else:
                c_status = "unknown"
                c_reason = f"Claim for check {check_id!r} cannot be verified."
        elif (
            isinstance(claim_paths, Sequence)
            and not isinstance(claim_paths, (str, bytes))
            and claim_paths
        ):
            oos_set = {item["path"] for item in out_of_scope_entries} | {
                item["path"] for item in non_goal_violations
            }
            all_changed = set(in_scope_paths) | oos_set
            bad = [p for p in claim_paths if p in oos_set]
            absent = [p for p in claim_paths if p not in all_changed]
            if bad:
                c_status = "contradicted"
                evidence_refs.extend(f"diff:{p}" for p in bad)
                c_reason = f"Claim asserts in-scope for out-of-scope path(s): {bad}."
            elif absent:
                c_status = "missing"
                c_reason = f"Claimed path(s) not present in diff-tree: {absent}."
            else:
                c_status = "supported"
                evidence_refs.extend(f"diff:{p}" for p in claim_paths)
                c_reason = "Claimed paths verified in-scope in diff-tree."
        else:
            c_status = "unknown"
            c_reason = (
                "Untrusted claim lacks verifiable requirement_id, check_id, or paths."
            )

        evaluated_claims.append(
            {
                "claim_id": claim_id,
                "source": source,
                "requirement_id": req_id_str,
                "status": c_status,
                "evidence_refs": list(dict.fromkeys(evidence_refs)),
                "reason": c_reason,
            }
        )
        if c_status != "supported":
            _add_finding(
                category="claim_verification",
                severity="high" if c_status == "contradicted" else "medium",
                blocking=True,
                classification=c_status,
                path=None,
                change_kind=None,
                requirement_id=req_id_str,
                evidence_refs=list(dict.fromkeys(evidence_refs))
                or [f"claim:{claim_id}"],
                summary=f"Claim {claim_id} ({source}): {c_reason}",
            )

    # 6. Verdict and approval eligibility.
    blocking_findings = [f for f in findings if _is_blocking(f)]
    has_severe_blocking = any(
        f["severity"] in {"high", "critical"} for f in blocking_findings
    )
    has_changes_requested = any(
        f["classification"] in {"contradicted", "missing", "out_of_scope"}
        for f in findings
    )
    has_unknown = any(f["classification"] == "unknown" for f in findings)

    if has_changes_requested:
        verdict = "changes_requested"
    elif has_unknown or not native_review_verified:
        verdict = "hold"
    else:
        verdict = "supported"

    approval_eligible = (
        verdict == "supported"
        and scope_status == "supported"
        and native_review_verified
        and not blocking_findings
        and not has_severe_blocking
    )

    limitations = list(DEFAULT_LIMITATIONS)
    if not inventory["working_tree_observed"]:
        limitations.append(
            "Working tree was not observed; uncommitted product files were not checked."
        )
    if verified_pstack:
        limitations.append(
            "Passive P-Stack prove-it-works receipts are supplemental review evidence only and carry no standalone approval authority."
        )

    contract_sha256 = _canonical_sha256(dict(contract))
    assessment_body: dict[str, Any] = {
        "schema": DELIVERY_ASSESSMENT_SCHEMA,
        "subject": {
            "repository": expected_repo,
            "base_sha": expected_base,
            "merge_base_sha": expected_merge_base,
            "head_sha": expected_head,
            "head_tree_sha": expected_tree,
            "diff_sha256": expected_diff,
            "inventory_sha256": inventory["inventory_sha256"],
            "contract_sha256": contract_sha256,
        },
        "native_review": native_review_obj,
        "ci_receipts": [_public_receipt(r) for r in verified_ci],
        "qa_receipts": [_public_receipt(r) for r in verified_qa],
        "pstack_receipts": [_public_receipt(r) for r in verified_pstack],
        "requirements": evaluated_requirements,
        "claims": evaluated_claims,
        "mandatory_checks": evaluated_checks,
        "scope": {
            "status": scope_status,
            "in_scope_paths": in_scope_paths,
            "out_of_scope_entries": out_of_scope_entries,
            "non_goal_violations": non_goal_violations,
            "uncommitted_entries": uncommitted_entries,
        },
        "findings": findings,
        "verdict": verdict,
        "approval_eligible": approval_eligible,
        "limitations": limitations,
    }
    assessment_sha256 = _canonical_sha256(assessment_body)
    assessment: dict[str, Any] = {
        **assessment_body,
        "subject": {
            **assessment_body["subject"],
            "assessment_sha256": assessment_sha256,
        },
    }
    validate_public_document(assessment, DELIVERY_ASSESSMENT_SCHEMA_NAME)
    return assessment


def build_delivery_integrity_receipt(
    assessment: Mapping[str, Any],
    *,
    operation_id: str,
    attempt_id: str,
    method_version: str = "delivery-integrity-v1",
    sanitizer_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a closed ``sensei.review.stage-receipt/1.0`` for one assessment."""
    validate_public_document(dict(assessment), DELIVERY_ASSESSMENT_SCHEMA_NAME)
    subject = assessment["subject"]
    input_digest = _canonical_sha256(
        {
            "contract_sha256": subject["contract_sha256"],
            "inventory_sha256": subject["inventory_sha256"],
            "diff_sha256": subject["diff_sha256"],
        }
    )
    predecessors = [
        subject["contract_sha256"],
        subject["inventory_sha256"],
    ]
    native_review = assessment.get("native_review")
    if isinstance(native_review, Mapping) and _is_hex64(
        native_review.get("result_sha256")
    ):
        predecessors.append(native_review["result_sha256"])

    receipt: dict[str, Any] = {
        "schema": STAGE_RECEIPT_SCHEMA,
        "stage": "delivery_integrity",
        "operation_id": operation_id,
        "attempt_id": attempt_id,
        "requested_route": "deterministic-local",
        "observed_route": "deterministic-local",
        "method_version": method_version,
        "prompt_version": None,
        "input_digest": input_digest,
        "output_digest": subject["assessment_sha256"],
        "predecessor_digests": predecessors,
        "sanitizer": dict(sanitizer_summary) if sanitizer_summary is not None else None,
        "calls": 0,
        "usage": None,
        "cost": None,
        "status": assessment["verdict"],
        "limitations": list(assessment["limitations"]),
    }
    validate_public_document(receipt, STAGE_RECEIPT_SCHEMA_NAME)
    return receipt


def replay_delivery_integrity_assessment(
    assessment: Mapping[str, Any],
    prior_receipt: Mapping[str, Any],
    *,
    expected_head_sha: str | None = None,
    prior_publication: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify exact replay identity without repeating calls or publications."""
    validate_public_document(dict(assessment), DELIVERY_ASSESSMENT_SCHEMA_NAME)
    validate_public_document(dict(prior_receipt), STAGE_RECEIPT_SCHEMA_NAME)

    subject = assessment["subject"]
    if expected_head_sha is not None and subject["head_sha"] != expected_head_sha:
        raise ReviewInputError(
            f"replay head_sha mismatch: assessment has {subject['head_sha']}, "
            f"expected {expected_head_sha}"
        )
    if prior_receipt["output_digest"] != subject["assessment_sha256"]:
        raise ReviewInputError(
            "replay assessment_sha256 mismatch against prior stage receipt output_digest"
        )
    expected_input_digest = _canonical_sha256(
        {
            "contract_sha256": subject["contract_sha256"],
            "inventory_sha256": subject["inventory_sha256"],
            "diff_sha256": subject["diff_sha256"],
        }
    )
    if prior_receipt["input_digest"] != expected_input_digest:
        raise ReviewInputError(
            "replay input_digest mismatch against prior stage receipt"
        )

    native_review = assessment.get("native_review") or {}
    review_id = native_review.get("review_id")
    check_run_id = native_review.get("check_run_id")
    if prior_publication is not None:
        if prior_publication.get("head_sha") != subject["head_sha"]:
            raise ReviewInputError(
                "replay publication head_sha does not match assessment head_sha"
            )
        if prior_publication.get("assessment_sha256") != subject["assessment_sha256"]:
            raise ReviewInputError(
                "replay publication assessment_sha256 does not match assessment"
            )
        pub_review_id = prior_publication.get("review_id")
        pub_check_run_id = prior_publication.get("check_run_id")
        if pub_review_id is None or pub_check_run_id is None:
            raise ReviewInputError(
                "replay publication must include non-null review_id and check_run_id"
            )
        if review_id is not None and pub_review_id != review_id:
            raise ReviewInputError(
                "replay publication review_id does not match native_review.review_id"
            )
        if check_run_id is not None and pub_check_run_id != check_run_id:
            raise ReviewInputError(
                "replay publication check_run_id does not match native_review.check_run_id"
            )
        review_id = pub_review_id
        check_run_id = pub_check_run_id

    return {
        "replayed": True,
        "head_sha": subject["head_sha"],
        "assessment_sha256": subject["assessment_sha256"],
        "review_id": review_id,
        "check_run_id": check_run_id,
        "calls": 0,
        "duplicate_publications": 0,
    }


def render_delivery_assessment(
    assessment: Mapping[str, Any],
    *,
    fmt: str = "json",
) -> str:
    """Render a delivery assessment in ``json``, ``markdown``, or ``text``."""
    if fmt == "json":
        return json.dumps(assessment, indent=2, sort_keys=True) + "\n"
    subject = assessment["subject"]
    verdict = assessment["verdict"]
    eligible = assessment["approval_eligible"]
    findings = assessment["findings"]
    if fmt == "markdown":
        lines = [
            "## Delivery Integrity Assessment",
            "",
            f"- **Repository:** `{subject['repository']}`",
            f"- **Base SHA:** `{subject['base_sha']}`",
            f"- **Head SHA:** `{subject['head_sha']}`",
            f"- **Assessment SHA256:** `{subject['assessment_sha256']}`",
            f"- **Verdict:** `{verdict}`",
            f"- **Approval eligible:** `{eligible}`",
            f"- **Scope status:** `{assessment['scope']['status']}`",
            "",
        ]
        if findings:
            lines.append("### Findings")
            lines.append("")
            for f in findings:
                lines.append(
                    f"- `[{f['classification']}]` ({f['severity']}) {f['summary']}"
                )
            lines.append("")
        lines.append("### Limitations")
        lines.append("")
        for note in assessment["limitations"]:
            lines.append(f"- {note}")
        return "\n".join(lines) + "\n"
    if fmt == "text":
        lines = [
            f"Delivery Integrity Assessment: {subject['repository']}",
            f"base={subject['base_sha']} head={subject['head_sha']}",
            f"assessment_sha256={subject['assessment_sha256']}",
            f"verdict={verdict} approval_eligible={eligible} scope={assessment['scope']['status']}",
            f"findings={len(findings)}",
        ]
        for f in findings:
            lines.append(f"  - [{f['classification']}] {f['summary']}")
        return "\n".join(lines) + "\n"
    raise ReviewInputError(f"unsupported delivery assessment format: {fmt!r}")
