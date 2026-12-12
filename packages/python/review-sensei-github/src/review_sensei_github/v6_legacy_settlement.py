"""Proof boundary for projecting exact-head legacy Decision dispositions."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any

from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewResult
from review_sensei.review_decision_receipt import (
    LEGACY_CLAIMS,
    LEGACY_COMPLETENESS_SCHEMA,
    canonical_decision_receipt,
)

from .v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    record_to_dict,
)

LEGACY_SETTLEMENT_BINDING = "legacy_settlement_binding"


def _assessed_exact_rows(
    receipt: object, head_sha: str
) -> dict[str, dict[str, Any]] | None:
    if (
        not isinstance(receipt, Mapping)
        or receipt.get("schema_version") != LEGACY_COMPLETENESS_SCHEMA
        or receipt.get("head_sha") != head_sha
        or receipt.get("primary_complete") is not True
        or receipt.get("candidate_inventory_changed") is not False
        or receipt.get("unprocessed_reasons") != {}
        or receipt.get("partial_reasons") not in ([], ["human_review_required"])
    ):
        return None
    # Callers pass core-validated or App-authenticated rows. Revalidate the
    # closed receipt envelope before admitting it as a settlement input.
    try:
        row = canonical_decision_receipt(receipt)
    except ValueError:
        return None
    rows = row.get("candidates")
    claims = row.get(LEGACY_CLAIMS, [] if not rows else None)
    if (
        not isinstance(rows, list)
        or not isinstance(claims, list)
        or len(rows) != len(claims)
    ):
        return None
    retained: dict[str, dict[str, Any]] = {}
    for i, (claim, raw) in enumerate(zip(claims, rows, strict=True)):
        candidate = dict(raw)
        if (
            candidate.pop("candidate_id", None) != f"c{i:04d}"
            or candidate.get("status") != "assessed"
            or not candidate.get("assessments")
            or candidate.get("action")
            not in {"continue", "optional_suggestion", "human_review"}
            or candidate.get("verification") == "unavailable"
        ):
            return None
        retained[claim] = candidate
    return retained


def build_legacy_settlement_binding(
    *,
    result: ReviewResult,
    repository_id: int | None,
    head_sha: str,
    plan_sha256: str,
    diff_sha256: str,
    covered_hunks: Sequence[str],
) -> dict[str, object] | None:
    """An opt-in proof writer for a freshly evaluated, fully assessed report."""
    dp = result.decision_pass
    if (
        type(repository_id) is not int
        or repository_id < 1
        or not covered_hunks
        or len(set(covered_hunks)) != len(covered_hunks)
        or result.review_status != "partial"
        or result.coverage_only_partial
        or result.coverage_mode != "full"
        or result.bounded_work_receipt is not None
        or result.persistence_status is not None
        or (result.coverage is not None and not result.coverage.fully_reviewed)
        or not isinstance(dp, Mapping)
        or dp.get("partial_reasons") != ["human_review_required"]
        or dp.get(LEGACY_CLAIMS)
        != [finding_instance_fingerprint(c) for c in result.comments]
        or not _assessed_exact_rows(dp, head_sha)
    ):
        return None
    return {
        "schema_version": "1.0",
        "repository_id": repository_id,
        "head_sha": head_sha,
        "plan_sha256": plan_sha256,
        "diff_sha256": diff_sha256,
        "coverage_sha256": canonical_sha256(sorted(covered_hunks)),
        "receipt_sha256": canonical_sha256(dp),
    }


def verify_legacy_settlement_binding(
    *,
    result: UnresolvedResultRecord,
    plan: BatchPlanRecord | None,
    records: Sequence[object],
    repository_id: int,
) -> bool:
    """Verify exact operation, complete hunk outputs, and original assessments.

    Must only be called on App-authored, integrity-checked ledger records and
    with the live current head/base/config/policy publication fence.
    """
    if (
        plan is None
        or plan.operation_id != result.operation_id
        or plan.pr_head_sha != result.pr_head_sha
        or plan.non_text_changes
        or not plan.batches
        or len(result.findings_payload) != 1
    ):
        return False
    envelope = result.findings_payload[0]
    proof = envelope.get(LEGACY_SETTLEMENT_BINDING)
    dp = envelope.get("decision_pass")
    inventory = envelope.get("file_inventory")
    if (
        not isinstance(proof, Mapping)
        or envelope.get("review_status") != "partial"
        or envelope.get("prior_head_sha") is not None
        or bool(envelope.get("carried_forward_findings"))
        or bool(envelope.get("prior_finding_dispositions"))
        or set(proof)
        != {
            "schema_version",
            "repository_id",
            "head_sha",
            "plan_sha256",
            "diff_sha256",
            "coverage_sha256",
            "receipt_sha256",
        }
        or proof.get("schema_version") != "1.0"
        or type(proof.get("repository_id")) is not int
        or proof.get("repository_id") != repository_id
        or proof.get("head_sha") != result.pr_head_sha
        or proof.get("plan_sha256") != canonical_sha256(record_to_dict(plan))
        or "diff:sha256:" + str(proof.get("diff_sha256"))
        not in result.required_evidence_digests
        or "v6:merge_base_sha:" + plan.merge_base_sha
        not in result.required_evidence_digests
        or not isinstance(inventory, (list, tuple))
        or not inventory
        or any(
            not isinstance(row, Mapping) or row.get("disposition") != "text"
            for row in inventory
        )
        or canonical_sha256(inventory) != plan.inventory_sha256
        or not isinstance(dp, Mapping)
        or dp.get("status") != "incomplete"
        or dp.get("partial_reasons") != ["human_review_required"]
        or proof.get("receipt_sha256") != canonical_sha256(dp)
    ):
        return False
    final_rows = _assessed_exact_rows(dp, result.pr_head_sha)
    if not final_rows:
        return False
    planned = {b["batch_id"]: tuple(b["primary_hunk_ids"]) for b in plan.batches}
    if len(planned) != len(plan.batches) or not all(planned.values()):
        return False
    all_hunks = [h for hunks in planned.values() for h in hunks]
    if len(set(all_hunks)) != len(all_hunks) or proof.get(
        "coverage_sha256"
    ) != canonical_sha256(sorted(all_hunks)):
        return False
    from .v6_fresh_analysis import restore_v6_finding

    used_batches: set[str] = set()
    source_rows: dict[str, dict[str, Any]] = {}
    for rec in records:
        if (
            not isinstance(rec, BatchOutputRecord)
            or rec.operation_id != plan.operation_id
        ):
            continue
        if (
            rec.batch_id not in planned
            or rec.batch_id in used_batches
            or rec.plan_sha256 != proof["plan_sha256"]
            or rec.hunk_ids_reviewed != planned[rec.batch_id]
            or rec.review_status not in {"complete", "partial"}
        ):
            return False
        rows = _assessed_exact_rows(rec.decision_pass, result.pr_head_sha)
        if rows is None or source_rows.keys() & rows.keys():
            return False
        try:
            expected_claims = [
                finding_instance_fingerprint(restore_v6_finding(f))
                for f in rec.findings
            ]
        except (ValueError, TypeError):
            return False
        if (
            set(expected_claims) != rows.keys()
            or len(expected_claims) != len(rows)
            or rec.review_status
            != (
                "partial"
                if any(row["action"] == "human_review" for row in rows.values())
                else "complete"
            )
        ):
            return False
        source_rows.update(rows)
        used_batches.add(rec.batch_id)
    return used_batches == planned.keys() and source_rows == final_rows


def project_legacy_settlement(
    result: ReviewResult,
    *,
    authenticated: bool,
    head_sha: str,
    accepted_instances: frozenset[str],
    has_carried_obligation: bool,
) -> ReviewResult:
    """Project only the in-memory verdict; never rewrite the stored receipt."""
    receipt = result.decision_pass
    if (
        not authenticated
        or has_carried_obligation
        or result.review_status != "partial"
        or result.coverage_only_partial
        or result.coverage_mode != "full"
        or result.bounded_work_receipt is not None
        or result.persistence_status is not None
        or (result.coverage is not None and not result.coverage.fully_reviewed)
        or result.review_verdict is not None
        or not isinstance(receipt, Mapping)
        or receipt.get("status") != "incomplete"
        or receipt.get("partial_reasons") != ["human_review_required"]
        or receipt.get(LEGACY_CLAIMS)
        != [finding_instance_fingerprint(c) for c in result.comments]
    ):
        return result
    rows = _assessed_exact_rows(receipt, head_sha)
    if not rows:
        return result
    pending = {claim for claim, row in rows.items() if row["action"] == "human_review"}
    if not pending or not pending.issubset(accepted_instances):
        return result
    return replace(result, decision_pass=None, review_status="complete")
