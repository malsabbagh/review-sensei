"""Host-owned exception eligibility. A provider receipt is not publication authority."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Any

from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewResult


def eligible_repository_change(
    meta: Mapping[str, Any],
    inventory: Sequence[Mapping[str, Any]],
    repository_id: int | None,
) -> bool:
    """First rollout class: same-repository docs/tests only, explicitly enabled on its base.

    No name allowlist of customer repositories in the public product. The repo
    is selected by its own trusted base-branch settings. Renames must qualify
    at both ends. Unknown metadata never widens admission.
    """
    if type(repository_id) is not int or repository_id < 1 or not inventory:
        return False
    for ref in ("base", "head"):
        side = meta.get(ref)
        repo = side.get("repo") if isinstance(side, Mapping) else None
        if (
            not isinstance(repo, Mapping)
            or type(repo.get("id")) is not int
            or repo["id"] != repository_id
        ):
            return False
    for row in inventory:
        for name in ("path", "previous_path"):
            path = row.get(name)
            if name == "previous_path" and path is None:
                continue
            if not isinstance(path, str) or not path or "\\" in path:
                return False
            parts = PurePosixPath(path).parts
            if not parts or any(part == ".." or part.startswith(".") for part in parts):
                return False
            if parts[0] not in ("docs", "tests") or len(parts) < 2:
                return False
            if re.search(
                r"(?:auth|security|secret|credential|token|permission|workflow|signing|protect)",
                path,
                re.I,
            ):
                return False
    return True


@dataclass(frozen=True)
class ExceptionProjection:
    result: ReviewResult
    cleared: frozenset[str] = frozenset()
    authenticated: bool = False


def project_authenticated_result(
    result: ReviewResult,
    *,
    envelope: Mapping[str, Any],
    head_sha: str,
    policy_digest: str,
    base_sha: str,
    configuration_digest: str,
    repository_id: int,
    carried_instances: frozenset[str],
    has_carried_obligation: bool,
    resolved_instances: frozenset[str] = frozenset(),
    cleared_human_instances: frozenset[str] = frozenset(),
) -> ExceptionProjection:
    """Verdict-only projection. Never edit, delete or resolve a published finding.

    Invoked only for an authenticated exact-operation result and retained plan;
    proofs, unsupported primary data, ambiguous claims, and open old obligations
    remain independent barriers. There is deliberately no CI argument.
    """
    from review_sensei.review_decision_exception import verified_fresh_settlement

    dp = result.decision_pass
    if not isinstance(dp, Mapping) or dp.get("schema_version") != "2.0":
        return ExceptionProjection(result)
    binding = envelope.get("exception_binding")
    if not isinstance(binding, Mapping) or (
        envelope.get("finding_classification") != "validated-inputs-v1"
        or binding.get("head_sha") != head_sha
        or dp.get("head_sha") != head_sha
        or binding.get("base_sha") != base_sha
        or binding.get("configuration_digest") != configuration_digest
        or binding.get("decision_digest") != policy_digest
        or dp.get("policy_digest") != policy_digest
        or type(binding.get("repository_id")) is not int
        or binding["repository_id"] != repository_id
        or binding.get("eligible") is not True
        or dp.get("primary_complete") is not True
        or binding.get("primary_complete") is not True
        or result.persistence_status is not None
        or result.coverage_only_partial
        or (result.coverage is not None and not result.coverage.fully_reviewed)
    ):
        return ExceptionProjection(result)
    rows = dp.get("candidates")
    if not isinstance(rows, list) or len(rows) != len(result.comments):
        return ExceptionProjection(result)
    cleared: set[str] = set()
    seen: set[str] = set()
    projected = []
    all_settled = not has_carried_obligation
    projected_unknown = False
    for idx, (comment, row) in enumerate(zip(result.comments, rows, strict=True)):
        claim = finding_instance_fingerprint(comment)
        if (
            claim in seen
            or not isinstance(row, Mapping)
            or row.get("claim_digest") != claim
            or row.get("candidate_id") != f"c{idx:04d}"
        ):
            return ExceptionProjection(result)
        seen.add(claim)
        if claim in resolved_instances:
            # Maintainer authority has already uniquely settled this instance.
            # The ordinary caller still owns its explicit disposition.
            pass
        elif (
            claim in cleared_human_instances
            and comment.needs_human
            and comment.effective_blocking is False
        ):
            # A verified same-head human reassessment settles only the question.
            # Post-delivery applies the clearance to the comment and its thread.
            pass
        elif (
            comment.effective_blocking is False
            and comment.needs_human is False
            and comment.blocking is not None
            and row.get("optional_by_policy") is True
            and row.get("reason") in {"optional_abstention", "optional_supported"}
        ):
            # Only trusted policy admission may tolerate an explicit abstention.
            # An uncertainty about transport can never be retried or treated
            # as proof; the original optional observation remains visible.
            pass
        elif (
            comment.effective_blocking is True
            and comment.needs_human is False
            and claim not in carried_instances
            and verified_fresh_settlement(row, comment, head_sha=head_sha)
        ):
            cleared.add(claim)
            comment = replace(comment, effective_blocking=False)
        else:
            all_settled = False
            if not comment.blocks_approval and not comment.needs_human:
                # No validated optional status or proof, and no native gate
                # would otherwise represent the uncertainty.
                comment = replace(comment, needs_human=True)
                projected_unknown = True
        projected.append(comment)
    if result.review_verdict is not None and (
        result.review_verdict.unselected_blocking_defect
        or result.review_verdict.unselected_human_decision
    ):
        all_settled = False
    if not all_settled and not cleared and not projected_unknown:
        return ExceptionProjection(result, authenticated=True)
    comments = tuple(projected)
    # Keep the unmodified, canonical receipt in the saved envelope, not in a
    # synthetic status that could be mistaken for a completed Decision run.
    decision_status = result.review_status
    if (
        all_settled
        and decision_status == "partial"
        and dp.get("status") == "incomplete"
    ):
        decision_status = "complete"
    return ExceptionProjection(
        replace(
            result,
            comments=comments,
            review_status=decision_status,
            review_verdict=result.review_verdict.with_verified_comments(comments)
            if result.review_verdict
            else None,
            decision_pass=None,
        ),
        frozenset(cleared),
        authenticated=True,
    )


def verified_open_link_claims(result: ReviewResult, head_sha: str) -> frozenset[str]:
    """Only exact, already assessed duplicate candidates may use link-only mode."""
    dp = result.decision_pass or {}
    rows = dp.get("candidates")
    if not (
        dp.get("schema_version") == "2.0"
        and dp.get("head_sha") == head_sha
        and dp.get("primary_complete") is True
        and result.review_status in {"partial", "complete"}
        and result.persistence_status is None
        and not result.coverage_only_partial
        and result.bounded_work_receipt is None
        and (result.coverage is None or result.coverage.fully_reviewed)
        and isinstance(rows, list)
        and len(rows) == len(result.comments)
    ):
        return frozenset()
    claims = tuple(finding_instance_fingerprint(comment) for comment in result.comments)
    counts = Counter(claims)
    return frozenset(
        claim
        for idx, (claim, row) in enumerate(zip(claims, rows, strict=True))
        if counts[claim] == 1
        and isinstance(row, Mapping)
        and row.get("candidate_id") == f"c{idx:04d}"
        and row.get("claim_digest") == claim
        and row.get("dispatch_state") == "completed"
        and row.get("dispatch_reason") is None
        and row.get("proof") is None
        and isinstance(row.get("assessments"), Mapping)
        and row["assessments"].get("duplicate") == "same_concern"
        and row["assessments"].get("next") != "human_review"
    )


def has_open_link_candidate(result: ReviewResult, head_sha: str) -> bool:
    return bool(verified_open_link_claims(result, head_sha))


def link_confirmed_original_threads(
    result: ReviewResult, dispositions: Sequence[Mapping[str, Any]], head_sha: str
) -> ReviewResult:
    """Reflect only the existing authenticated one-to-one association; never resolve a thread."""
    from review_sensei.review_decision_exception import link_existing_open_record

    allowed_claims = verified_open_link_claims(result, head_sha)
    if not allowed_claims:
        return result
    dp = dict(result.decision_pass or {})
    candidates = dp.get("candidates")
    if not isinstance(candidates, list) or len(candidates) != len(result.comments):
        return result
    confirmed = [
        row
        for row in dispositions
        if row.get("head_sha") == head_sha
        and row.get("status") == "still_present"
        and isinstance(row.get("new_finding_id"), str)
        and row.get("evidence_excerpt")
        and isinstance(row.get("thread_id"), str)
        and row.get("thread_id")
    ]
    claims = Counter(row["new_finding_id"] for row in confirmed)
    threads = Counter(row["thread_id"] for row in confirmed)
    unique = {
        row["new_finding_id"]: (row["thread_id"], row.get("evidence_path"))
        for row in confirmed
        if claims[row["new_finding_id"]] == threads[row["thread_id"]] == 1
    }
    rows = [dict(row) for row in candidates]
    linked = False
    for row, comment in zip(rows, result.comments, strict=True):
        claim = finding_instance_fingerprint(comment)
        if claim in allowed_claims and claim in unique:
            thread, path = unique[claim]
            if path == comment.path:
                linked |= link_existing_open_record(row, thread)
    if not linked:
        return result
    dp["candidates"] = rows
    # The original review/required finding stays open. Only record its
    # association. No link, not even a successful one, clears coverage or a gate.
    return replace(result, decision_pass=dp)
