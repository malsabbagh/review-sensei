"""Opt-in hosted v6 delivery-integrity seam (#864).

Joins exact v6 pull-request ``base_sha`` / ``head_sha`` identity, Git diff-tree
inventory, native ReviewSensei review/check receipts (explicitly distinct from
CI checks), and an optional trusted delivery contract into
``assess_delivery_integrity``.

Default v6 reviews without a delivery contract remain completely unchanged.

NOTE: ``V6DeliveryIntegrityCoordinator`` maintains an **in-memory single-process
reference cache only**. It is not durable across process restarts or concurrent
workers. Production callers MUST supply durable ledger reconciliation and
writer fencing before enabling automated writes.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from review_sensei.delivery_integrity import (
    assess_delivery_integrity,
    build_delivery_integrity_receipt,
    build_git_diff_tree_inventory,
    replay_delivery_integrity_assessment,
)
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment, ReviewResult

PublicationKey = tuple[str, int, str, str]


def _input_fingerprint(
    *,
    repository: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    inventory: Mapping[str, Any],
    contract: Mapping[str, Any],
    claims: Sequence[Mapping[str, Any]],
    ci_receipts: Sequence[Mapping[str, Any]],
    qa_receipts: Sequence[Mapping[str, Any]],
    review_receipt: Mapping[str, Any] | None,
    pstack_receipts: Sequence[Mapping[str, Any]],
) -> str:
    payload = {
        "repository": repository,
        "pr_number": pr_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "inventory": dict(inventory),
        "contract": dict(contract),
        "claims": list(claims),
        "ci_receipts": list(ci_receipts),
        "qa_receipts": list(qa_receipts),
        "review_receipt": dict(review_receipt) if review_receipt is not None else None,
        "pstack_receipts": list(pstack_receipts),
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class V6DeliveryIntegrityCoordinator:
    """Single-process reference coordinator around ``assess_delivery_integrity``.

    Caches computed assessments, stage receipts, and publication records in
    memory only. Production hosted deployments must back idempotency and writer
    ownership with durable ledger reconciliation and fencing.
    """

    def __init__(self) -> None:
        self._publications: dict[PublicationKey, dict[str, Any]] = {}
        self._receipts: dict[PublicationKey, dict[str, Any]] = {}
        self._assessments: dict[PublicationKey, dict[str, Any]] = {}
        self._input_keys: dict[str, PublicationKey] = {}

    def publication_key(
        self,
        *,
        repository: str,
        pr_number: int,
        head_sha: str,
        assessment_sha256: str,
    ) -> PublicationKey:
        return (repository, pr_number, head_sha, assessment_sha256)

    def get_publication(self, key: PublicationKey) -> dict[str, Any] | None:
        record = self._publications.get(key)
        return dict(record) if record is not None else None

    def assess_and_publish(
        self,
        *,
        repository: str,
        pr_number: int,
        base_sha: str,
        head_sha: str,
        repo_path: Path | None = None,
        inventory: Mapping[str, Any] | None = None,
        contract: Mapping[str, Any] | None = None,
        claims: Sequence[Mapping[str, Any]] = (),
        ci_receipts: Sequence[Mapping[str, Any]] = (),
        qa_receipts: Sequence[Mapping[str, Any]] = (),
        review_receipt: Mapping[str, Any] | None = None,
        pstack_receipts: Sequence[Mapping[str, Any]] = (),
        publish_fn: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
        include_working_tree: bool = False,
    ) -> dict[str, Any]:
        """Run optional v6 delivery-integrity assessment with idempotent replay.

        When ``contract`` is ``None``, returns ``{"enabled": False}`` without
        mutating or calling anything so default v6 reviews remain unchanged.
        """
        if contract is None:
            return {
                "enabled": False,
                "published": False,
                "replayed": False,
                "duplicate_publications": 0,
                "calls": 0,
            }

        if repo_path is None:
            raise ReviewInputError(
                "hosted v6 delivery integrity requires repo_path to verify inventory against Git"
            )
        recomputed = build_git_diff_tree_inventory(
            repo_path,
            base_sha=base_sha,
            head_sha=head_sha,
            include_working_tree=bool(
                include_working_tree
                or (inventory is not None and inventory.get("working_tree_observed"))
            ),
        )
        if inventory is not None:
            for field in (
                "base_sha",
                "merge_base_sha",
                "head_sha",
                "head_tree_sha",
                "diff_sha256",
                "entries",
                "uncommitted_entries",
                "working_tree_observed",
                "inventory_sha256",
            ):
                if inventory.get(field) != recomputed.get(field):
                    raise ReviewInputError(
                        f"supplied inventory field {field!r} does not match recomputed Git diff-tree inventory"
                    )
        resolved_inventory: Mapping[str, Any] = recomputed

        if resolved_inventory["base_sha"] != base_sha:
            raise ReviewInputError(
                f"v6 base_sha {base_sha!r} does not match inventory base_sha "
                f"{resolved_inventory['base_sha']!r}"
            )
        if resolved_inventory["head_sha"] != head_sha:
            raise ReviewInputError(
                f"v6 head_sha {head_sha!r} does not match inventory head_sha "
                f"{resolved_inventory['head_sha']!r}"
            )
        if contract.get("subject", {}).get("repository") != repository:
            raise ReviewInputError(
                f"v6 repository {repository!r} does not match contract repository"
            )

        fingerprint = _input_fingerprint(
            repository=repository,
            pr_number=pr_number,
            base_sha=base_sha,
            head_sha=head_sha,
            inventory=resolved_inventory,
            contract=contract,
            claims=claims,
            ci_receipts=ci_receipts,
            qa_receipts=qa_receipts,
            review_receipt=review_receipt,
            pstack_receipts=pstack_receipts,
        )
        cached_key = self._input_keys.get(fingerprint)
        if cached_key is not None and cached_key in self._assessments:
            key = cached_key
            assessment = self._assessments[key]
            receipt = self._receipts[key]
        else:
            assessment = assess_delivery_integrity(
                contract=contract,
                inventory=resolved_inventory,
                claims=claims,
                ci_receipts=ci_receipts,
                qa_receipts=qa_receipts,
                review_receipt=review_receipt,
                pstack_receipts=pstack_receipts,
            )
            assessment_sha = assessment["subject"]["assessment_sha256"]
            key = self.publication_key(
                repository=repository,
                pr_number=pr_number,
                head_sha=head_sha,
                assessment_sha256=assessment_sha,
            )
            receipt = build_delivery_integrity_receipt(
                assessment,
                operation_id=f"v6:{repository}:{pr_number}:{head_sha}:delivery-integrity",
                attempt_id="attempt-1",
            )
            self._assessments[key] = assessment
            self._receipts[key] = dict(receipt)
            self._input_keys[fingerprint] = key
            if publish_fn is None:
                return {
                    "enabled": True,
                    "assessment": assessment,
                    "stage_receipt": dict(receipt),
                    "publication": None,
                    "replayed": False,
                    "published": False,
                    "duplicate_publications": 0,
                    "calls": 0,
                }

        existing_pub = self._publications.get(key)
        existing_receipt = self._receipts[key]
        if existing_pub is not None:
            if existing_pub.get("head_sha") != head_sha:
                raise ReviewInputError(
                    "cached publication head_sha does not match requested head_sha"
                )
            replay_info = replay_delivery_integrity_assessment(
                assessment,
                existing_receipt,
                expected_head_sha=head_sha,
                prior_publication=existing_pub,
            )
            return {
                "enabled": True,
                "assessment": assessment,
                "stage_receipt": dict(existing_receipt),
                "publication": dict(existing_pub),
                "replayed": True,
                "published": False,
                "duplicate_publications": replay_info["duplicate_publications"],
                "calls": replay_info["calls"],
            }

        if publish_fn is None:
            replay_info = replay_delivery_integrity_assessment(
                assessment,
                existing_receipt,
                expected_head_sha=head_sha,
            )
            return {
                "enabled": True,
                "assessment": assessment,
                "stage_receipt": dict(existing_receipt),
                "publication": None,
                "replayed": True,
                "published": False,
                "duplicate_publications": replay_info["duplicate_publications"],
                "calls": replay_info["calls"],
            }

        raw_pub = publish_fn(assessment)
        publication = {
            "repository": repository,
            "pr_number": pr_number,
            "head_sha": head_sha,
            "assessment_sha256": assessment["subject"]["assessment_sha256"],
            "review_id": raw_pub.get("review_id"),
            "check_run_id": raw_pub.get("check_run_id"),
        }
        self._publications[key] = dict(publication)

        return {
            "enabled": True,
            "assessment": assessment,
            "stage_receipt": dict(existing_receipt),
            "publication": publication,
            "replayed": False,
            "published": True,
            "duplicate_publications": 0,
            "calls": 0,
        }


def run_v6_delivery_integrity(
    *,
    repository: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    repo_path: Path | None = None,
    inventory: Mapping[str, Any] | None = None,
    contract: Mapping[str, Any] | None = None,
    claims: Sequence[Mapping[str, Any]] = (),
    ci_receipts: Sequence[Mapping[str, Any]] = (),
    qa_receipts: Sequence[Mapping[str, Any]] = (),
    review_receipt: Mapping[str, Any] | None = None,
    pstack_receipts: Sequence[Mapping[str, Any]] = (),
    coordinator: V6DeliveryIntegrityCoordinator | None = None,
    publish_fn: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
    include_working_tree: bool = False,
) -> dict[str, Any]:
    """Convenience entrypoint for the opt-in hosted v6 delivery-integrity seam."""
    active = (
        coordinator if coordinator is not None else V6DeliveryIntegrityCoordinator()
    )
    return active.assess_and_publish(
        repository=repository,
        pr_number=pr_number,
        base_sha=base_sha,
        head_sha=head_sha,
        repo_path=repo_path,
        inventory=inventory,
        contract=contract,
        claims=claims,
        ci_receipts=ci_receipts,
        qa_receipts=qa_receipts,
        review_receipt=review_receipt,
        pstack_receipts=pstack_receipts,
        publish_fn=publish_fn,
        include_working_tree=include_working_tree,
    )


_DI_SUMMARY_RE = re.compile(
    r"Delivery integrity:\s*(?P<verdict>supported|changes_requested|hold|unknown)\b[^\n]*?\("
    r"assessment_sha256=(?P<assessment_sha256>[0-9a-f]{64}),\s*"
    r"receipt=(?P<receipt_schema>[^,)\s]+),\s*"
    r"receipt_sha256=(?P<receipt_sha256>[0-9a-f]{64}),\s*"
    r"blocking=(?P<blocking>\d+),\s*"
    r"coverage_complete=(?P<coverage_complete>true|false),\s*"
    r"approval_eligible=(?P<approval_eligible>true|false)\)"
)


def extract_v6_delivery_integrity_summary(
    payloads: Sequence[Mapping[str, Any]] | None,
    *,
    expected_operation_id: str | None = None,
    expected_head_sha: str | None = None,
) -> dict[str, Any] | None:
    """Parse one bound, non-sensitive delivery-integrity summary from review payloads.

    Requires matching ``commit_id`` when ``expected_head_sha`` is provided and
    a matching ``<!-- reviewsensei:v6:effect op=<operation_id> ... -->`` trailer
    when ``expected_operation_id`` is provided. Fails closed (returns ``None``)
    if zero matches or multiple conflicting matches appear.
    """
    if not payloads:
        return None
    effect_marker = (
        f"<!-- reviewsensei:v6:effect op={expected_operation_id} "
        if expected_operation_id is not None
        else None
    )
    matched: list[dict[str, Any]] = []
    for payload in payloads:
        if not isinstance(payload, Mapping):
            continue
        if (
            expected_head_sha is not None
            and payload.get("commit_id") != expected_head_sha
        ):
            continue
        body = payload.get("body")
        if effect_marker is not None and (
            not isinstance(body, str) or effect_marker not in body
        ):
            continue
        if not isinstance(body, str) or "Delivery integrity:" not in body:
            continue
        body_matches = list(_DI_SUMMARY_RE.finditer(body))
        if len(body_matches) > 1:
            return None
        for match in body_matches:
            matched.append(
                {
                    "verdict": match.group("verdict"),
                    "approval_eligible": match.group("approval_eligible") == "true",
                    "coverage_complete": match.group("coverage_complete") == "true",
                    "assessment_sha256": match.group("assessment_sha256"),
                    "stage_receipt_schema": match.group("receipt_schema"),
                    "stage_receipt_output_digest": match.group("receipt_sha256"),
                    "blocking_findings": int(match.group("blocking")),
                }
            )
    if not matched:
        return None
    first = matched[0]
    if any(item != first for item in matched[1:]):
        return None
    return first


def _native_review_receipt_from_result(
    result: ReviewResult,
    *,
    inventory: Mapping[str, Any],
    operation_id: str,
) -> tuple[dict[str, Any], bool, int]:
    """Build a ``sensei.review/1.0`` receipt directly from the primary review."""
    raw_decision_pass = result.decision_pass
    decision_pass: Mapping[str, Any] | None = (
        raw_decision_pass if isinstance(raw_decision_pass, Mapping) else None
    )
    decision_pass_complete = raw_decision_pass is None or (
        decision_pass is not None and decision_pass.get("status") == "complete"
    )
    coverage_complete = (
        result.review_status == "complete"
        and not result.coverage_only_partial
        and (result.coverage is None or result.coverage.fully_reviewed)
        and decision_pass_complete
    )
    unresolved_blocking = sum(1 for c in result.comments if c.blocks_approval)
    result_digest = hashlib.sha256(
        json.dumps(
            {
                "review_status": result.review_status,
                "coverage_complete": coverage_complete,
                "summary": result.summary,
                "comments": [
                    {
                        "path": c.path,
                        "line": c.line,
                        "blocking": c.blocks_approval,
                        "severity": c.severity,
                        "category": c.category,
                        "body": c.body,
                    }
                    for c in result.comments
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    verdict = (
        "approved"
        if coverage_complete and unresolved_blocking == 0
        else ("changes_requested" if unresolved_blocking > 0 else "hold")
    )
    verification_status = (
        "incomplete"
        if not coverage_complete
        else ("failed" if unresolved_blocking > 0 else "verified")
    )
    decisions_sha256 = (
        hashlib.sha256(
            json.dumps(
                decision_pass,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
        if decision_pass is not None
        else None
    )
    receipt: dict[str, Any] = {
        "schema": "sensei.review/1.0",
        "review_id": operation_id,
        "check_run_id": None,
        "candidate": {
            "base_sha": inventory["base_sha"],
            "merge_base_sha": inventory["merge_base_sha"],
            "head_sha": inventory["head_sha"],
            "diff_sha256": inventory["diff_sha256"],
        },
        "result_sha256": result_digest,
        "coverage_complete": coverage_complete,
        "verification": {
            "status": verification_status,
            "decisions_sha256": decisions_sha256,
            "unresolved_blocking": unresolved_blocking,
        },
        "verdict": verdict,
    }
    return receipt, coverage_complete, unresolved_blocking


def apply_v6_delivery_integrity_to_review(
    result: ReviewResult,
    *,
    repository: str,
    base_sha: str,
    head_sha: str,
    repo_path: Path,
    contract: Mapping[str, Any],
    operation_id: str,
    claims: Sequence[Mapping[str, Any]] = (),
    ci_receipts: Sequence[Mapping[str, Any]] = (),
    qa_receipts: Sequence[Mapping[str, Any]] = (),
    pstack_receipts: Sequence[Mapping[str, Any]] = (),
    include_working_tree: bool = False,
) -> tuple[ReviewResult, dict[str, Any]]:
    """Evaluate delivery integrity inside the hosted v6 fresh-review pipeline.

    Runs before ``UnresolvedResultRecord`` persistence and native review
    publication so the existing v6 lease fence and ledger receipts provide
    durable idempotent replay with zero second journal.
    """
    inventory = build_git_diff_tree_inventory(
        repo_path,
        base_sha=base_sha,
        head_sha=head_sha,
        include_working_tree=include_working_tree,
    )
    if contract.get("subject", {}).get("repository") != repository:
        raise ReviewInputError(
            f"v6 repository {repository!r} does not match contract repository",
            diagnostic="v6_delivery_integrity_subject_mismatch",
        )
    review_receipt, coverage_complete, _ = _native_review_receipt_from_result(
        result,
        inventory=inventory,
        operation_id=operation_id,
    )
    assessment = assess_delivery_integrity(
        contract=contract,
        inventory=inventory,
        claims=claims,
        ci_receipts=ci_receipts,
        qa_receipts=qa_receipts,
        review_receipt=review_receipt,
        pstack_receipts=pstack_receipts,
    )
    stage_receipt = build_delivery_integrity_receipt(
        assessment,
        operation_id=operation_id,
        attempt_id="attempt-1",
    )

    approval_eligible = bool(
        coverage_complete
        and review_receipt["verdict"] == "approved"
        and assessment["verdict"] == "supported"
        and assessment["approval_eligible"] is True
    )
    assessment_sha = assessment["subject"]["assessment_sha256"]
    receipt_digest = stage_receipt["output_digest"]
    verdict = assessment["verdict"]
    if not coverage_complete and verdict == "supported":
        verdict = "hold"

    blocking_items = [f for f in assessment["findings"] if f["blocking"]]
    blocking_count = len(blocking_items)
    summary_record: dict[str, Any] = {
        "verdict": verdict,
        "approval_eligible": approval_eligible,
        "coverage_complete": coverage_complete,
        "assessment_sha256": assessment_sha,
        "stage_receipt_schema": stage_receipt["schema"],
        "stage_receipt_output_digest": receipt_digest,
        "blocking_findings": blocking_count,
    }
    metadata_tail = (
        f"(assessment_sha256={assessment_sha}, "
        f"receipt={stage_receipt['schema']}, "
        f"receipt_sha256={receipt_digest}, "
        f"blocking={blocking_count}, "
        f"coverage_complete={str(coverage_complete).lower()}, "
        f"approval_eligible={str(approval_eligible).lower()})."
    )

    changed_paths = [
        candidate
        for entry in inventory["entries"]
        for candidate in (entry.get("new_path") or entry.get("old_path"),)
        if isinstance(candidate, str) and candidate
    ]

    if approval_eligible:
        note = f"Delivery integrity: supported {metadata_tail}"
        updated_summary = f"{result.summary}\n\n{note}" if result.summary else note
        return replace(result, summary=updated_summary), summary_record

    if blocking_items and not changed_paths:
        raise ReviewInputError(
            "delivery integrity assessment has no changed path to anchor blocking finding",
            diagnostic="v6_delivery_integrity_no_anchor_path",
        )
    fallback_path = changed_paths[0] if changed_paths else ""
    new_comments = list(result.comments)
    for item in blocking_items:
        raw_path = item.get("path")
        anchor_path = (
            raw_path
            if isinstance(raw_path, str) and raw_path in changed_paths
            else fallback_path
        )
        new_comments.append(
            ReviewComment(
                path=anchor_path,
                line=None,
                body=(
                    f"Delivery integrity [{item['classification']}] "
                    f"({item['category']}): {item['summary']}"
                ),
                blocking=True,
                severity="high",
                category="delivery_integrity",
                side="FILE",
                effective_blocking=True,
            )
        )
    if not blocking_items and not coverage_complete:
        note = (
            f"Delivery integrity: hold — primary review coverage is incomplete "
            f"{metadata_tail}"
        )
    else:
        note = (
            f"Delivery integrity: {verdict} — {blocking_count} blocking finding(s) "
            f"{metadata_tail}"
        )
    updated_summary = f"{result.summary}\n\n{note}" if result.summary else note
    return (
        replace(result, summary=updated_summary, comments=tuple(new_comments)),
        summary_record,
    )
