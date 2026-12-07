"""One read-only, command-safe summary of an exception verdict on a pinned head."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.decision_provider import digest
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.human_file_review import display_path
from review_sensei.models import ReviewComment, ReviewResult

from .v6_finding_history import PriorFinding

# All instructions are product text. Never interpolate provider prose as a
# stop reason, a command, an RS identifier, or a link to a thread.
_ACTIONS = {
    "confirmed_defect": (
        "A defect was confirmed.",
        "Fix the cited defect and push the fix for review.",
    ),
    "incomplete_evidence": (
        "The available evidence does not establish the claim.",
        "Inspect the cited path on this commit; fix a real defect, or record the counterexample in the finding's disposition.",
    ),
    "unverified_claim_scope": (
        "The full scope of the claim was not verified.",
        "Trace all relevant callers or control-flow paths on this commit and record which one proves or contradicts the claim.",
    ),
    "no_new_evidence": (
        "The bounded lookup found no materially new evidence.",
        "Identify the missing caller, test, or execution path; reference it in the finding's disposition.",
    ),
    "duplicate_ambiguity": (
        "More than one prior finding could match.",
        "Identify the matching open finding by ID, or treat this finding as distinct and address it.",
    ),
    "policy_judgment": (
        "A policy decision remains.",
        "Record the intended behavior and its rationale for this finding; change the code if it does not meet that policy.",
    ),
    "budget_exhausted": (
        "The review budget was exhausted.",
        "Inspect the cited finding on this head and record a supported disposition; do not assume another run will resolve it.",
    ),
    "deadline_exceeded": (
        "The review deadline expired.",
        "Inspect the cited finding on this head and record a supported disposition.",
    ),
    "ambiguous_dispatch": (
        "The provider dispatch has no confirmed outcome.",
        "Reconcile the existing dispatch record or assess the finding manually; do not dispatch it again on this head.",
    ),
    "unprocessed": (
        "No completed decision is recorded.",
        "Inspect the original finding and record an evidence-backed disposition.",
    ),
    "linked_open": (
        "The matching prior finding is still open.",
        "Address the existing open finding; linking a duplicate does not close it.",
    ),
    "carried": (
        "A prior finding still has no verified resolution on this head.",
        "Recheck the original obligation on this commit and fix it or record the evidence that resolves it.",
    ),
}
_HEADING = "### Maintainer action needed"


@dataclass(frozen=True)
class ExceptionSummary:
    fixes: int
    decisions: int
    optional: int
    cleared: int
    lines: tuple[str, ...]
    # Current-head decisions, never a native approval or a CI result.
    needs_action: bool


def _target(comment: ReviewComment, ids: Mapping[str, str]) -> str:
    rs_id = ids.get(finding_instance_fingerprint(comment))
    if isinstance(rs_id, str) and re.fullmatch(r"RS-[0-9A-F]{6,64}", rs_id):
        return f"`{rs_id}`"
    return display_path(comment.path)


def _display_scope(names: Sequence[str]) -> str:
    """Preserve a precise scope without allowing a long path list to hide the next action."""
    ordered = sorted(set(names))
    labels = [display_path(name) for name in ordered]
    if sum(len(label.encode("utf-8")) + 2 for label in labels) <= 2048:
        return ", ".join(labels)
    return f"{len(ordered)} inventory entries (sorted scope SHA-256 `{digest(ordered)}`; see the saved inventory)"


def _bound_candidates(
    result: ReviewResult, head_sha: str | None
) -> tuple[Sequence[Mapping[str, object]], bool | None]:
    # ReviewResult validates the closed receipt schema. Also establish the exact
    # head and original inventory (including positional identities) before using
    # any assessment in the public explanation; sequence order alone is not proof.
    receipt = result.decision_pass
    if (
        not isinstance(receipt, Mapping)
        or receipt.get("schema_version") != "2.0"
        or not isinstance(head_sha, str)
        or not re.fullmatch(r"[0-9a-f]{40}", head_sha)
        or receipt.get("head_sha") != head_sha
        or receipt.get("inventory_sha256")
        != digest([c.to_dict() for c in result.comments])
    ):
        return (), None
    rows = receipt.get("candidates")
    if not isinstance(rows, (tuple, list)) or len(rows) != len(result.comments):
        return (), None
    for i, (row, comment) in enumerate(zip(rows, result.comments, strict=True)):
        if (
            not isinstance(row, Mapping)
            or row.get("candidate_id") != f"c{i:04d}"
            or row.get("claim_digest") != finding_instance_fingerprint(comment)
            or row.get("fingerprint")
            != finding_lifecycle_for_comment(comment).fingerprint
        ):
            return (), None
    primary = receipt.get("primary_complete")
    return rows, primary if type(primary) is bool else None


def exception_summary(
    result: ReviewResult,
    carried: Sequence[PriorFinding],
    inventory: Sequence[Mapping[str, Any]],
    *,
    head_sha: str | None,
    finding_ids: Mapping[str, str],
) -> ExceptionSummary:
    """Render enforce-mode *reporting*, not the authorization for an approval."""
    from review_sensei.review_decision_exception import verified_fresh_settlement

    rows, primary_complete = _bound_candidates(result, head_sha)
    carried_instances = {
        f.instance
        for f in carried
        if f.blocks_approval or f.needs_human or f.effective_blocking is None
    }
    groups: dict[str, list[str]] = {}
    cleared: list[str] = []
    optional_pending: list[str] = []
    fixes = decisions = optional = 0
    for index, comment in enumerate(result.comments):
        label = _target(comment, finding_ids)
        row = rows[index] if rows else {}
        settlement = row.get("settlement")
        reason = row.get("reason")
        if (
            settlement == "disproven_verified"
            and primary_complete is True
            and head_sha is not None
            and comment.effective_blocking is True
            and comment.needs_human is False
            and finding_instance_fingerprint(comment) not in carried_instances
            and verified_fresh_settlement(row, comment, head_sha=head_sha)
        ):
            cleared.append(label)
            continue
        if (
            comment.effective_blocking is False
            and comment.needs_human is False
            and comment.blocking is not None
            and row.get("optional_by_policy") is True
        ):
            optional += 1
            if reason != "optional_supported":
                optional_pending.append(label)
            continue
        if settlement == "supported_blocker":
            key = "confirmed_defect"
            fixes += 1
        elif settlement == "same_as_open":
            key = "linked_open"
            decisions += 1
        else:
            key = (
                reason
                if isinstance(reason, str) and reason in _ACTIONS
                else "incomplete_evidence"
            )
            decisions += 1
        groups.setdefault(key, []).append(label)
    for finding in carried:
        if (
            finding.blocks_approval
            or finding.needs_human
            or finding.effective_blocking is None
        ):
            groups.setdefault("carried", []).append(
                _target(finding.comment, finding_ids)
            )

    scope = sorted(
        {
            entry["path"]
            for entry in inventory
            if isinstance(entry.get("path"), str)
            and entry.get("disposition") in {"partial_text", "binary", "unsupported"}
        }
    )
    actions = []
    for reason, labels in groups.items():
        why, action = _ACTIONS[reason]
        actions.append(f"- {', '.join(dict.fromkeys(labels))}: {why} {action}")
    if scope:
        actions.append(
            "- **Unreviewed changes:** "
            + _display_scope(scope)
            + ". Inspect the uncovered changes on this commit and record the result."
        )
    elif primary_complete is False or (
        primary_complete is None and result.review_status != "complete"
    ):
        paths = sorted(
            {row["path"] for row in inventory if isinstance(row.get("path"), str)}
        )
        area = _display_scope(paths) or "the PR diff on this commit"
        actions.append(
            f"- **Unverified primary coverage:** {area}. Check the saved batch inventory against the diff "
            "and review any uncovered hunks. No eligible continuation is established by this published result."
        )
    if result.review_verdict and (
        result.review_verdict.unselected_blocking_defect
        or result.review_verdict.unselected_human_decision
    ):
        actions.append(
            "- **Outside the displayed findings:** the original discovery recorded a blocking obligation outside its "
            "selection. Examine the full discovery inventory before settling it."
        )
    notes = []
    if cleared:
        notes.append(
            "**Not blocking (verified contradiction):** "
            + ", ".join(cleared)
            + ". The original findings and pinned witness references remain in the review record."
        )
    if optional_pending:
        notes.append(
            "**Optional, not verified:** "
            + ", ".join(optional_pending)
            + ". No maintainer action requested for these findings."
        )
    if actions:
        notes.append(_HEADING + "\n\n" + "\n".join(actions))
    return ExceptionSummary(
        fixes, decisions, optional, len(cleared), tuple(notes), bool(actions)
    )


def render_coverage_escalation(
    *, scope: Sequence[str], diagnostic: str, eligible_remaining: Sequence[str]
) -> str:
    """Describe a primary stop. The caller obtains eligibility from retained ledger inspection."""
    from .v6_recovery_ledger import PARTIAL_BATCH_REASONS

    labels = _display_scope(scope)
    code = diagnostic.removeprefix("v6_batch_partial:")
    why = PARTIAL_BATCH_REASONS.get(code)
    if not why:
        why = {
            "review_provider_call_budget_exhausted": "The review call budget was exhausted.",
            "deadline_exceeded": "The review deadline expired.",
            "v6_batch_unverified:invalid_provider_output": "The provider response did not pass validation.",
        }.get(diagnostic, "Primary coverage was not verified.")
    if eligible_remaining and set(scope).issubset(eligible_remaining):
        action = "Ask a maintainer to run `@reviewsensei review remaining` on this same commit."
    else:
        action = "Review the uncovered changes on this commit and record the result; an eligible continuation has not been established."
    return f"{_HEADING}\n\n- **Unreviewed scope:** {labels}. {why} {action}"
