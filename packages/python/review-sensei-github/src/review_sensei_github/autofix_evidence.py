"""Current PR evidence for a read-only autofix request.

Only GitHub responses from the pinned origin reach this module. The host
also pins the App, native review and approved behavior independently.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from review_sensei.autofix.admission import RepairScope, finding_prefix, refuse
from review_sensei.autofix.contract import digest
from review_sensei.errors import ReviewInputError

from .v6_finding_markers import finding_instance_from_body
from .v6_finding_targets import FindingTargets
from .v6_maintainer_commands import (
    _collect_ledger_snapshot,
    _extract_verified_records,
    load_v6_maintainer_state,
)
from .v6_post_delivery import (
    V6ReviewBinding,
    _completed_finding_review,
    _owned_native_review,
    _proved_unsubmitted,
    _receipted_review_proof,
)
from .v6_recovery_ledger import (
    CompletionReceiptRecord,
    DurableHoldRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    parse_v6_slot_key,
    verify_app_authored_record,
)

Row = Mapping[str, Any]


@dataclass(frozen=True)
class ReviewApp:
    app_id: int
    bot_id: int
    login: str

    def validate(self) -> None:
        if (
            type(self.app_id) is not int
            or self.app_id < 1
            or type(self.bot_id) is not int
            or self.bot_id < 1
            or not re.fullmatch(r"[A-Za-z0-9-]+\[bot\]", self.login)
        ):
            refuse("invalid_app_identity")

    def owns(self, row: Row) -> bool:
        return _owned_native_review(row, self.app_id, self.login, self.bot_id)

    def expected(self) -> dict[str, Any]:
        return dict(
            expected_app_id=self.app_id,
            expected_bot_user_id=self.bot_id,
            expected_bot_login=self.login,
        )


@dataclass(frozen=True)
class FindingProof:
    digest: str
    inline_id: int | None


def _settled_writes(
    records: Sequence[V6LedgerRecord], scope: RepairScope, app: ReviewApp
) -> None:
    """Match one receipt or proven abort to one PR write on its original head."""
    intents: dict[tuple[str, int], WriteIntentRecord] = {}
    receipts: dict[tuple[str, int], str] = {}
    owners: dict[int, OwnerMarkerRecord] = {}
    proofs: dict[str, list[NonSubmissionProofRecord]] = {}
    legacy: dict[tuple[str, str], set[str]] = {}
    for record in records:
        if isinstance(record, WriteIntentRecord):
            key = record.operation_id, record.writer_epoch
            if key in intents:
                refuse("uncertain_review_effect")
            intents[key] = record
        elif isinstance(record, CompletionReceiptRecord):
            key = record.operation_id, record.writer_epoch
            if key in receipts:
                refuse("uncertain_review_effect")
            receipts[key] = record.payload_sha256
        elif isinstance(record, NonSubmissionProofRecord):
            proofs.setdefault(record.operation_id, []).append(record)
        elif isinstance(record, OwnerMarkerRecord):
            host, app_id, _, repo_id, pr = parse_v6_slot_key(record.slot_key)
            if record.generation in owners or (host, app_id, repo_id, pr) != (
                "github.com",
                app.app_id,
                scope.repository_id,
                scope.pull_request,
            ):
                refuse("uncertain_review_effect")
            owners[record.generation] = record
        elif isinstance(record, UnresolvedResultRecord):
            if canonical_sha256(record.findings_payload) == record.payload_sha256:
                legacy.setdefault(
                    (record.operation_id, record.payload_sha256), set()
                ).add(record.pr_head_sha)

    # v6 receipts do not carry a head. Never use a shortened operation ID
    # as head evidence or let a receipt resolve several candidate intents.
    if receipts.keys() - intents.keys():
        refuse("uncertain_review_effect")
    for key, intent in intents.items():
        if not intent.operation_id.startswith(
            f"v6:{scope.repository_id}:{scope.pull_request}:"
        ):
            refuse("uncertain_review_effect")
        if intent.generation is None:
            heads = legacy.get((intent.operation_id, intent.payload_sha256))
            if heads != {intent.pr_head_sha}:
                refuse("uncertain_review_effect")
        else:
            owner = owners.get(intent.generation)
            if (
                owner is None
                or owner.lease_epoch != intent.writer_epoch
                or owner.pr_head_sha != intent.pr_head_sha
            ):
                refuse("uncertain_review_effect")
            # Checks and detail comments have their own operations under
            # the review's lease. The proof still names this exact operation.
            if _proved_unsubmitted(
                proofs.get(intent.operation_id, ()), intent, owner.slot_key
            ):
                if key in receipts:
                    refuse("uncertain_review_effect")
                continue
        if receipts.get(key) != intent.payload_sha256:
            refuse("uncertain_review_effect")


def _guard_writer(
    records: Sequence[V6LedgerRecord], scope: RepairScope, app: ReviewApp, now: int
) -> None:
    _settled_writes(records, scope, app)
    for record in records:
        if getattr(record, "pr_head_sha", None) != scope.head_sha:
            continue
        if (
            isinstance(record, DurableHoldRecord)
            and record.resolved_by_record_id is None
        ):
            refuse("review_held")
        if isinstance(record, OwnerMarkerRecord):
            expiry = datetime.fromisoformat(record.expires_at)
            if expiry.tzinfo is None or expiry.timestamp() > now:
                refuse("review_active")


def _native_comments(
    scope: RepairScope,
    app: ReviewApp,
    inline: Sequence[Row],
    review: Row,
    intent: WriteIntentRecord,
) -> int | None:
    projected = []
    matched: list[int] = []
    for row in inline:
        if (
            not app.owns(row)
            or row.get("pull_request_review_id") != scope.review_id
            or row.get("original_commit_id") != scope.head_sha
            or row.get("in_reply_to_id") is not None
            or type(row.get("id")) is not int
        ):
            refuse("inline_unverified")
        item = {k: row.get(k) for k in ("path", "line", "side", "body")}
        projected.append(item)
        if finding_instance_from_body(item["body"]) == scope.finding_id:
            if item["path"] != scope.path or row.get("commit_id") != scope.head_sha:
                refuse("inline_stale")
            matched.append(row["id"])
    actual = {
        "commit_id": scope.head_sha,
        "event": intent.review_event or "COMMENT",
        "body": review["body"],
        "comments": projected,
    }
    if canonical_sha256(actual) != intent.target_digest or len(matched) > 1:
        refuse("native_review_changed")
    return matched[0] if matched else None


def require_instance(
    label: str, targets: FindingTargets, current: set[str], disposed: Sequence[str]
) -> str:
    prefix = finding_prefix(label)
    # Never use a lifecycle digest to select a finding, even if only one
    # instance in the latest result happens to share that digest.
    matches = targets.matching_prefix(prefix, displayed=True)
    if len(matches) > 1:
        refuse("ambiguous_finding")
    if not matches:
        refuse("finding_missing")
    selected = next(iter(matches))
    if not selected.startswith(prefix) or selected not in current:
        refuse("finding_superseded")
    if any(selected in targets.by_digest.get(fp, set()) for fp in disposed):
        refuse("finding_disposed")
    return selected


def prove_finding(
    *,
    scope: RepairScope,
    app: ReviewApp,
    label: str,
    base: str,
    merge_base: str,
    comments: Sequence[Row],
    reviews: Sequence[Row],
    inline: Sequence[Row],
    now: int,
) -> FindingProof:
    app.validate()
    owned = [r for r in reviews if app.owns(r)]
    if not owned or (
        owned[-1].get("id") != scope.review_id
        or owned[-1].get("commit_id") != scope.head_sha
        or owned[-1].get("state") not in {"COMMENTED", "CHANGES_REQUESTED"}
        or sum(r.get("id") == scope.review_id for r in reviews) != 1
    ):
        refuse("review_stale_or_unverified")
    review = owned[-1]
    owner, name = scope.repository.split("/")
    expected = app.expected()
    try:
        # The ordinary status display can skip unreadable legacy markers.
        # A repair must not ignore a missing disposition or a newer result.
        for comment in comments:
            body = comment.get("body")
            if (
                isinstance(body, str)
                and "<!-- reviewsensei:v6:" in body
                and app.owns(comment)
            ):
                if not verify_app_authored_record(comment, **expected):
                    refuse("ledger_unverified")
                extract_v6_record_markers(body, strict=True)
        entries = _extract_verified_records(comments, **expected)
        records = [r for _, _, r in entries]
        _guard_writer(records, scope, app, now)
        state = load_v6_maintainer_state(comments, head_sha=scope.head_sha, **expected)
        if state.paused:
            refuse("review_paused")
        snapshot = _collect_ledger_snapshot(
            entries,
            head_sha=scope.head_sha,
            owner=owner,
            repo=name,
            pull_request=scope.pull_request,
            reviews=reviews,
            **expected,
        )
        proof = _receipted_review_proof(
            repository=scope.repository,
            repository_id=scope.repository_id,
            pull_request=scope.pull_request,
            review=review,
            records=records,
            comments=comments,
            **expected,
        )
        if (
            not proof.classified
            or proof.review_status != "complete"
            or not snapshot.has_complete_review
            or not snapshot.unresolved_records
            or snapshot.excluded_manifests
            or snapshot.excluded_plan_manifests
            or snapshot.rename_lookup_failed
            or snapshot.unverified_current_batch_scope
            or snapshot.checkpoint_decision_incomplete
            or (
                snapshot.latest_decision_pass is not None
                and snapshot.latest_decision_pass.get("status") == "incomplete"
            )
        ):
            refuse("review_incomplete")
        record = snapshot.unresolved_records[-1]
        plan = snapshot.batch_plans[0] if snapshot.batch_plans else None
        if (
            record.operation_id != proof.operation_id
            or not record.operation_id.startswith(
                f"v6:{scope.repository_id}:{scope.pull_request}:"
            )
            or record.payload_sha256 != scope.result_sha256
            or (
                plan
                and (
                    plan.operation_id != record.operation_id
                    or plan.merge_base_sha != merge_base
                )
            )
        ):
            refuse("result_superseded")
        V6ReviewBinding(
            base, scope.review_policy_sha256, scope.review_configuration_sha256
        ).verify(record, plan)
        tags = record.required_evidence_digests
        if [tag for tag in tags if tag.startswith("v6:merge_base_sha:")] != [
            "v6:merge_base_sha:" + merge_base
        ] or len(
            [tag for tag in tags if re.fullmatch("diff:sha256:[a-f0-9]{64}", tag)]
        ) != 1:
            refuse("review_diff_unverified")
        current = {f.target.instance for f in snapshot.findings_on_head}
        selected = require_instance(
            label,
            FindingTargets(snapshot.target_history),
            current,
            tuple(state.disposed_fingerprints_for_head(scope.head_sha)),
        )
        if (
            selected != scope.finding_id
            or selected not in proof.targets.instances
            or selected in proof.carried_instances
        ):
            refuse("finding_unverified")
        finding = next(
            f for f in snapshot.findings_on_head if f.target.instance == selected
        )
        if finding.needs_human or finding.side == "LEFT":
            refuse("finding_needs_assessment")
        if finding.path != scope.path:
            refuse("needs_planning_confirm_additional_path")
        completed = _completed_finding_review(
            records,
            record,
            f"/repos/{scope.repository}/pulls/{scope.pull_request}/reviews",
        )
        if not completed or completed[0] != scope.review_id:
            refuse("missing_review_receipt")
        intent = completed[1]
        native_id = _native_comments(scope, app, inline, review, intent)
        evidence = digest(
            {
                "app_id": app.app_id,
                "bot_id": app.bot_id,
                "operation": record.operation_id,
                "result": record.payload_sha256,
                "tags": sorted(tags),
                "target": intent.target_digest,
                "finding": selected,
                "inline_id": native_id,
            }
        )
        return FindingProof(evidence, native_id)
    except ReviewInputError as exc:
        if (exc.diagnostic or "").startswith("autofix_"):
            raise
        refuse("ledger_unverified")
    except (TypeError, ValueError, KeyError, IndexError, OverflowError):
        refuse("ledger_unverified")
