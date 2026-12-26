"""Observe a settled v6 review on GitHub. The observer has no App writer."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from review_sensei.errors import ReviewInputError, ReviewSenseiError

from .v6_coordinator_client import V6CoordinatorClient
from .v6_credential_matrix import CredentialKind
from .v6_maintainer_commands import (
    collect_workspace_snapshot,
    read_maintainer_surface,
)
from .v6_native_check import NativeCheck
from .v6_pagination import PaginatedRecord
from .v6_post_delivery import (
    _DEFAULT_APP_SLUG,
    _current_native_verdict,
    _proved_unsubmitted,
    _ReviewEvidence,
)
from .v6_recovery_engine import _match_native_effects_for_intent, _native_review_writer
from .v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchPlanManifestRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    ResultManifestRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    WriteIntentRecord,
    format_v6_record_comment,
    format_v6_record_marker,
    parse_v6_slot_key,
    validate_owner_lineage,
)
from .v6_transport import DualCredentialGitHubClient
from .v6_workspace_projection import (
    CheckReadback,
    NativeApprovalReadback,
    reconstruct_v6_workspace_from_pr_evidence,
)

if TYPE_CHECKING:
    from .v6_pilot_runner import V6PilotRunConfig, V6PilotRunOutcome


def _receipt(
    records: Sequence[V6LedgerRecord], operation: str, head: str, kind: str, path: str
) -> tuple[WriteIntentRecord, CompletionReceiptRecord] | None:
    scoped = [r for r in records if r.operation_id == operation]
    intents = [
        r
        for r in scoped
        if isinstance(r, WriteIntentRecord) and not _proved_unsubmitted(records, r)
    ]
    receipts = [r for r in scoped if isinstance(r, CompletionReceiptRecord)]
    if (
        len(intents) != 1
        or len(receipts) != 1
        or any(
            isinstance(r, DurableHoldRecord) and r.resolved_by_record_id is None
            for r in scoped
        )
    ):
        return None
    intent, receipt = intents[0], receipts[0]
    # Delivery uses a generation-qualified intent on takeover. The receipt
    # always names the original effect writer, even after a lost response.
    epoch = intent.writer_epoch
    if (
        intent.record_id
        not in {
            f"intent:{operation}:{epoch}",
            f"intent:{operation}:g{intent.generation or 0}:{epoch}",
        }
        or receipt.record_id != f"receipt:{operation}:{epoch}"
        or intent.pr_head_sha != head
        or intent.effect_kind != kind
        or intent.target_location != path
        or receipt.writer_epoch != intent.writer_epoch
        or receipt.payload_sha256 != intent.payload_sha256
        or type(receipt.github_effect_id) is not int
    ):
        return None
    return intent, receipt


def _review_id(evidence: _ReviewEvidence, operation: str, kind: str) -> int | None:
    path = f"/repos/{evidence.repository}/pulls/{evidence.pull_request}/reviews"
    pair = _receipt(evidence.ledger, operation, evidence.head_sha, kind, path)
    if pair is None:
        return None
    intent, receipt = pair
    # REST reviews can omit App metadata. Bind their immutable Bot ID to
    # the exact authenticated intent comment, as native takeover does.
    writers = set()
    bodies = (format_v6_record_marker(intent), format_v6_record_comment(intent))
    for comment in evidence.comments:
        if comment.get("body") not in bodies:
            continue
        # The canonical reader checks the complete serialized intent (including
        # head, epoch and generation) and verifies the App and bot on that row.
        writer = _native_review_writer(
            intent,
            comment,
            expected_app_id=evidence.app_id,
            expected_bot_login=evidence.app_slug,
            expected_bot_user_id=evidence.bot_user_id,
        )
        if writer is not None:
            writers.add(writer)
    if len(writers) != 1:
        return None
    (writer,) = writers
    matches, conflict = _match_native_effects_for_intent(
        intent,
        expected_app_id=evidence.app_id,
        expected_bot_login=evidence.app_slug,
        expected_bot_user_id=evidence.bot_user_id,
        review_writer=writer,
        reviews=[
            PaginatedRecord.from_payload(r["id"], r) for r in evidence.reviews or ()
        ],
        issue_comments=(),
        review_comments=(),
        check_runs=(),
        review_threads=(),
    )
    if conflict or matches != (receipt.github_effect_id,):
        return None
    return int(receipt.github_effect_id)


def _check_readback(check: NativeCheck) -> tuple[int | None, str | None, CheckReadback]:
    """Separate lookup failures, unmatched identities and observed check results."""
    pair = _receipt(check.ledger(), check.op, check.head, "check_run", check.path)
    if not pair or pair[0].payload_sha256 != check.digest:
        return None, None, CheckReadback.UNBOUND
    try:
        row = check.scan()
    except (ReviewSenseiError, OSError):
        return None, None, CheckReadback.INCONCLUSIVE
    if row is None:
        return None, None, CheckReadback.ABSENT
    if row.get("id") != pair[1].github_effect_id:
        return None, None, CheckReadback.MISMATCHED
    conclusion = row.get("conclusion")
    if row.get("status") != "completed" or not isinstance(conclusion, str):
        conclusion = None
    return row["id"], conclusion, CheckReadback.MATCHED


def rebuild_after_v6_review(
    root: str | Path,
    *,
    config: V6PilotRunConfig,
    outcome: V6PilotRunOutcome,
    client: DualCredentialGitHubClient,
    coordinator: V6CoordinatorClient,
) -> dict[str, Any]:
    """Read the authenticated ledger, current native reviews and PR-scoped check.

    Keep partial or unavailable observations out of the affirmative verdict.
    Failed PR reads leave the prior snapshot available to offline-status.
    An inconclusive check scan holds the new observation separately from delivery.
    """
    repo = f"{config.owner}/{config.repo}"
    pr = config.pull_request
    head, operation = config.head_sha, config.operation_id
    slot = outcome.slot_key
    if not slot:
        raise ReviewInputError("workspace readback requires the native PR slot")
    host, app_id, _, repo_id, slot_pr = parse_v6_slot_key(slot)
    if (host, repo_id, slot_pr) != (config.host, config.repository_id, pr) or (
        config.expected_app_id is not None and config.expected_app_id != app_id
    ):
        raise ReviewInputError("workspace readback slot mismatch")

    def subject() -> tuple[str, str, bool]:
        response = client.execute(
            "pr_metadata",
            method="GET",
            path=f"/repos/{repo}/pulls/{pr}",
            event=config.event,
            visibility=config.visibility,
            granted_scopes=config.granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
        )
        body = response.body if isinstance(response.body, Mapping) else {}
        base, current = body.get("base"), body.get("head")
        if (
            response.status != 200
            or body.get("number", pr) != pr
            or not isinstance(base, Mapping)
            or not isinstance(current, Mapping)
            or not isinstance(base.get("repo"), Mapping)
            or base["repo"].get("id") != repo_id
            or not isinstance(base.get("sha"), str)
            or not isinstance(current.get("sha"), str)
            or not base["sha"]
            or not current["sha"]
        ):
            raise ReviewInputError("workspace PR metadata unavailable")
        return (
            current["sha"],
            base["sha"],
            body.get("state") == "open" and not body.get("draft"),
        )

    def collection(endpoint: str, path: str) -> list[Mapping[str, Any]]:
        return read_maintainer_surface(
            client,
            endpoint_id=endpoint,
            path=f"/repos/{repo}/{path}?per_page=100",
            event=config.event,
            visibility=config.visibility,
            granted_scopes=config.granted_scopes,
            now_epoch=None,
        )

    before = coordinator.status(pull_request=pr, slot_key=slot)
    start = subject()
    evidence = _ReviewEvidence(
        repository=repo,
        repository_id=repo_id,
        pull_request=pr,
        head_sha=head,
        app_id=app_id,
        app_slug=config.expected_bot_login or _DEFAULT_APP_SLUG,
        expected_bot_login=config.expected_bot_login,
        configured_bot_id=config.expected_bot_user_id,
        fetch_comments=lambda: collection("pr_issue_comments", f"issues/{pr}/comments"),
        fetch_reviews=lambda: collection("pr_reviews", f"pulls/{pr}/reviews"),
    )
    owners = validate_owner_lineage(
        evidence.comments,
        slot_key=slot,
        repository_id=repo_id,
        pull_request=pr,
        app_login=evidence.app_slug,
        mac_verifier=config.mac_verifier,
    )
    records = evidence.ledger
    scoped = [r for r in records if r.operation_id == operation]
    snapshot = collect_workspace_snapshot(
        records, repository=repo, pull_request=pr, operation_id=operation, head_sha=head
    )
    results = snapshot.unresolved_records
    plan = next(iter(snapshot.batch_plans), None)
    dispatched = {
        (r.plan_sha256, r.batch_id, r.attempt)
        for r in scoped
        if isinstance(r, BatchDispatchRecord)
    }
    # Even an intact final envelope cannot attest to a missing checkpoint.
    # A confirmed delivery is still useful if review coverage is unavailable.
    coverage = (
        plan is not None
        and snapshot.has_complete_review
        and all(b["batch_id"] in snapshot.completed_batch_ids for b in plan.batches)
        and all(
            (b.plan_sha256, b.batch_id, b.attempt) in dispatched
            for b in snapshot.batch_outputs
        )
    )
    missing: list[str] = []
    if not any(
        o.operation_id == operation and o.pr_head_sha == head and o in records
        for o in owners
    ):
        missing.append("operation owner")
    if (
        snapshot.excluded_manifests
        or len(results) != 1
        or results[0].pr_head_sha != head
    ):
        missing.append("complete operation result")
    if (
        plan is None
        or snapshot.excluded_plan_manifests
        or (config.policy_digest and plan.policy_digest != config.policy_digest)
    ):
        missing.append("current batch plan")
    effect_id = _review_id(evidence, operation, "pr_review_publish")
    if effect_id is None or effect_id != outcome.to_dict().get("github_effect_id"):
        missing.append("original native review")
    approval_id = _review_id(
        evidence, f"v6:{repo_id}:{pr}:{head}:approval", "pr_approval_publish"
    )
    if not _current_native_verdict(
        evidence.reviews,
        approval_id,
        "APPROVED",
        head,
        app_id,
        evidence.app_slug,
        evidence.bot_user_id,
    ):
        approval_id = None
    check_id, conclusion, check_readback = _check_readback(
        NativeCheck(
            client=client,
            repository=repo,
            repository_id=repo_id,
            pull_request=pr,
            head=head,
            event=config.event,
            visibility=config.visibility,
            scopes=config.granted_scopes,
            now=None,
            app_id=app_id,
            bot_login=evidence.app_slug,
            bot_user_id=evidence.bot_user_id,
            ledger=lambda: records,
            writer=None,
        )
    )
    current = subject()
    after = coordinator.status(pull_request=pr, slot_key=slot)
    conflict = any(
        s.slot_key != slot
        or s.state != "IDLE"
        or not s.token_cleared
        or (s.generation, s.lease_epoch) != (outcome.generation, outcome.lease_epoch)
        for s in (before, after)
    )
    actual_head, base, is_open = current
    if (
        start != current
        or (plan and plan.base_sha != base)
        or (config.base_sha and config.base_sha != base)
    ):
        missing.append("stable PR subject")
    proof = None
    if (
        not missing
        and coverage
        and not conflict
        and is_open
        and actual_head == head
        and effect_id is not None
        and outcome.status == "completed"
        and outcome.lease_released
        and approval_id is not None
        and approval_id == outcome.approval_review_id
        and check_id is not None
        and check_id == outcome.check_run_id
        and conclusion == outcome.check_conclusion == "success"
    ):
        proof = NativeApprovalReadback(
            repo, pr, operation, head, effect_id, approval_id, check_id
        )
    projection: list[V6LedgerRecord] = [
        r
        for r in records
        if not isinstance(
            r,
            (
                UnresolvedResultRecord,
                ResultManifestRecord,
                BatchPlanRecord,
                BatchPlanManifestRecord,
            ),
        )
    ]
    if plan:
        projection.append(plan)
    projection.extend(results)
    return reconstruct_v6_workspace_from_pr_evidence(
        root,
        repository=repo,
        pull_request=pr,
        operation_id=operation,
        projected_head_sha=head,
        current_head_sha=actual_head,
        base_sha=base,
        ledger_records=projection,
        policy_digest=plan.policy_digest if plan else config.policy_digest,
        workspace_id=config.workspace_id,
        correlation_id=config.correlation_id,
        story_id=config.story_id,
        check_run_id=check_id,
        check_conclusion=conclusion,
        check_readback=check_readback,
        approval_review_id=approval_id,
        resolved_thread_ids=outcome.resolved_thread_ids,
        has_active_writer_conflict=conflict,
        missing_pr_evidence=missing,
        native_approval=proof,
        expected_payload_sha256=results[0].payload_sha256
        if len(results) == 1
        else None,
    )
