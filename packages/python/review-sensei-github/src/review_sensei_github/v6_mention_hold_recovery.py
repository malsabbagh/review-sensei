"""Fail-closed recovery for attested zero-call ``v6_mention_binding_invalid`` holds."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import replace
from typing import Any

from review_sensei.errors import ReviewSenseiError

from .errors import GitHubHTTPError
from .v6_credential_matrix import GitHubEventKind, RepositoryVisibility
from .v6_maintainer_commands import read_maintainer_surface
from .v6_recovery_engine import TakeoverReconciliationResult
from .v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    DurableHoldRecord,
    OwnerMarkerRecord,
    ReassessmentPartRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
    verify_app_authored_record,
)
from .v6_transport import DualCredentialGitHubClient

_MENTION_EFFECT_RE = re.compile(
    r"v6:[1-9][0-9]*:[1-9][0-9]*:(issue_reply|inline_reply):[1-9][0-9]*"
)
_ZERO_CALL_MISSING_EVIDENCE = ("retained_mention_result",)
_AFTER_PROVIDER_CALLS_PREFIX = "retained_mention_result:after_provider_calls:"


def reconcile_zero_call_mention_binding_hold(
    *,
    dual_client: DualCredentialGitHubClient,
    takeover_recon: TakeoverReconciliationResult,
    owner: str,
    repo: str,
    pull_request: int,
    slot_key: str,
    current_generation: int,
    current_epoch: int,
    current_operation_id: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    expected_app_id: int | None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
    now_epoch: float | None = None,
) -> TakeoverReconciliationResult:
    """Reconcile an attested zero-call ``v6_mention_binding_invalid`` hold to ``clean_receipts``.

    Fails closed by returning ``takeover_recon`` unchanged unless every
    unresolved hold is an authenticated App-authored zero-call, zero-intent
    ``v6_mention_binding_invalid`` mention hold and ``current_generation`` has
    no write intents or batch dispatches.
    """

    if (
        takeover_recon.blocker != "unresolved_durable_hold"
        or not takeover_recon.unresolved_holds
        or expected_app_id is None
    ):
        return takeover_recon

    if current_generation < 1 or current_epoch < 0:
        return takeover_recon

    evidence = takeover_recon.reconciliation_evidence
    if evidence is None or not isinstance(evidence, Mapping):
        return takeover_recon
    if (
        type(evidence.get("old_generation")) is not int
        or evidence.get("old_generation") != current_generation
    ):
        return takeover_recon
    if (
        "old_owner_comment_id" in evidence
        and evidence.get("old_owner_comment_id") != takeover_recon.old_owner_comment_id
    ):
        return takeover_recon
    intent_resolutions = evidence.get("intent_resolutions")
    if not isinstance(intent_resolutions, list) or intent_resolutions:
        return takeover_recon

    for hold in takeover_recon.unresolved_holds:
        if (
            not isinstance(hold, DurableHoldRecord)
            or hold.reason_code != "v6_mention_binding_invalid"
            or hold.missing_evidence != _ZERO_CALL_MISSING_EVIDENCE
            or _MENTION_EFFECT_RE.fullmatch(hold.operation_id) is None
            or hold.slot_key != slot_key
            or hold.generation > current_generation
            or hold.operation_id == current_operation_id
            or (
                hold.generation == current_generation
                and hold.lease_epoch != current_epoch
            )
            or not any(
                owner_rec.slot_key == slot_key
                and owner_rec.generation == hold.generation
                and owner_rec.lease_epoch == hold.lease_epoch
                and owner_rec.pr_head_sha == hold.pr_head_sha
                and owner_rec.operation_id == hold.operation_id
                for owner_rec in takeover_recon.owner_lineage
            )
        ):
            return takeover_recon

    if any(
        hold.generation < current_generation for hold in takeover_recon.unresolved_holds
    ) and not any(
        owner_rec.slot_key == slot_key
        and owner_rec.generation == current_generation
        and owner_rec.lease_epoch == current_epoch
        for owner_rec in takeover_recon.owner_lineage
    ):
        return takeover_recon

    try:
        comments = read_maintainer_surface(
            dual_client,
            endpoint_id="pr_issue_comments",
            path=f"/repos/{owner}/{repo}/issues/{pull_request}/comments?per_page=100",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            now_epoch=now_epoch,
        )
    except (GitHubHTTPError, ReviewSenseiError):
        return takeover_recon

    comment_ids_by_record_id: dict[str, int] = {}
    owners: list[OwnerMarkerRecord] = []
    intents: list[WriteIntentRecord] = []
    holds: list[DurableHoldRecord] = []
    unresolved_results: list[UnresolvedResultRecord] = []
    result_parts: list[ResultPartRecord] = []
    result_manifests: list[ResultManifestRecord] = []
    reassessment_parts: list[ReassessmentPartRecord] = []
    batch_plans: list[BatchPlanRecord] = []
    batch_plan_parts: list[BatchPlanPartRecord] = []
    batch_plan_manifests: list[BatchPlanManifestRecord] = []
    batch_dispatches: list[BatchDispatchRecord] = []
    batch_attempts: list[BatchAttemptRecord] = []
    batch_outputs: list[BatchOutputRecord] = []

    for raw_item in comments:
        payload = getattr(raw_item, "payload", raw_item)
        if not isinstance(payload, Mapping):
            continue
        body = payload.get("body")
        if not isinstance(body, str) or "<!-- reviewsensei:v6:" not in body:
            continue
        if not verify_app_authored_record(
            payload,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        ):
            continue
        raw_cid = payload.get("id")
        cid = raw_cid if type(raw_cid) is int and raw_cid > 0 else None
        for rec in extract_v6_record_markers(body, strict=False):
            rec_id = getattr(rec, "record_id", None)
            if isinstance(rec_id, str) and cid is not None:
                comment_ids_by_record_id.setdefault(rec_id, cid)
            if isinstance(rec, OwnerMarkerRecord):
                owners.append(rec)
            elif isinstance(rec, WriteIntentRecord):
                intents.append(rec)
            elif isinstance(rec, DurableHoldRecord):
                holds.append(rec)
            elif isinstance(rec, UnresolvedResultRecord):
                unresolved_results.append(rec)
            elif isinstance(rec, ResultPartRecord):
                result_parts.append(rec)
            elif isinstance(rec, ResultManifestRecord):
                result_manifests.append(rec)
            elif isinstance(rec, ReassessmentPartRecord):
                reassessment_parts.append(rec)
            elif isinstance(rec, BatchPlanRecord):
                batch_plans.append(rec)
            elif isinstance(rec, BatchPlanPartRecord):
                batch_plan_parts.append(rec)
            elif isinstance(rec, BatchPlanManifestRecord):
                batch_plan_manifests.append(rec)
            elif isinstance(rec, BatchDispatchRecord):
                batch_dispatches.append(rec)
            elif isinstance(rec, BatchAttemptRecord):
                batch_attempts.append(rec)
            elif isinstance(rec, BatchOutputRecord):
                batch_outputs.append(rec)

    if any(
        (intent.generation is not None and intent.generation == current_generation)
        or (intent.generation is None and intent.writer_epoch == current_epoch)
        for intent in intents
    ):
        return takeover_recon

    if any(dispatch.generation == current_generation for dispatch in batch_dispatches):
        return takeover_recon

    forbidden_op_records: tuple[Any, ...] = (
        *unresolved_results,
        *result_parts,
        *result_manifests,
        *reassessment_parts,
        *batch_plans,
        *batch_plan_parts,
        *batch_plan_manifests,
        *batch_dispatches,
        *batch_attempts,
        *batch_outputs,
    )

    for hold in takeover_recon.unresolved_holds:
        hold_cid = comment_ids_by_record_id.get(hold.record_id)
        if type(hold_cid) is not int or hold_cid <= 0:
            return takeover_recon
        if not any(app_hold == hold for app_hold in holds):
            return takeover_recon
        if not any(
            owner_rec.slot_key == slot_key
            and owner_rec.generation == hold.generation
            and owner_rec.lease_epoch == hold.lease_epoch
            and owner_rec.pr_head_sha == hold.pr_head_sha
            and owner_rec.operation_id == hold.operation_id
            and type(comment_ids_by_record_id.get(owner_rec.record_id)) is int
            for owner_rec in owners
        ):
            return takeover_recon
        detail_prefix = f"{hold.operation_id}:detail:"
        if any(
            intent.operation_id == hold.operation_id
            or intent.operation_id.startswith(detail_prefix)
            for intent in intents
        ):
            return takeover_recon
        if any(rec.operation_id == hold.operation_id for rec in forbidden_op_records):
            return takeover_recon
        if any(
            other_hold.operation_id == hold.operation_id
            and any(
                item.startswith(_AFTER_PROVIDER_CALLS_PREFIX)
                for item in other_hold.missing_evidence
            )
            for other_hold in holds
        ):
            return takeover_recon

    latest_hold = max(
        takeover_recon.unresolved_holds,
        key=lambda hold: (
            hold.generation,
            hold.lease_epoch,
            comment_ids_by_record_id[hold.record_id],
        ),
    )
    latest_matched_hold_cid = comment_ids_by_record_id[latest_hold.record_id]
    return replace(
        takeover_recon,
        reconciliation_outcome="clean_receipts",
        unresolved_holds=(),
        blocker=None,
        missing_evidence=(),
        prior_analysis_hold_comment_id=latest_matched_hold_cid,
    )
