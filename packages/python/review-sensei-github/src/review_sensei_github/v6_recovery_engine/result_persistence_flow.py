"""Prepare an evidence-only publication continuation; never dispatch a model or native effect."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace

from review_sensei.errors import ReviewInputError, ReviewSenseiError

from ..v6_fresh_analysis import V6FreshAnalysisContext
from ..v6_recovery_ledger import (
    PREPLAN_HOLD_REASONS,
    BatchPlanRecord,
    DurableHoldRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    record_to_dict,
    verify_app_authored_record,
)
from .ledger_window import _checkpoint_context, _CollectedLedger
from .models import _RESCAN_OWNER_OPERATION_RE, RecoveryRequest
from .result_persistence_rebuild import rebuild_result_persistence
from .result_persistence_recovery import (
    prove_result_persistence_recovery,
    prove_result_persistence_source,
    result_persistence_hold_matches,
)


def _has_check_only_preplan_candidate(ledger: _CollectedLedger) -> bool:
    if not ledger.owners:
        return False
    tail = max(ledger.owners, key=lambda o: o.generation)
    if not tail.operation_id.endswith(":pr_review_publish"):
        return False
    if any(h.generation >= tail.generation for h in ledger.holds):
        return False
    if any(p.operation_id == tail.operation_id for p in ledger.batch_plans) or any(
        p.operation_id == tail.operation_id for p in ledger.batch_plan_manifests
    ):
        return False
    tail_intents = [
        i
        for i in ledger.intents
        if i.generation == tail.generation
        or i.writer_epoch == tail.lease_epoch
        or i.operation_id == tail.operation_id
    ]
    return len(tail_intents) == 1 and tail_intents[0].effect_kind == "check_run"


def publication_owner_login(
    ledger: _CollectedLedger, expected_app_id: int | None
) -> str | None:
    """Find the single bot login on owner comments already authenticated to this App ID."""
    if expected_app_id is None or (
        not any(
            h.reason_code in PREPLAN_HOLD_REASONS
            or (
                h.reason_code == "ambiguous_write_outcome"
                and h.missing_evidence[:1]
                == (f"result_persistence:{h.operation_id}:{h.pr_head_sha}",)
            )
            for h in ledger.holds
        )
        and not _has_check_only_preplan_candidate(ledger)
    ):
        return None
    ids = set(ledger.owner_comment_ids_by_generation.values())
    names: set[str] = set()
    for item in ledger.app_marker_comments:
        data = item.payload
        if data.get("id") not in ids:
            continue
        if not verify_app_authored_record(data, expected_app_id=expected_app_id):
            return None
        actor = data.get("user") or data.get("author")
        if not isinstance(actor, Mapping) or not isinstance(actor.get("login"), str):
            return None
        names.add(actor["login"])
    return names.pop() if len(names) == 1 else None


@dataclass(frozen=True)
class PublicationReplay:
    hold: DurableHoldRecord
    hold_comment_id: int
    request: RecoveryRequest  # Current writer and current operation; source never acquires write authority.
    result: UnresolvedResultRecord

    @property
    def fingerprint(self) -> str:
        return canonical_sha256(
            {
                "hold": record_to_dict(self.hold),
                "source_result": record_to_dict(self.result),
            }
        )


def recover_publication_candidate(
    ledger: _CollectedLedger,
    hold: DurableHoldRecord,
    *,
    request: RecoveryRequest,
    validated_owners: Sequence[OwnerMarkerRecord],
    load_context: Callable[[bool], V6FreshAnalysisContext | None],
) -> PublicationReplay | None:
    if request.operation_id == hold.operation_id or not result_persistence_hold_matches(
        hold,
        slot_key=request.slot_key,
        generation=hold.generation,
        lease_epoch=hold.lease_epoch,
        head_sha=request.ownership_proof.pr_head_sha,
    ):
        return None
    owners = [
        o
        for o in validated_owners
        if o.slot_key == hold.slot_key and o.generation == hold.generation
    ]
    owner_cid = ledger.owner_comment_ids_by_generation.get(hold.generation)
    hold_cid = ledger.comment_ids_by_record_id.get(hold.record_id)
    if len(owners) != 1 or not owner_cid or not hold_cid:
        return None
    try:
        owner = owners[0]
        source_plan = prove_result_persistence_source(
            ledger,
            hold,
            request=request,
            owner_comment_id=owner_cid,
            verified_owner=owner,
        )
        if source_plan is None:
            return None
        context = load_context(
            _RESCAN_OWNER_OPERATION_RE.fullmatch(hold.operation_id) is not None
        )
        if context is None or (
            context.head_sha != hold.pr_head_sha
            or context.repository_id != request.repository_id
            or context.pull_request != request.pull_request
        ):
            return None
        scope = (
            "base_sha",
            "merge_base_sha",
            "inventory_sha256",
            "policy_digest",
            "configuration_digest",
        )
        if any(
            getattr(context, field) != getattr(source_plan, field) for field in scope
        ):
            return None
        scoped = replace(
            request,
            base_sha=context.base_sha,
            merge_base_sha=context.merge_base_sha,
            inventory_sha256=context.inventory_sha256,
            policy_digest=context.policy_digest,
            configuration_digest=context.configuration_digest,
        )

        def continuation(result: UnresolvedResultRecord) -> PublicationReplay:
            original_gate = scoped.requests_changes

            def gate(
                candidate: UnresolvedResultRecord, plan: BatchPlanRecord | None
            ) -> bool:
                if (
                    candidate.pr_head_sha != result.pr_head_sha
                    or candidate.payload_sha256 != result.payload_sha256
                    or candidate.required_evidence_digests
                    != result.required_evidence_digests
                    or candidate.findings_payload != result.findings_payload
                    or plan != source_plan
                    or original_gate is None
                ):
                    raise ReviewInputError(
                        "The recovered review no longer matches its original plan.",
                        diagnostic="v6_review_binding_unverified",
                    )
                # Keep operation-bound verdict proofs on their original content and plan.
                # Only the new authorized operation owns the native publication receipt.
                return original_gate(result, source_plan)

            return PublicationReplay(
                hold,
                hold_cid,
                replace(
                    scoped,
                    review_plan=source_plan,
                    requests_changes=gate if original_gate is not None else None,
                ),
                result,
            )

        saved = prove_result_persistence_recovery(
            ledger,
            hold,
            request=scoped,
            verified_owner=owner,
            owner_comment_id=owner_cid,
        )
        if saved is not None:
            return continuation(saved.result)
        # An invalid stored root is not an invitation to replace history.
        if any(
            r.operation_id == hold.operation_id for r in ledger.unresolved_results
        ) or any(m.operation_id == hold.operation_id for m in ledger.result_manifests):
            return None
        source_request = replace(
            scoped,
            operation_id=hold.operation_id,
            ownership_proof=replace(
                scoped.ownership_proof, operation_id=hold.operation_id
            ),
        )
        context, conflicting_plan = _checkpoint_context(
            ledger, context, operation_id=hold.operation_id
        )
        if conflicting_plan is not None:
            return None
        rebuilt = rebuild_result_persistence(
            ledger,
            hold,
            source_request=source_request,
            source_plan=source_plan,
            context=context,
            owner_comment_id=owner_cid,
            hold_comment_id=hold_cid,
        )
        if rebuilt is not None:
            return continuation(rebuilt)
    except (ReviewSenseiError, ValueError, OSError):
        # Unavailable or corrupt proof cannot acquire a lease or start a fresh review.
        return None
    return None
