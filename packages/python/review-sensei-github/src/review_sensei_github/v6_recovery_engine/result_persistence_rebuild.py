"""Pure, fail-closed reconstruction of a missing v6 publication aggregate."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from hashlib import sha256
from typing import Any

from review_sensei.bounded_evidence import partition_evidence
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewResult

from ..v6_batch_checkpoint import restore_batch_accounting
from ..v6_deferred_decision import deferred_decision_prefix
from ..v6_fresh_analysis import (
    V6FreshAnalysisContext,
    finalize_v6_fresh_analysis_result,
    restore_v6_finding,
    scope_v6_batch_result_to_paths,
    verify_expected_hunks_reviewed,
)
from ..v6_recovery_ledger import (
    BatchPlanManifestRecord,
    BatchPlanRecord,
    DurableHoldRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerIntegrityError,
    V6LedgerRecord,
    _to_json_compatible,
    canonical_sha256,
    format_v6_record_comment,
)
from .batch_planning import (
    _evidence_binding_for_request,
    _input_binding_tags,
    _read_partitioned_batch_output,
    _request_has_explicit_inputs,
    _request_input_digest,
    _split_v6_binding_tags,
)
from .ledger_window import (
    _POST_BATCH_CALLS,
    _POST_BATCH_PRIMARY_CALLS,
    _CollectedLedger,
    _summarize_operation_provider_calls,
)
from .models import _RESCAN_OWNER_OPERATION_RE, RecoveryRequest

_PLAN_SCOPE_FIELDS = (
    "base_sha",
    "merge_base_sha",
    "inventory_sha256",
    "policy_digest",
    "configuration_digest",
)


def _effective_digests(
    request: RecoveryRequest, raw_digests: Sequence[str]
) -> tuple[str, ...]:
    digests = list(raw_digests)
    if _request_has_explicit_inputs(request):
        for tag in _input_binding_tags(
            request, pr_head_sha=request.ownership_proof.pr_head_sha
        ):
            if tag not in digests:
                digests.append(tag)
    return tuple(digests)


def result_persistence_witness(
    request: RecoveryRequest,
    findings_tuple: Sequence[Mapping[str, Any]],
    raw_digests: Sequence[str],
) -> str:
    """Bind both the aggregate and all evidence/accounting tags before persistence."""
    digest = canonical_sha256(
        {
            "findings_payload": findings_tuple,
            "required_evidence_digests": list(_effective_digests(request, raw_digests)),
            "operation_id": request.operation_id,
            "pr_head_sha": request.ownership_proof.pr_head_sha,
        }
    )
    return f"result_witness:v1:{digest}"


def rebuild_result_persistence(
    collected: _CollectedLedger,
    hold: DurableHoldRecord,
    *,
    source_request: RecoveryRequest,
    source_plan: BatchPlanRecord,
    context: V6FreshAnalysisContext,
    owner_comment_id: int,
    hold_comment_id: int,
) -> UnresolvedResultRecord | None:
    """Rebuild only when full saved batches and an original witness prove the result.

    The caller must first prove the historical owner and absence of publication
    intents. This function neither loads the context nor invokes any external
    effect. An original aggregate checksum or exact hold witness is required:
    batch output markers do not encode all fields used by the finalizer.
    """
    try:
        return _rebuild(
            collected,
            hold,
            source_request=source_request,
            source_plan=source_plan,
            context=context,
            owner_comment_id=owner_comment_id,
            hold_comment_id=hold_comment_id,
        )
    except (
        ReviewInputError,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
    ):
        return None


def _rebuild(
    collected: _CollectedLedger,
    hold: DurableHoldRecord,
    *,
    source_request: RecoveryRequest,
    source_plan: BatchPlanRecord,
    context: V6FreshAnalysisContext,
    owner_comment_id: int,
    hold_comment_id: int,
) -> UnresolvedResultRecord | None:
    from .result_persistence_recovery import (
        _comment_id,
        result_persistence_hold_matches,
    )

    op = hold.operation_id
    head = context.head_sha
    rescan = _RESCAN_OWNER_OPERATION_RE.fullmatch(op)
    scope = f"v6:{source_request.repository_id}:{source_request.pull_request}"
    witness = hold.missing_evidence[1] if len(hold.missing_evidence) == 2 else None
    if (
        source_request.operation_id != op
        or source_request.effect_kind != "pr_review_publish"
        or source_request.expected_app_id is None
        or collected.malformed_app_markers
        or not result_persistence_hold_matches(
            hold,
            slot_key=source_request.slot_key,
            generation=hold.generation,
            lease_epoch=hold.lease_epoch,
            head_sha=head,
        )
        or not (
            (rescan is not None and rescan[1] == scope)
            or op == f"{scope}:{head[:12]}:pr_review_publish"
        )
        or source_request.ownership_proof.pr_head_sha != head
        or (context.owner, context.repo, context.repository_id, context.pull_request)
        != (
            source_request.owner,
            source_request.repo,
            source_request.repository_id,
            source_request.pull_request,
        )
        or (context.prior_findings and witness is None)
        or (
            rescan is not None
            and (context.prior_head_sha is not None or context.prior_findings)
        )
        or context.exception_eligible
        or context.evidence_session is not None
        or context.has_unsupported
        or context.non_text_changes
        or canonical_sha256(context.inventory) != context.inventory_sha256
        or not context.planned_batches
        or not context.all_expected_hunk_ids
        or any(
            getattr(source_request, f) != getattr(context, f)
            or getattr(source_plan, f) != getattr(context, f)
            for f in _PLAN_SCOPE_FIELDS
        )
        or source_plan.operation_id != op
        or source_plan.pr_head_sha != head
        or source_plan.non_text_changes
        or source_plan.batches
        != tuple(b.to_plan_dict() for b in context.planned_batches)
        or source_plan.max_provider_calls != context.max_provider_calls
        or source_plan.primary_call_budget != (context.request_window_bytes is not None)
        or source_plan.provider_call_reserve
        != (context.provider_call_reserve if source_plan.primary_call_budget else 0)
    ):
        return None

    def position(record: V6LedgerRecord) -> int:
        return _comment_id(collected, source_request, record) or 0

    if not 0 < owner_comment_id < hold_comment_id or position(hold) != hold_comment_id:
        return None
    verified = collected.verified_plan_and_prompts(operation_id=op, pr_head_sha=head)
    if verified is None or verified[0] != source_plan:
        return None
    _, plan_digest, prompts = verified
    input_digest = _request_input_digest(source_request, pr_head_sha=head)
    suffix = f"{op}:{head[:12]}:{input_digest}"
    roots: list[BatchPlanRecord | BatchPlanManifestRecord] = [
        *(plan for plan in collected.batch_plans if plan.operation_id == op),
        *(
            manifest
            for manifest in collected.batch_plan_manifests
            if manifest.operation_id == op
        ),
    ]
    if (
        source_plan.record_id != f"batch-plan:{suffix}"
        or len(roots) != 1
        or not owner_comment_id
        < (plan_position := position(roots[0]))
        < hold_comment_id
        or (
            tuple(
                p.record_id
                for p in sorted(
                    (p for p in collected.batch_plan_parts if p.operation_id == op),
                    key=lambda p: p.part_index,
                )
                if owner_comment_id < position(p) < plan_position
            )
            != getattr(roots[0], "part_record_ids", ())
        )
        or any(
            p.operation_id == op and not owner_comment_id < position(p) < plan_position
            for p in collected.batch_plan_parts
        )
    ):
        return None

    # A retained root (even an incomplete manifest) needs its own reconciliation
    # rather than pretending the historical write never happened.
    if any(r.operation_id == op for r in collected.unresolved_results) or any(
        r.operation_id == op for r in collected.result_manifests
    ):
        return None
    if any(
        part.operation_id == op
        or part.record_id.startswith(deferred_decision_prefix(op))
        for part in collected.assessment_parts
    ):
        return None

    dispatches = tuple(d for d in collected.batch_dispatches if d.operation_id == op)
    outputs = tuple(o for o in collected.batch_outputs if o.operation_id == op)
    ds = {d.batch_id: d for d in dispatches}
    os = {o.batch_id: o for o in outputs}
    if (
        any(a.operation_id == op for a in collected.batch_attempts)
        or len(ds) != len(dispatches)
        or len(os) != len(outputs)
        or ds.keys() != os.keys()
        or ds.keys() != prompts.keys()
    ):
        return None

    batch_parts = tuple(
        p
        for p in collected.result_parts
        if p.operation_id == op and p.record_id.startswith("batch-part:")
    )
    checked_batch_parts: set[str] = set()
    partitioned: dict[str, Mapping[str, object]] = {}
    results: list[ReviewResult] = []
    reviewed_hunks: list[str] = []
    last_output = plan_position
    for batch in context.planned_batches:
        batch_id = batch.batch_id
        dispatch, output = ds[batch_id], os[batch_id]
        dispatch_id, output_id = position(dispatch), position(output)
        if (
            sha256(batch.diff_text.encode("utf-8")).hexdigest() != batch.diff_sha256
            or dispatch.record_id != f"batch-dispatch:{suffix}:{batch_id}:1"
            or output.record_id != f"batch-output:{suffix}:{batch_id}:1"
            or dispatch.attempt != 1
            or output.attempt != 1
            or dispatch.generation != hold.generation
            or dispatch.plan_sha256 != plan_digest
            or output.plan_sha256 != plan_digest
            or dispatch.prompt_sha256 != prompts[batch_id]
            or not last_output < dispatch_id < output_id < hold_comment_id
            or output.hunk_ids_reviewed != batch.primary_hunk_ids
            or output.review_status != "complete"
        ):
            return None

        summary, findings, decision = (
            output.summary,
            output.findings,
            output.decision_pass,
        )
        if summary.startswith("__partitioned__:"):
            prefix = f"batch-part:{suffix}:{batch_id}:"
            parts = tuple(p for p in batch_parts if p.record_id.startswith(prefix))
            if (
                findings
                or decision is not None
                or len({p.record_id for p in parts}) != len(parts)
                or len({p.part_index for p in parts}) != len(parts)
                or any(p.payload_sha256 != summary.split(":")[1] for p in parts)
                or any(not dispatch_id < position(p) < output_id for p in parts)
            ):
                return None
            restored = _read_partitioned_batch_output(
                output, parts, source_request, input_digest
            )
            partitioned[output.record_id] = restored
            checked_batch_parts.update(p.record_id for p in parts)
            summary, findings, decision = (
                restored["summary"],
                restored["findings"],
                restored.get("decision_pass"),
            )
            if not isinstance(summary, str) or not isinstance(findings, list):
                return None
        # A retained receipt may contribute to the aggregate, but it cannot
        # imply a deferred candidate. Refuse incomplete/unavailable outcomes
        # rather than assume that missing deferred work cost nothing.
        if decision is not None:
            if (
                not isinstance(decision, Mapping)
                or decision.get("status") != "complete"
                or decision.get("schema_version") == "2.0"
            ):
                return None
            candidates = decision.get("candidates")
            if (
                not isinstance(candidates, (list, tuple))
                or len(candidates) != len(findings)
                or any(
                    not isinstance(candidate, Mapping)
                    or candidate.get("status") != "assessed"
                    or candidate.get("verification") == "unavailable"
                    for candidate in candidates
                )
            ):
                return None
        loaded = ReviewResult(
            summary=summary,
            comments=tuple(restore_v6_finding(finding) for finding in findings),
            provider=output.provider,
            model=output.model,
            review_status=output.review_status,
            decision_pass=decision,
        )
        scoped = scope_v6_batch_result_to_paths(
            loaded,
            (*batch.paths, *batch.alias_paths),
            batch_id=batch_id,
            diff_text=batch.diff_text,
        )
        if scoped != loaded:
            return None
        results.append(scoped)
        reviewed_hunks.extend(output.hunk_ids_reviewed)
        last_output = output_id

    if checked_batch_parts != {p.record_id for p in batch_parts}:
        return None
    expected_hunks = {
        unit
        for parent in context.all_expected_hunk_ids
        for unit in context.sub_hunks_by_parent.get(parent, ()) or (parent,)
    }
    if (
        len(reviewed_hunks) != len(expected_hunks)
        or set(reviewed_hunks) != expected_hunks
    ):
        return None
    verify_expected_hunks_reviewed(context, reviewed_hunks)

    calls, unknown, _ = _summarize_operation_provider_calls(collected, operation_id=op)
    if unknown or calls is None or calls != sum(o.provider_calls for o in outputs):
        return None
    if source_plan.primary_call_budget:
        accounting = restore_batch_accounting(
            dispatches,
            outputs,
            collected.comment_ids_by_record_id,
            prompts,
            primary_call_budget=True,
            max_provider_calls=source_plan.effective_provider_calls,
            partitioned_outputs=partitioned,
        )
        if accounting is None or accounting.usage.provider_calls != calls:
            return None
    elif (
        any(r.accounting is not None for r in dispatches)
        or any(r.accounting is not None for r in outputs)
        or calls > source_plan.effective_provider_calls
    ):
        return None

    finalized_findings, raw_digests = finalize_v6_fresh_analysis_result(
        context,
        results,
        assessments={},
        legacy_settlement_plan_sha256=plan_digest,
        legacy_settlement_covered_hunks=reviewed_hunks,
    )
    digests = [*raw_digests, f"{_POST_BATCH_CALLS}0"]
    if source_plan.primary_call_budget:
        digests.append(f"{_POST_BATCH_PRIMARY_CALLS}0")
    effective_digests = _effective_digests(source_request, digests)
    _, plain = _split_v6_binding_tags(effective_digests)
    if source_request.observed_evidence_digests is not None and not set(plain).issubset(
        source_request.observed_evidence_digests
    ):
        return None
    payload = tuple(dict(entry) for entry in finalized_findings)
    if witness is not None and witness != result_persistence_witness(
        source_request, payload, digests
    ):
        return None
    rebuilt = UnresolvedResultRecord(
        record_id=f"result:{suffix}",
        operation_id=op,
        pr_head_sha=head,
        payload_sha256=canonical_sha256(payload),
        findings_payload=payload,
        required_evidence_digests=effective_digests,
    )
    original_parts = tuple(
        p
        for p in collected.result_parts
        if p.operation_id == op and p not in batch_parts
    )
    if not original_parts:
        return rebuilt if witness is not None else None
    if len({p.record_id for p in original_parts}) != len(original_parts):
        return None
    # A historical multipart write could only come from the oversized route.
    try:
        format_v6_record_comment(rebuilt)
    except V6LedgerIntegrityError as exc:
        if exc.diagnostic != "v6_marker_too_large":
            return None
    else:
        return None
    expected_parts = partition_evidence(
        {"findings_payload": _to_json_compatible(payload)},
        binding=_evidence_binding_for_request(source_request, pr_head_sha=head),
        item_count=len(payload),
    )
    for part in original_parts:
        if not last_output < position(part) < hold_comment_id or part.part_index >= len(
            expected_parts
        ):
            return None
        expected = expected_parts[part.part_index]
        if part != ResultPartRecord(
            record_id=f"result-part:{suffix}:{part.part_index:03d}",
            operation_id=op,
            pr_head_sha=head,
            payload_sha256=rebuilt.payload_sha256,
            part_index=part.part_index,
            part_count=len(expected_parts),
            part_sha256=canonical_sha256(expected),
            part_payload=expected,
        ):
            return None
    return rebuilt
