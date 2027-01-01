"""Remeasure authenticated, completed primary work after exact prior dispositions."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewResult
from review_sensei.review_decision_receipt import (
    LEGACY_CLAIMS,
    LEGACY_COMPLETENESS_SCHEMA,
    canonical_decision_receipt,
)

from ..v6_batch_checkpoint import restore_batch_accounting
from ..v6_batch_usage import BatchAccounting
from ..v6_finding_history import (
    PriorFinding,
    _is_40_hex,
    exact_fixed_prior_threads,
    parse_carried_forward_findings,
)
from ..v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
    merge_and_admit_v6_batch_results,
    require_saved_review_classification,
    restore_v6_finding,
    scope_v6_batch_result_to_paths,
    serialize_v6_finding,
)
from ..v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanRecord,
    ResultManifestRecord,
    UnresolvedResultRecord,
    canonical_sha256,
)
from ..v6_remaining_review import (
    V6RetainedCoverageSummary,
    compute_plan_content_sha256,
    require_retained_coverage,
)
from .batch_planning import (
    _has_exact_result_tags,
    _read_partitioned_batch_output,
    _reconstruct_partitioned_result,
    _request_input_digest,
)
from .ledger_window import _CollectedLedger
from .models import RecoveryRequest


@dataclass(frozen=True)
class DecisionPlanReplay:
    context: V6FreshAnalysisContext
    coverage: V6RetainedCoverageSummary
    plan_content_sha: str
    original_accounting: BatchAccounting
    original_call_limit: int


def _original_batch_result(
    context: V6FreshAnalysisContext,
    batch: V6PlannedBatch,
    output: BatchOutputRecord,
    document: Mapping[str, Any] | None,
) -> ReviewResult:
    """Rehydrate only the original path-scoped, claim-bound native classification."""
    if output.hunk_ids_reviewed != batch.primary_hunk_ids or (
        output.provider,
        output.model,
    ) != (context.provider_name, context.model_name):
        raise ReviewInputError("Retained primary output subject differs")
    findings = output.findings if document is None else document["findings"]
    summary = output.summary if document is None else document["summary"]
    receipt = (
        output.decision_pass if document is None else document.get("decision_pass")
    )
    if (
        not isinstance(findings, (list, tuple))
        or not isinstance(summary, str)
        or not isinstance(receipt, Mapping)
        or not all(isinstance(f, Mapping) for f in findings)
    ):
        raise ReviewInputError("Retained primary output is incomplete")
    dp = canonical_decision_receipt(receipt)
    comments = tuple(restore_v6_finding(f) for f in findings)
    claims = [finding_instance_fingerprint(c) for c in comments]
    candidates = dp["candidates"]
    if (
        not isinstance(candidates, list)
        or dp["schema_version"] != LEGACY_COMPLETENESS_SCHEMA
        or dp.get("head_sha") != context.head_sha
        or dp.get("primary_complete") is not True
        or dp.get("candidate_inventory_changed") is not False
        or dp.get(LEGACY_CLAIMS, [] if not candidates else None) != claims
        or len(candidates) != len(claims)
        or len(set(claims)) != len(claims)
        or any(
            row["candidate_id"] != f"c{i:04d}"
            or row["fingerprint"] != finding_lifecycle_for_comment(c).fingerprint
            or row.get("status") != "assessed"
            or not row.get("assessments")
            for i, (row, c) in enumerate(zip(candidates, comments, strict=True))
        )
        or (output.review_status, dp["status"])
        not in {("complete", "complete"), ("partial", "incomplete")}
    ):
        raise ReviewInputError("Retained primary candidate identities differ")
    result = ReviewResult(
        summary=summary,
        comments=comments,
        provider=output.provider,
        model=output.model,
        review_status=output.review_status,
        decision_pass=dp,
    )
    if (
        scope_v6_batch_result_to_paths(
            result,
            (*batch.paths, *batch.alias_paths),
            batch_id=batch.batch_id,
            diff_text=batch.diff_text,
        )
        != result
    ):
        raise ReviewInputError("Retained primary finding outside original batch")
    return result


def _verified_projection(
    context: V6FreshAnalysisContext,
    separately_bound_outputs: Sequence[ReviewResult],
    envelope: Mapping[str, Any],
) -> bool:
    """Rerun the ordinary deterministic merge, caps, candidate IDs and admission.

    The original published envelope remains the authority for lifecycle presentation.
    Never manufacture a new aggregate by concatenating findings or Decision rows.
    """
    merged = merge_and_admit_v6_batch_results(context, separately_bound_outputs)
    if (
        merged.coverage is None
        or not merged.coverage.fully_reviewed
        or merged.coverage_only_partial
        or envelope.get("coverage_only_partial", False) is not False
    ):
        return False
    projection = {
        "file_inventory": list(context.inventory),
        "findings": [serialize_v6_finding(c) for c in merged.comments],
        "decision_pass": merged.decision_pass,
        "coverage": merged.coverage.to_dict(),
        "review_summary": merged.summary,
        "provider": merged.provider,
        "model": merged.model,
        "review_status": merged.review_status,
        "persistence_status": merged.persistence_status,
        "review_verdict": merged.review_verdict.to_dict()
        if merged.review_verdict
        else None,
    }
    # Only the primary merge is replayed. A new envelope field must be
    # classified here before a historical result can qualify for reuse.
    non_projection = {
        # Validated separately against the source and the carried threads.
        "_v6_review_envelope",
        "inventory_sha256",
        "prior_head_sha",
        "finding_classification",
        "carried_forward_findings",
        "prior_finding_dispositions",
        "coverage_only_partial",
        # The App receipt binds the original publication. Finalization
        # regenerates presentation and lifecycle data with today's priors.
        "github_overview_v1",
        "github_overview_v2",
        "github_overview_v3",
        "review_body",
        "event",
        "comments",
        "content_digest",
        "resolved_finding_fingerprints",
        "exception_binding",
        "review_binding",
        "legacy_settlement_binding",
        "verified_prior_thread_fixes",
        "evidence_policy",
        "coverage_mode",
        "finding_lifecycles",
        "learning_proposals",
    }
    if set(envelope).difference(projection, non_projection):
        return False
    return all(
        canonical_sha256(envelope.get(k)) == canonical_sha256(v)
        for k, v in projection.items()
    )


def decision_plan_replay(
    *,
    context: V6FreshAnalysisContext,
    ledger: _CollectedLedger,
    unresolved_results: Sequence[UnresolvedResultRecord],
    disposed_instances: frozenset[str],
    allowed_operations: frozenset[str] | None,
    current_operation: str,
    request: RecoveryRequest | None = None,
) -> DecisionPlanReplay | None:
    """No inference or writes. A disappeared live row is not evidence of disposition."""
    # The native post-delivery reader also imports the recovery engine facade.
    from ..v6_post_delivery import _completed_finding_review

    if any(
        getattr(r, "operation_id", None) == current_operation
        for r in (
            *ledger.owners,
            *ledger.holds,
            *ledger.batch_dispatches,
            *ledger.batch_attempts,
            *ledger.batch_outputs,
            *ledger.intents,
            *ledger.receipts,
            *ledger.assessment_parts,
        )
    ):
        return None
    measure = context.measure_retained_priors
    if (
        not measure
        or type(context.request_window_bytes) is not int
        or context.request_window_bytes <= 0
        or any(
            b.input_window_bytes != context.request_window_bytes
            for b in context.planned_batches
        )
        or not context.planned_batches
    ):
        return None
    plans: tuple[BatchPlanRecord | BatchPlanManifestRecord, ...] = (
        *ledger.batch_plans,
        *ledger.batch_plan_manifests,
    )
    ops = {p.operation_id for p in plans if p.pr_head_sha == context.head_sha}
    # An intervening or already-created remaining plan is not the same command.
    if len(ops) != 1 or current_operation in ops:
        return None
    op = next(iter(ops))
    if allowed_operations is not None and op not in allowed_operations:
        return None
    info = ledger.verified_plan_and_prompts(
        operation_id=op, pr_head_sha=context.head_sha
    )
    if info is None:
        return None
    plan, plan_sha, prompts = info
    scope = (
        "base_sha",
        "merge_base_sha",
        "inventory_sha256",
        "policy_digest",
        "configuration_digest",
    )
    if (
        not plan.primary_call_budget
        or canonical_sha256(context.inventory) != context.inventory_sha256
        or plan.provider_call_reserve != context.provider_call_reserve
        or context.non_text_changes
        or context.has_unsupported
        or plan.non_text_changes != context.non_text_changes
        or any(getattr(plan, key) != getattr(context, key) for key in scope)
    ):
        return None
    results = [r for r in unresolved_results if r.operation_id == op]
    if len(results) != 1:
        return None
    result = results[0]

    expected_tags = (
        *(f"v6:{key}:{getattr(context, key)}" for key in scope),
        *(
            f"v6:{alias}:{getattr(context, key)}"
            for alias, key in zip(
                ("base", "merge_base", "inventory", "policy", "config"),
                scope,
                strict=True,
            )
        ),
        f"diff:sha256:{context.combined_diff_sha256}",
        "v6:post_batch_provider_calls:0",
        "v6:post_batch_primary_calls:0",
    )
    published = _completed_finding_review(
        (*ledger.intents, *ledger.receipts, *ledger.non_submissions),
        result,
        f"/repos/{context.owner}/{context.repo}/pulls/{context.pull_request}/reviews",
    )
    if (
        result.pr_head_sha != context.head_sha
        or len(result.findings_payload) != 1
        or canonical_sha256(result.findings_payload) != result.payload_sha256
        or not _has_exact_result_tags(result.required_evidence_digests, expected_tags)
        or not published
    ):
        return None
    # Use the physical App record for an inline or verified split result.
    # A matching output that appeared only after publication is not its source.
    physical_roots: tuple[UnresolvedResultRecord | ResultManifestRecord, ...] = (
        *ledger.unresolved_results,
        *ledger.result_manifests,
    )
    roots = [r for r in physical_roots if r.operation_id == op]
    if (
        len(roots) != 1
        or roots[0].pr_head_sha != context.head_sha
        or roots[0].payload_sha256 != result.payload_sha256
        or (isinstance(roots[0], UnresolvedResultRecord) and roots[0] != result)
    ):
        return None
    pos = ledger.comment_ids_by_record_id
    result_cid = pos.get(roots[0].record_id, 0)
    root = roots[0]
    if isinstance(root, ResultManifestRecord):
        if request is None or any(
            pos.get(rid) != cid or not 0 < cid < result_cid
            for rid, cid in zip(
                root.part_record_ids, root.part_comment_ids, strict=True
            )
        ):
            return None
        try:
            # Verify the actual saved parts and metadata, not just a caller's
            # normalized row with the same findings digest.
            if (
                _reconstruct_partitioned_result(
                    request=request,
                    manifest_rec=root,
                    result_parts=ledger.result_parts,
                    comment_ids_by_record_id=pos,
                )
                != result
            ):
                return None
        except (ReviewInputError, TypeError, ValueError, KeyError):
            return None
    receipt = next(r for r in ledger.receipts if r.operation_id == op)
    if (
        not 0
        < result_cid
        < pos.get(published[1].record_id, 0)
        < pos.get(receipt.record_id, 0)
    ):
        return None
    envelope = result.findings_payload[0]
    expected_prior_head_sha = envelope.get("prior_head_sha")
    if (
        envelope.get("_v6_review_envelope") != "reviewsensei:v6:review_envelope:v1"
        or envelope.get("inventory_sha256") != context.inventory_sha256
        or not isinstance(expected_prior_head_sha, str)
        or not _is_40_hex(expected_prior_head_sha)
        or expected_prior_head_sha == context.head_sha
        or (
            context.prior_head_sha is not None
            and context.prior_head_sha != expected_prior_head_sha
        )
    ):
        return None
    primary = envelope.get("coverage")
    if (
        not isinstance(primary, Mapping)
        or primary.get("fully_reviewed") is not True
        or primary.get("enumeration_complete") is not True
    ):
        return None
    try:
        require_saved_review_classification(result.findings_payload)
    except ReviewInputError:
        return None
    decision = envelope.get("decision_pass")
    if (
        not isinstance(decision, Mapping)
        or decision.get("head_sha") != context.head_sha
        or decision.get("candidate_inventory_changed") is not False
        or decision.get("primary_complete") is not True
        or decision.get("status") != "incomplete"
    ):
        return None
    candidates = decision.get("candidates")
    if (
        not isinstance(candidates, list)
        or not candidates
        or not all(
            isinstance(c, Mapping) and c.get("status") == "assessed" for c in candidates
        )
        or not any(c.get("verification") == "unavailable" for c in candidates)
    ):
        return None
    # Carried rows alone could omit an original prior that was fixed at the
    # time. The producer emits one ordered disposition for *every* input row.
    original_rows = envelope.get("prior_finding_dispositions")
    if not isinstance(original_rows, (list, tuple)) or not original_rows:
        return None
    has_carried_key = "carried_forward_findings" in envelope
    raw_carried = envelope.get("carried_forward_findings")
    if has_carried_key and not isinstance(raw_carried, (list, tuple)):
        return None
    parsed = parse_carried_forward_findings(raw_carried) if raw_carried else ()
    if raw_carried and len(parsed) != len(raw_carried):
        return None
    carried_by_key: dict[tuple[str, str, str, str], PriorFinding] = {}
    for p, row in parsed:
        if (
            not p.thread_id
            or p.prior_head_sha != expected_prior_head_sha
            or p.to_dict() != row
        ):
            return None
        key = (p.prior_head_sha, p.thread_id, p.instance, p.fingerprint)
        if key in carried_by_key:
            return None
        carried_by_key[key] = p

    has_fixed_rows = any(
        isinstance(d, Mapping) and d.get("status") == "fixed" for d in original_rows
    )
    has_fixed_proof = "verified_prior_thread_fixes" in envelope
    if has_fixed_proof and not has_fixed_rows:
        return None
    exact_fixes = (
        exact_fixed_prior_threads(envelope, context.head_sha) if has_fixed_rows else {}
    )
    if has_fixed_rows and not exact_fixes:
        return None

    resolved_by_key: dict[tuple[str, str, str, str], PriorFinding] = {}
    resolved_threads_seen: Counter[str] = Counter()
    live_by_key: dict[tuple[str, str, str, str], PriorFinding] = {}
    if has_fixed_rows:
        for p in context.prior_findings:
            if not p.thread_id:
                return None
            key = (p.prior_head_sha, p.thread_id, p.instance, p.fingerprint)
            if key in live_by_key:
                return None
            live_by_key[key] = p
        for p in context.resolved_prior_findings:
            if not p.thread_id:
                return None
            resolved_threads_seen[p.thread_id] += 1
            key = (p.prior_head_sha, p.thread_id, p.instance, p.fingerprint)
            if key in resolved_by_key:
                return None
            resolved_by_key[key] = p

    historical_list: list[PriorFinding] = []
    status_by_thread: dict[str, str] = {}
    consumed_carried: set[tuple[str, str, str, str]] = set()
    consumed_fixed_threads: set[str] = set()
    for d in original_rows:
        if (
            not isinstance(d, Mapping)
            or d.get("head_sha") != context.head_sha
            or d.get("prior_head_sha") != expected_prior_head_sha
            or d.get("new_finding_id") is not None
        ):
            return None
        status = d.get("status")
        thread_id = d.get("thread_id")
        instance = d.get("instance")
        fingerprint = d.get("fingerprint")
        if (
            not isinstance(status, str)
            or status not in {"uncertain", "fixed"}
            or not isinstance(thread_id, str)
            or not thread_id.strip()
            or not isinstance(instance, str)
            or not isinstance(fingerprint, str)
            or thread_id in status_by_thread
        ):
            return None
        key = (expected_prior_head_sha, thread_id, instance, fingerprint)
        if status == "uncertain":
            found = carried_by_key.get(key)
            if found is None or key in consumed_carried:
                return None
            consumed_carried.add(key)
            p = found
        else:
            exact_row = exact_fixes.get(thread_id)
            if key in live_by_key:
                # A fixed row still open in live context (e.g., partial thread
                # resolution sweep) is reconstructed from the authenticated live
                # row and remains open in context.prior_findings.
                found = (
                    live_by_key[key] if resolved_threads_seen[thread_id] == 0 else None
                )
            else:
                found = (
                    resolved_by_key.get(key)
                    if resolved_threads_seen[thread_id] == 1
                    else None
                )
            if (
                exact_row is None
                or thread_id in consumed_fixed_threads
                or found is None
                or exact_row.get("head_sha") != context.head_sha
                or exact_row.get("status") != "fixed"
                or exact_row.get("new_finding_id") is not None
                or (
                    exact_row.get("prior_head_sha"),
                    exact_row.get("thread_id"),
                    exact_row.get("instance"),
                    exact_row.get("fingerprint"),
                )
                != key
                or exact_row.get("prior_path") != found.path
            ):
                return None
            consumed_fixed_threads.add(thread_id)
            p = found
        status_by_thread[thread_id] = status
        historical_list.append(p)

    if len(consumed_carried) != len(carried_by_key):
        return None
    if has_fixed_rows and consumed_fixed_threads != set(exact_fixes.keys()):
        return None

    historical = tuple(historical_list)
    by_thread = {p.thread_id: p for p in historical}
    live = {p.thread_id: p for p in context.prior_findings}
    if (
        len(by_thread) != len(historical)
        or len(live) != len(context.prior_findings)
        or len({p.instance for p in historical}) != len(historical)
        or not live.keys() < by_thread.keys()
        or any(not t or by_thread.get(t) != p for t, p in live.items())
    ):
        return None
    missing_threads = by_thread.keys() - live.keys()
    for thread_id in missing_threads:
        if thread_id is None:
            return None
        if status_by_thread[thread_id] == "fixed":
            continue
        if (
            status_by_thread[thread_id] == "uncertain"
            and by_thread[thread_id].instance in disposed_instances
        ):
            continue
        return None
    if not consumed_fixed_threads and not disposed_instances:
        return None
    try:
        measured = (
            measure(
                historical,
                context.planned_batches,
                prior_head_sha=expected_prior_head_sha,
            )
            if context.prior_head_sha is None
            else measure(historical, context.planned_batches)
        )
        coverage = require_retained_coverage(
            pr_head_sha=context.head_sha,
            base_sha=context.base_sha,
            merge_base_sha=context.merge_base_sha,
            policy_digest=context.policy_digest,
            configuration_digest=context.configuration_digest,
            inventory_sha256=context.inventory_sha256,
            plan_sha256=plan_sha,
            planned_batches=measured,
            non_text_changes=context.non_text_changes,
            batch_plans=(plan,),
            batch_outputs=ledger.batch_outputs,
            completion_receipts=ledger.receipts,
            intents=ledger.intents,
            unresolved_results=results,
        )
        if (
            coverage.source_operation_id != op
            or not coverage.completed_batch_ids
            or coverage.remaining_batch_ids
        ):
            return None
        outputs = tuple(o for o in ledger.batch_outputs if o.operation_id == op)
        dispatches = tuple(d for d in ledger.batch_dispatches if d.operation_id == op)
        order = tuple(b.batch_id for b in measured)
        if (
            any(a.operation_id == op for a in ledger.batch_attempts)
            or tuple(o.batch_id for o in outputs) != order
            or tuple(d.batch_id for d in dispatches) != order
            or any(o.plan_sha256 != plan_sha or o.attempt != 1 for o in outputs)
            or any(d.plan_sha256 != plan_sha or d.attempt != 1 for d in dispatches)
            or not 0 < pos.get(outputs[-1].record_id, 0) < result_cid
            or tuple(
                o.batch_id
                for o in sorted(outputs, key=lambda o: pos.get(o.record_id, 0))
            )
            != order
        ):
            return None
        partitioned: dict[str, Mapping[str, Any]] = {}
        batch_results = []
        for batch, output, dispatch in zip(measured, outputs, dispatches, strict=True):
            document = None
            if not output.findings and output.summary.startswith("__partitioned__:"):
                if request is None or output.decision_pass is not None:
                    return None
                document = _read_partitioned_batch_output(
                    output,
                    ledger.result_parts,
                    request,
                    _request_input_digest(request, pr_head_sha=context.head_sha),
                    original_window=(
                        pos,
                        pos.get(dispatch.record_id, 0),
                        pos.get(output.record_id, 0),
                    ),
                )
                partitioned[output.record_id] = document
            batch_results.append(
                _original_batch_result(context, batch, output, document)
            )
        if not _verified_projection(
            replace(context, planned_batches=measured), batch_results, envelope
        ):
            return None
        accounting = restore_batch_accounting(
            dispatches,
            outputs,
            ledger.comment_ids_by_record_id,
            prompts,
            primary_call_budget=True,
            max_provider_calls=plan.effective_provider_calls,
            partitioned_outputs=partitioned,
        )
    except (ReviewInputError, TypeError, KeyError, ValueError):
        return None
    if accounting is None:
        return None
    content = compute_plan_content_sha256(
        base_sha=context.base_sha,
        merge_base_sha=context.merge_base_sha,
        pr_head_sha=context.head_sha,
        inventory_sha256=context.inventory_sha256,
        policy_digest=context.policy_digest,
        configuration_digest=context.configuration_digest,
        batches=tuple(b.to_plan_dict() for b in measured),
        non_text_changes=context.non_text_changes,
    )
    return DecisionPlanReplay(
        replace(context, planned_batches=measured),
        coverage,
        content,
        accounting,
        min(plan.max_provider_calls, context.max_provider_calls),
    )
