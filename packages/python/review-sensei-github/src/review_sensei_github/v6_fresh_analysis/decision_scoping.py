"""Lazy fresh-PR ReviewSensei analysis subpackage module."""

from __future__ import annotations

import logging
import os
from collections import Counter
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from review_sensei.budgets import (
    ProviderCapabilities,
    ReviewWorkBudgets,
)
from review_sensei.configuration import (
    ProductConfiguration,
    default_configuration,
)
from review_sensei.context import (
    finding_lifecycle_for_comment,
    repository_path_matches,
)
from review_sensei.decision_diagnostics import DecisionReason
from review_sensei.decision_provider import canonical as decision_canonical
from review_sensei.decision_provider import digest as decision_digest
from review_sensei.dependencies import lockfile_kind
from review_sensei.diff import (
    DiffFileRecord,
)
from review_sensei.errors import ReviewInputError
from review_sensei.evidence import (
    EvidenceRecord,
    EvidenceSnapshot,
    TargetedDiffEvidence,
)
from review_sensei.generated_mirrors import (
    VerifiedMirrorAttestation,
    mirror_path_matches,
)
from review_sensei.hosted import (
    validate_hosted_decision_credential,
)
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import (
    ReviewComment,
    ReviewResult,
)
from review_sensei.outcomes import (
    ResourceBudget,
)
from review_sensei.planning import is_generated_path
from review_sensei.presentation import render_review_markdown
from review_sensei.primary_diff_planner import (
    pack_units_into_batches,
    render_batch_diff_text,
    split_and_group_diff_units,
)
from review_sensei.providers.openai_compatible import OPENAI_CHAT_BACKENDS
from review_sensei.providers.openrouter import OpenRouterRoutingPolicy
from review_sensei.providers.registry import ProviderSettings
from review_sensei.review_decision_evidence import safe_source_path
from review_sensei.review_decision_receipt import (
    LEGACY_CLAIMS,
    LEGACY_COMPLETENESS_SCHEMA,
    MAX_RECEIPT_BYTES,
    build_result_with_legacy_diagnostics,
    canonical_decision_receipt,
    strip_legacy_completeness,
    with_legacy_completeness,
)
from review_sensei.review_verdict import (
    ReviewVerdict,
    comment_admission,
    comment_selection_digest,
)
from review_sensei.scale_profile import resolve_scale_policy
from review_sensei.stages import Stage
from review_sensei.validation import (
    DEFAULT_REVIEW_LIMITS,
    ReviewLimits,
)

from ..v6_finding_history import (
    EXACT_PRIOR_THREAD_PROOF,
    PriorFinding,
    build_prior_findings_metadata,
    carried_forward_target,
    format_prior_findings_instructions,
    merge_carried_forward_into_review_body,
    parse_carried_forward_findings,
    paths_with_rename_sources,
    verified_diff_renames,
)
from ..v6_finding_markers import finding_instance_marker, finding_marker
from ..v6_finding_targets import FindingTarget, FindingTargets
from ..v6_hosted_routing import (
    WORKFLOW_CREDENTIALS,
    BoundHostedPlan,
    bind_routes,
    verify_workflow_plan,
)
from ..v6_large_pr_merge import (
    bound_merged_summary,
    select_bounded_merge_entries,
)
from ..v6_recovery_ledger import (
    V6LedgerIntegrityError,
    assert_no_secrets_in_text,
)
from ..v6_review_presentation import (
    ReviewStyle,
    render_inline_finding,
    render_review_overview,
)
from ..v6_trusted_routing import load_policy
from .git_inventory import (
    _resolve_trusted_v6_stages,
    filtered_hosted_environ,
    format_batch_inventory_instructions,
    precompute_cross_batch_structural_items,
)
from .models import (
    _BACKEND_ADAPTERS,
    _LOGGER,
    _MAX_BATCH_INVENTORY_BYTES_LARGE,
    _MAX_BATCH_INVENTORY_BYTES_SMALL,
    _MIN_BATCH_INVENTORY_BYTES,
    V6DiffUnit,
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    V6PlannedBatch,
    _facade,
    _FileCoverageGap,
)


def _prior_findings_for_paths(
    prior: Sequence[PriorFinding],
    *,
    paths: Collection[str],
    diff_renames: Mapping[str, str],
    incremental_renames: Mapping[str, str],
) -> tuple[PriorFinding, ...]:
    if not prior:
        return ()
    allowed = paths_with_rename_sources(paths, diff_renames)
    return tuple(
        pf for pf in prior if incremental_renames.get(pf.path, pf.path) in allowed
    )


def _batch_prior_findings(
    prior: Sequence[PriorFinding],
    batch: V6PlannedBatch,
    incremental_renames: Mapping[str, str],
) -> tuple[PriorFinding, ...]:
    if not prior:
        return ()
    return _prior_findings_for_paths(
        prior,
        paths=(*batch.paths, *batch.alias_paths),
        diff_renames=verified_diff_renames(batch.diff_text),
        incremental_renames=incremental_renames,
    )


def _format_batch_prior_instructions(
    prior: Sequence[PriorFinding],
    *,
    prior_head_sha: str | None,
    base_instructions: str | None,
    required_only: bool,
    max_total_bytes: int = DEFAULT_REVIEW_LIMITS.max_instructions_bytes,
) -> str | None:
    # Optional historical prose is a display aid, not settlement authority.
    # The caller retains the full prior inventory for metadata and reconciliation.
    shown = (
        tuple(item for item in prior if item.blocks_approval or item.needs_human)
        if required_only
        else prior
    )
    return format_prior_findings_instructions(
        shown,
        prior_head_sha=prior_head_sha,
        base_instructions=base_instructions,
        max_total_bytes=max_total_bytes,
    )


def build_v6_batch_instructions(
    *,
    context_instructions: str | None,
    prior_findings: Sequence[PriorFinding],
    prior_head_sha: str | None,
    inventory: Sequence[Mapping[str, Any]],
    planned_batches: Sequence[V6PlannedBatch],
    batch: V6PlannedBatch,
    batch_index: int | None = None,
    incremental_renames: Mapping[str, str] | None = None,
    max_inventory_bytes: int = _MAX_BATCH_INVENTORY_BYTES_SMALL,
    max_total_bytes: int = DEFAULT_REVIEW_LIMITS.max_instructions_bytes,
    required_prior_instructions_only: bool = False,
) -> str | None:
    """Build bounded per-batch ``ReviewRequest.instructions`` with prior history and PR inventory."""

    with_prior = _format_batch_prior_instructions(
        _batch_prior_findings(prior_findings, batch, incremental_renames or {}),
        prior_head_sha=prior_head_sha,
        base_instructions=context_instructions,
        max_total_bytes=max_total_bytes,
        required_only=required_prior_instructions_only,
    )
    return format_batch_inventory_instructions(
        inventory=inventory,
        planned_batches=planned_batches,
        batch=batch,
        batch_index=batch_index,
        base_instructions=with_prior,
        max_block_bytes=max_inventory_bytes,
        max_total_bytes=max_total_bytes,
    )


def _pad_sizing_instructions(
    base_instructions: str | None,
    *,
    target_additional_bytes: int,
    max_total_bytes: int = DEFAULT_REVIEW_LIMITS.max_instructions_bytes,
) -> str | None:
    """Pad ``base_instructions`` to reserve worst-case per-batch instruction bytes during sizing."""

    if target_additional_bytes <= 0:
        return base_instructions
    base_bytes = len(base_instructions.encode("utf-8")) if base_instructions else 0
    sep_bytes = 2 if base_instructions else 0
    allowed = min(
        target_additional_bytes, max(0, max_total_bytes - base_bytes - sep_bytes)
    )
    if allowed <= 0:
        return base_instructions
    tag_open = "<pr-batch-inventory>"
    tag_close = "</pr-batch-inventory>"
    min_tag = len((tag_open + tag_close).encode("utf-8"))
    if allowed <= min_tag:
        filler = "x" * allowed
    else:
        filler = tag_open + ("x" * (allowed - min_tag)) + tag_close
    return f"{base_instructions}\n\n{filler}" if base_instructions else filler


def _resolve_service_prompt_ceiling(service: Any) -> int:
    """Resolve the effective per-batch prompt byte ceiling enforced by ``service``."""

    work_budgets = getattr(service, "work_budgets", None)
    budget_obj = getattr(service, "budget", None)
    capabilities = getattr(service, "capabilities", None)
    if isinstance(work_budgets, ReviewWorkBudgets) and isinstance(
        budget_obj, ResourceBudget
    ):
        effective = work_budgets.effective(
            limits=DEFAULT_REVIEW_LIMITS,
            resource=budget_obj,
            mode="discovery",
            capabilities=(
                capabilities if isinstance(capabilities, ProviderCapabilities) else None
            ),
        )
        ceiling_bytes = effective.effective_prompt_ceiling_bytes()
        return min(ceiling_bytes, effective.batch_prompt_bytes)

    service_ceiling = ReviewWorkBudgets().batch_prompt_bytes
    if work_budgets is not None and isinstance(
        getattr(work_budgets, "batch_prompt_bytes", None), int
    ):
        service_ceiling = min(service_ceiling, work_budgets.batch_prompt_bytes)
    if budget_obj is not None and isinstance(
        getattr(budget_obj, "max_prompt_bytes", None), int
    ):
        service_ceiling = min(service_ceiling, budget_obj.max_prompt_bytes)
    return service_ceiling


def _shrink_inventory_budget(current_budget: int, excess: int) -> int:
    """Shrink ``current_budget`` after an overflow, dropping below the minimum."""

    next_budget = max(0, current_budget - excess)
    if next_budget < _MIN_BATCH_INVENTORY_BYTES or next_budget >= current_budget:
        return 0
    return next_budget


def _max_inventory_cap_for_ceiling(prompt_ceiling_bytes: int) -> int:
    return (
        _MAX_BATCH_INVENTORY_BYTES_SMALL
        if prompt_ceiling_bytes <= 65_536
        else _MAX_BATCH_INVENTORY_BYTES_LARGE
    )


def _compute_inventory_budget_cap(
    *,
    prompt_ceiling_bytes: int,
    available_headroom: int,
    remaining_instr_bytes: int,
) -> int:
    """Compute bounded ``<pr-batch-inventory>`` byte cap from prompt headroom."""

    max_cap = _max_inventory_cap_for_ceiling(prompt_ceiling_bytes)
    budget = min(max_cap, remaining_instr_bytes, available_headroom // 4)
    return budget if budget >= _MIN_BATCH_INVENTORY_BYTES else 0


def _resolve_batch_inventory_budget(
    context: V6FreshAnalysisContext,
    batch: V6PlannedBatch,
    *,
    prior_instructions: str | None,
    batch_index: int | None = None,
) -> int:
    """Resolve the byte cap for ``<pr-batch-inventory>`` during ``execute_v6_batch``."""

    prior_bytes = len(prior_instructions.encode("utf-8")) if prior_instructions else 0
    sep_bytes = 2 if prior_bytes else 0
    remaining_instr = max(
        0, DEFAULT_REVIEW_LIMITS.max_instructions_bytes - prior_bytes - sep_bytes
    )
    service = context.service
    if (
        context.primary_input_window_bytes is not None
        or context.legacy_prompt_ceiling_bytes is not None
    ):
        # The hosted planner already remeasured this inventory cap with the
        # exact primary renderer. Do not recompute it with a text-only estimate.
        return min(context.batch_inventory_max_bytes or 0, remaining_instr)
    service_ceiling = _resolve_service_prompt_ceiling(service)
    if not (
        hasattr(service, "measure_prompt_bytes")
        or (hasattr(service, "_format_prompt") and hasattr(service, "stages"))
    ):
        if context.batch_inventory_max_bytes is not None:
            return min(context.batch_inventory_max_bytes, remaining_instr)
        return min(_max_inventory_cap_for_ceiling(service_ceiling), remaining_instr)

    resolved_idx = batch_index
    if resolved_idx is None:
        resolved_idx = next(
            (
                idx
                for idx, planned_batch in enumerate(context.planned_batches)
                if planned_batch.batch_id == batch.batch_id
            ),
            0,
        )
    metadata = build_prior_findings_metadata(
        context.prior_findings, prior_head_sha=context.prior_head_sha
    )

    def _measure(candidate_instructions: str | None) -> int:
        return _facade()._measure_prompt_bytes(
            service,
            owner=context.owner,
            repo=context.repo,
            pull_request=context.pull_request,
            pr_title=context.pr_title,
            base_sha=context.merge_base_sha,
            head_sha=context.head_sha,
            model_name=context.model_name,
            instructions=candidate_instructions,
            metadata=metadata,
            diff_text=batch.diff_text,
            max_prompt_bytes=service_ceiling,
            learnings=context.learnings,
            propose_learnings=context.propose_learnings,
            active_category_ids=context.active_category_ids,
            lens_contexts=context.lens_contexts,
            source_context=context.source_context,
            untrusted_head_sha=context.untrusted_head_sha,
            verified_mirrors=context.verified_mirrors,
        )

    if context.batch_inventory_max_bytes is not None:
        budget = min(context.batch_inventory_max_bytes, remaining_instr)
    else:
        current_prompt_bytes = _measure(prior_instructions)
        headroom = max(0, service_ceiling - current_prompt_bytes)
        budget = _compute_inventory_budget_cap(
            prompt_ceiling_bytes=service_ceiling,
            available_headroom=headroom,
            remaining_instr_bytes=remaining_instr,
        )
    if budget < _MIN_BATCH_INVENTORY_BYTES:
        return 0

    budget_scale_policy = resolve_scale_policy(
        batch_count=len(context.planned_batches),
        total_files=len(context.inventory),
    )
    precomputed_structural: tuple[str, ...] | None = None
    if budget_scale_policy.enable_cross_batch_structural_manifest:
        precomputed_structural = precompute_cross_batch_structural_items(
            inventory=context.inventory,
            planned_batches=context.planned_batches,
            all_raw_paths=list(
                dict.fromkeys(
                    [
                        *(
                            p
                            for b_item in context.planned_batches
                            for p in b_item.paths
                            if p
                        ),
                        *(
                            str(entry.get("path", ""))
                            for entry in context.inventory
                            if isinstance(entry.get("path"), str) and entry.get("path")
                        ),
                    ]
                )
            ),
            max_entries=budget_scale_policy.max_structural_manifest_entries,
        )

    for _ in range(4):
        if budget <= 0:
            return 0
        candidate_instructions = format_batch_inventory_instructions(
            inventory=context.inventory,
            planned_batches=context.planned_batches,
            batch=batch,
            batch_index=resolved_idx,
            base_instructions=prior_instructions,
            max_block_bytes=budget,
            precomputed_structural_items=precomputed_structural,
        )
        measured_bytes = _measure(candidate_instructions)
        if measured_bytes <= service_ceiling:
            return budget
        budget = _shrink_inventory_budget(budget, measured_bytes - service_ceiling)

    if budget > 0:
        candidate_instructions = format_batch_inventory_instructions(
            inventory=context.inventory,
            planned_batches=context.planned_batches,
            batch=batch,
            batch_index=resolved_idx,
            base_instructions=prior_instructions,
            max_block_bytes=budget,
            precomputed_structural_items=precomputed_structural,
        )
        if _measure(candidate_instructions) > service_ceiling:
            return 0
    return budget


def _split_and_group_diff_units(
    text_diffs: Sequence[str],
    *,
    snapshot: EvidenceSnapshot,
    batch_max_bytes: int,
    batch_max_hunks: int,
    prompt_ceiling_bytes: int,
    measure_prompt_fn: Callable[[str], int],
) -> tuple[list[V6DiffUnit], dict[str, tuple[str, ...]], dict[str, _FileCoverageGap]]:
    """Delegate diff unitization, grouping, and hunk subdivision to core planner."""

    units, sub_hunks_by_parent, core_gaps = split_and_group_diff_units(
        text_diffs,
        snapshot=snapshot,
        batch_max_bytes=batch_max_bytes,
        batch_max_hunks=batch_max_hunks,
        prompt_ceiling_bytes=prompt_ceiling_bytes,
        measure_prompt_fn=measure_prompt_fn,
    )
    unsupported_by_path = {
        path: _FileCoverageGap(
            parent_hunk_ids=list(gap.parent_hunk_ids),
            unsupported_hunks=[u.to_dict() for u in gap.unsupported_hunks],
        )
        for path, gap in core_gaps.items()
    }
    return units, sub_hunks_by_parent, unsupported_by_path


_render_batch_diff_text = render_batch_diff_text


def _pack_units_into_planned_batches(
    units: Sequence[V6DiffUnit],
    *,
    batch_max_bytes: int,
    batch_max_files: int,
    batch_max_hunks: int,
    prompt_ceiling_bytes: int,
    measure_prompt_fn: Callable[[str], int],
) -> tuple[V6PlannedBatch, ...]:
    """Delegate prompt-budgeted batch packing to core planner and wrap batches."""

    try:
        core_batches = pack_units_into_batches(
            units,
            batch_max_bytes=batch_max_bytes,
            batch_max_files=batch_max_files,
            batch_max_hunks=batch_max_hunks,
            prompt_ceiling_bytes=prompt_ceiling_bytes,
            measure_prompt_fn=measure_prompt_fn,
        )
    except ReviewInputError as exc:
        if exc.diagnostic == "v6_batch_partition_invalid":
            raise V6FreshAnalysisError("v6_batch_partition_invalid", str(exc)) from exc
        raise
    return tuple(V6PlannedBatch.from_planned_batch(batch) for batch in core_batches)


def _verify_merged_exception_receipt(
    receipt: Mapping[str, object], comments: Sequence[ReviewComment]
) -> dict[str, object]:
    try:
        validated = canonical_decision_receipt(receipt)
    except ReviewInputError as exc:
        # V2 uses the bounded result-document size, not the legacy 64 KiB
        # diagnostic addition limit. Never silently drop a v2 audit receipt.
        raise V6FreshAnalysisError("v6_batch_decision_receipt_unverified") from exc
    rows = validated["candidates"]
    if (
        not isinstance(rows, list)
        or len(rows) != len(comments)
        or any(
            row["candidate_id"] != f"c{idx:04d}"
            or row["claim_digest"] != finding_instance_fingerprint(comment)
            for idx, (row, comment) in enumerate(zip(rows, comments, strict=True))
        )
    ):
        raise V6FreshAnalysisError("v6_batch_decision_inventory_conflict")
    return validated


_ALLOWED_DECISION_REASONS = frozenset(reason.value for reason in DecisionReason)


def _reconstruct_unprocessed_reasons_by_index(
    origin_provenance: Mapping[str, Any] | None,
    *,
    raw_candidates: Sequence[Mapping[str, Any]],
    raw_reasons: Mapping[Any, Any],
) -> dict[int, str] | None:
    """Validate origin provenance against ``raw_reasons`` and return per-row reasons."""

    if (
        not isinstance(origin_provenance, Mapping)
        or origin_provenance.get("schema_version") != "1.0"
    ):
        return None
    orig_cands = origin_provenance.get("candidates")
    if not isinstance(orig_cands, Mapping):
        return None
    expected_raw_reasons: dict[str, int] = {}
    for key, count in raw_reasons.items():
        if (
            not isinstance(key, str)
            or key not in _ALLOWED_DECISION_REASONS
            or type(count) is not int
            or count <= 0
        ):
            return None
        expected_raw_reasons[key] = count
    full_counts: Counter[str] = Counter()
    reasons_by_index: dict[int, str] = {}
    for orig_idx, cand in enumerate(raw_candidates):
        if cand.get("status") != "unprocessed":
            continue
        entry = orig_cands.get(f"c{orig_idx:04d}")
        if not isinstance(entry, Mapping):
            return None
        if "dispatched" in entry and type(entry["dispatched"]) is not bool:
            return None
        reason = entry.get("reason")
        if not isinstance(reason, str) or reason not in _ALLOWED_DECISION_REASONS:
            return None
        full_counts[reason] += 1
        reasons_by_index[orig_idx] = reason
    if dict(full_counts) != expected_raw_reasons:
        return None
    return reasons_by_index


def _reconstruct_unprocessed_reasons_from_origin(
    origin_provenance: Mapping[str, Any] | None,
    *,
    raw_candidates: Sequence[Mapping[str, Any]],
    raw_reasons: Mapping[Any, Any],
    kept_indices: Sequence[int],
    unprocessed_kept: int,
) -> dict[str, int] | None:
    """Recompute exact unprocessed reason counts for kept rows from origin provenance.

    Requires the provenance histogram across all original unprocessed rows to match
    ``raw_reasons`` exactly before deriving the scoped counts.
    """

    reasons_by_index = _reconstruct_unprocessed_reasons_by_index(
        origin_provenance,
        raw_candidates=raw_candidates,
        raw_reasons=raw_reasons,
    )
    if reasons_by_index is None:
        return None
    kept_set = set(kept_indices)
    kept_counts = Counter(
        reason for orig_idx, reason in reasons_by_index.items() if orig_idx in kept_set
    )
    if sum(kept_counts.values()) != unprocessed_kept:
        return None
    return dict(kept_counts)


def _merge_decision_passes(
    batch_results: Sequence[ReviewResult],
    *,
    kept_candidates: Sequence[Mapping[str, Any]],
    merged_comments: Sequence[ReviewComment],
    merged_summary: str,
    all_candidates: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, object] | None:
    """Merge per-batch ``decision_pass`` triage receipts into one valid receipt.

    ``kept_candidates`` aligns 1:1 with ``merged_comments`` while optional
    ``all_candidates`` preserves the pre-selection snapshot for completeness checks.
    """

    pre_merge_all: tuple[Mapping[str, Any], ...] | None = (
        tuple(dict(c) for c in all_candidates) if all_candidates is not None else None
    )
    decision_passes = [
        res.decision_pass for res in batch_results if res.decision_pass is not None
    ]
    if not decision_passes:
        return None
    if (
        len(batch_results) == 1
        and len(decision_passes) == 1
        and len(merged_comments) == len(batch_results[0].comments)
    ):
        only = decision_passes[0]
        return (
            _verify_merged_exception_receipt(only, merged_comments)
            if only.get("schema_version") == "2.0"
            else dict(only)
        )

    first = decision_passes[0]
    models: list[dict[str, object]] = []
    seen_models: set[str] = set()
    for dp in decision_passes:
        raw_models = dp.get("models")
        if isinstance(raw_models, list):
            for item in raw_models:
                if not isinstance(item, Mapping):
                    continue
                marker = repr(sorted(item.items()))
                if marker not in seen_models and len(models) < 8:
                    seen_models.add(marker)
                    models.append(dict(item))

    candidates: list[dict[str, object]] = []
    if len(kept_candidates) == len(merged_comments):
        for idx, cand in enumerate(kept_candidates[:250]):
            copied = dict(cand)
            copied["candidate_id"] = f"c{idx:04d}"
            candidates.append(copied)
    else:
        for dp in decision_passes:
            raw_cands = dp.get("candidates")
            if not isinstance(raw_cands, list):
                continue
            for cand in raw_cands:
                if isinstance(cand, Mapping) and len(candidates) < 250:
                    copied = dict(cand)
                    copied["candidate_id"] = f"c{len(candidates):04d}"
                    candidates.append(copied)

    full_candidates: Sequence[Mapping[str, Any]] = (
        pre_merge_all if pre_merge_all is not None else candidates
    )

    def _sum_bounded(field: str) -> int:
        total = 0
        for dp in decision_passes:
            raw_value = dp.get(field)
            if isinstance(raw_value, int) and not isinstance(raw_value, bool):
                total += raw_value
        return max(0, min(1_000_000_000, total))

    all_dp_complete = (
        len(decision_passes) == len(batch_results)
        and all(dp.get("status") == "complete" for dp in decision_passes)
        and all(
            c.get("status") == "assessed"
            and c.get("action") in {"continue", "optional_suggestion"}
            for c in full_candidates
        )
    )
    summed_reasons: dict[str, int] = {}
    all_unprocessed_reasons_valid = True
    unprocessed_key_occurrences: Counter[tuple[str, int | None, str, str]] = Counter()
    for batch in batch_results:
        batch_dp = batch.decision_pass
        if batch_dp is None:
            continue
        raw_cands = batch_dp.get("candidates")
        if not isinstance(raw_cands, list) or len(raw_cands) != len(batch.comments):
            continue
        for comment, cand in zip(batch.comments, raw_cands, strict=True):
            if isinstance(cand, Mapping) and cand.get("status") == "unprocessed":
                unprocessed_key_occurrences[
                    (comment.path, comment.line, comment.side, comment.body.strip())
                ] += 1
    retained_unprocessed_keys = (
        {
            (comment.path, comment.line, comment.side, comment.body.strip())
            for comment, cand in zip(merged_comments, candidates, strict=True)
            if cand.get("status") == "unprocessed"
        }
        if len(merged_comments) == len(candidates)
        else set()
    )
    unprocessed_total = sum(1 for c in candidates if c.get("status") == "unprocessed")
    dedup_counts: Counter[str] = Counter()
    dedup_reconcilable = (
        len(decision_passes) == len(batch_results)
        and len(merged_comments) == len(candidates)
        and len(retained_unprocessed_keys) == unprocessed_total
    )
    covered_unprocessed_keys: set[tuple[str, int | None, str, str]] = set()
    colliding_reason_by_key: dict[tuple[str, int | None, str, str], str] = {}
    conflicting_reason_keys: set[tuple[str, int | None, str, str]] = set()
    for batch in batch_results:
        batch_dp = batch.decision_pass
        if batch_dp is None:
            continue
        raw_cands = batch_dp.get("candidates")
        dp_unprocessed = (
            sum(
                1
                for cand in raw_cands
                if isinstance(cand, Mapping) and cand.get("status") == "unprocessed"
            )
            if isinstance(raw_cands, list)
            else 0
        )
        raw_reasons = batch_dp.get("unprocessed_reasons")
        if dp_unprocessed > 0:
            batch_unproc_items = (
                [
                    (
                        idx,
                        (
                            batch.comments[idx].path,
                            batch.comments[idx].line,
                            batch.comments[idx].side,
                            batch.comments[idx].body.strip(),
                        ),
                    )
                    for idx, cand in enumerate(raw_cands)
                    if isinstance(cand, Mapping) and cand.get("status") == "unprocessed"
                ]
                if isinstance(raw_cands, list) and len(raw_cands) == len(batch.comments)
                else None
            )
            batch_unproc_keys = (
                [k for _, k in batch_unproc_items]
                if batch_unproc_items is not None
                else None
            )
            # Skip batches whose unprocessed rows are all absent from the
            # retained unprocessed inventory (e.g., shadowed by earlier assessed
            # copies or dropped by bounding) before requiring a histogram.
            if (
                dedup_reconcilable
                and batch_unproc_keys is not None
                and not any(k in retained_unprocessed_keys for k in batch_unproc_keys)
            ):
                continue
            if not isinstance(raw_reasons, Mapping):
                all_unprocessed_reasons_valid = False
                dedup_reconcilable = False
                continue
            dp_reasons_sum = 0
            dp_reasons_valid = True
            for key, count in raw_reasons.items():
                if (
                    not isinstance(key, str)
                    or key not in _ALLOWED_DECISION_REASONS
                    or type(count) is not int
                    or count <= 0
                ):
                    dp_reasons_valid = False
                    break
                dp_reasons_sum += count
            if not dp_reasons_valid or dp_reasons_sum != dp_unprocessed:
                all_unprocessed_reasons_valid = False
                dedup_reconcilable = False
                continue
            provenance_row_reasons: dict[int, str] | None = None
            if batch.decision_origin_provenance is not None:
                if not isinstance(raw_cands, list):
                    all_unprocessed_reasons_valid = False
                    dedup_reconcilable = False
                    continue
                provenance_row_reasons = _reconstruct_unprocessed_reasons_by_index(
                    batch.decision_origin_provenance,
                    raw_candidates=raw_cands,
                    raw_reasons=raw_reasons,
                )
                if provenance_row_reasons is None:
                    all_unprocessed_reasons_valid = False
                    dedup_reconcilable = False
                    continue
            for key, count in raw_reasons.items():
                summed_reasons[key] = summed_reasons.get(key, 0) + count
            if not dedup_reconcilable:
                continue
            if (
                not isinstance(raw_cands, list)
                or batch_unproc_items is None
                or batch_unproc_keys is None
            ):
                dedup_reconcilable = False
                continue
            # If every unprocessed row from this batch survived uniquely (no
            # intra- or cross-batch collision and not dropped by bounding), its
            # validated histogram transfers directly without row-level evidence.
            if (
                len(batch_unproc_keys) == dp_unprocessed
                and len(set(batch_unproc_keys)) == dp_unprocessed
                and all(
                    unprocessed_key_occurrences[k] == 1
                    and k in retained_unprocessed_keys
                    for k in batch_unproc_keys
                )
            ):
                for key, count in raw_reasons.items():
                    dedup_counts[key] += count
                covered_unprocessed_keys.update(batch_unproc_keys)
                continue
            row_reasons: dict[int, str] | None
            if provenance_row_reasons is not None:
                row_reasons = provenance_row_reasons
            elif len(raw_reasons) == 1:
                only_reason = next(iter(raw_reasons))
                row_reasons = {idx: only_reason for idx, _ in batch_unproc_items}
            else:
                row_reasons = None
            if row_reasons is None:
                dedup_reconcilable = False
                continue
            for idx, dedup_key in batch_unproc_items:
                if dedup_key not in retained_unprocessed_keys:
                    continue
                reason = row_reasons.get(idx)
                if reason is None:
                    dedup_reconcilable = False
                    break
                existing_reason = colliding_reason_by_key.get(dedup_key)
                if existing_reason is not None and existing_reason != reason:
                    conflicting_reason_keys.add(dedup_key)
                else:
                    colliding_reason_by_key[dedup_key] = reason
        elif isinstance(raw_reasons, Mapping) and raw_reasons:
            all_unprocessed_reasons_valid = False
            dedup_reconcilable = False

    merged_dp: dict[str, object] = {
        "schema_version": "1.0",
        "policy_digest": first["policy_digest"],
        "input_sha256": decision_digest(
            {
                "summary": merged_summary,
                "comments": [c.to_dict() for c in merged_comments],
            }
        ),
        "inventory_sha256": decision_digest([c.to_dict() for c in merged_comments]),
        "status": "complete" if all_dp_complete else "incomplete",
        "provider": first["provider"],
        "model": first["model"],
        "models": models,
        "candidates": candidates,
        "calls": _sum_bounded("calls"),
        "input_bytes": _sum_bounded("input_bytes"),
        "output_bytes": _sum_bounded("output_bytes"),
        "output_reserved": _sum_bounded("output_reserved"),
        "elapsed_ms": _sum_bounded("elapsed_ms"),
        "verification_called": any(
            bool(dp.get("verification_called")) for dp in decision_passes
        ),
    }
    if all_unprocessed_reasons_valid and unprocessed_total > 0:
        reason_total = sum(summed_reasons.values())
        merged_reasons: dict[str, int] | None = None
        if reason_total == unprocessed_total:
            merged_reasons = summed_reasons
        elif reason_total > unprocessed_total and dedup_reconcilable:
            all_resolved = True
            for dedup_key in retained_unprocessed_keys - covered_unprocessed_keys:
                resolved_reason = colliding_reason_by_key.get(dedup_key)
                if resolved_reason is None or dedup_key in conflicting_reason_keys:
                    all_resolved = False
                    break
                dedup_counts[resolved_reason] += 1
            if all_resolved and sum(dedup_counts.values()) == unprocessed_total:
                merged_reasons = dict(dedup_counts)
        if merged_reasons is not None:
            diag_dp = {
                **merged_dp,
                "schema_version": "1.1",
                "unprocessed_reasons": merged_reasons,
            }
            if len(decision_canonical(diag_dp).encode("utf-8")) <= MAX_RECEIPT_BYTES:
                merged_dp = diag_dp
    if any(dp.get("schema_version") == "2.0" for dp in decision_passes):
        if not all(
            dp.get("schema_version") == "2.0"
            and dp.get("head_sha") == first.get("head_sha")
            and dp.get("policy_digest") == first.get("policy_digest")
            for dp in decision_passes
        ):
            raise V6FreshAnalysisError("v6_batch_decision_identity_conflict")
        by_identity: dict[str, tuple[object, ...]] = {}
        conflicting = False
        for dp in decision_passes:
            rows = dp["candidates"]
            if not isinstance(rows, list):
                raise V6FreshAnalysisError("v6_batch_decision_inventory_conflict")
            for row in rows:
                try:
                    identity = row["claim_digest"]
                    disposition = (
                        row["settlement"],
                        row["proof"],
                        row["reason"],
                        row["dispatch_state"],
                        row["open_thread_id"],
                        row["optional_by_policy"],
                    )
                except (KeyError, TypeError) as exc:
                    raise V6FreshAnalysisError(
                        "v6_batch_decision_inventory_conflict"
                    ) from exc
                if identity in by_identity and by_identity[identity] != disposition:
                    conflicting = True
                by_identity[identity] = disposition
        if (
            len(merged_comments) != len(candidates)
            or len(merged_comments) > 250
            or any(
                finding_instance_fingerprint(c) != row["claim_digest"]
                for c, row in zip(merged_comments, candidates, strict=True)
            )
        ):
            raise V6FreshAnalysisError("v6_batch_decision_inventory_conflict")
        merged_dp.update(
            schema_version="2.0",
            head_sha=first["head_sha"],
            primary_complete=(
                not conflicting
                and len(batch_results) == len(decision_passes)
                and all(dp["primary_complete"] is True for dp in decision_passes)
            ),
            evidence_fetch_calls=_sum_bounded("evidence_fetch_calls"),
            evidence_fetch_bytes=_sum_bounded("evidence_fetch_bytes"),
            unprocessed_reasons=dict(
                Counter(
                    c["dispatch_reason"] or DecisionReason.UNKNOWN.value
                    for c in candidates
                    if c["status"] == "unprocessed"
                )
            ),
        )
        # Closed provider triage and approval are different decisions: a proven
        # blocker is covered but still blocks, and optional abstentions can
        # never offset a mandatory unknown from another primary batch.
        if (
            merged_dp["primary_complete"] is True
            and all(dp.get("status") == "complete" for dp in decision_passes)
            and not (
                any(c.get("reason") == "optional_abstention" for c in full_candidates)
                and any(
                    not c.get("optional_by_policy")
                    and c.get("settlement") != "disproven_verified"
                    for c in full_candidates
                )
            )
        ):
            merged_dp["status"] = "complete"
        else:
            merged_dp["status"] = "incomplete"
        # Primary coverage and provider verdicts are independent: an empty
        # candidate inventory or all-abstained optional candidates can still
        # have fully reviewed primary hunks.
        return _verify_merged_exception_receipt(merged_dp, merged_comments)
    if (
        len(decision_passes) == len(batch_results)
        and isinstance(head_sha := first.get("head_sha"), str)
        and all(
            dp.get("schema_version") == LEGACY_COMPLETENESS_SCHEMA
            and dp.get("head_sha") == head_sha
            and dp.get("policy_digest") == first["policy_digest"]
            for dp in decision_passes
        )
    ):
        # Legacy lifecycle aliases can identify several distinct findings.
        # Rebind the exact selected instance to its unchanged candidate row.
        source_rows: dict[str, Mapping[str, Any]] = {}
        source_rows_valid = True
        for batch, dp in zip(batch_results, decision_passes, strict=True):
            claims = [finding_instance_fingerprint(c) for c in batch.comments]
            rows = dp.get("candidates")
            # Core omits the optional binding on a reviewed, finding-free
            # batch. A nonempty inventory still requires every exact claim.
            if (
                not isinstance(rows, list)
                or len(rows) != len(claims)
                or len(set(claims)) != len(claims)
                or dp.get(LEGACY_CLAIMS, [] if not rows else None) != claims
                or any(
                    not isinstance(row, Mapping)
                    or row.get("candidate_id") != f"c{i:04d}"
                    for i, row in enumerate(rows)
                )
            ):
                source_rows = {}
                source_rows_valid = False
                break
            duplicate_conflict = False
            for claim, row in zip(claims, rows, strict=True):
                if claim in source_rows:
                    existing = source_rows[claim]
                    # Deterministic cross-batch duplicate collapse is valid
                    # only onto a surviving assessed candidate without conflict.
                    existing_assessed = existing.get("status") == "assessed" and bool(
                        existing.get("assessments")
                    )
                    row_assessed = row.get("status") == "assessed" and bool(
                        row.get("assessments")
                    )
                    if not existing_assessed or (
                        row_assessed
                        and {**row, "candidate_id": existing["candidate_id"]}
                        != existing
                    ):
                        duplicate_conflict = True
                        break
                else:
                    source_rows[claim] = row
            if duplicate_conflict:
                source_rows = {}
                source_rows_valid = False
                break
        merged_claims = [finding_instance_fingerprint(c) for c in merged_comments]
        rebound_claims = (
            merged_claims
            if source_rows_valid
            and len(merged_claims) == len(candidates) == len(source_rows)
            and len(set(merged_claims)) == len(merged_claims)
            and all(
                claim in source_rows
                and {**source_rows[claim], "candidate_id": row["candidate_id"]} == row
                for claim, row in zip(merged_claims, candidates, strict=True)
            )
            else ()
        )
        unaccounted_drop = (
            len(merged_claims) != len(source_rows)
            if source_rows_valid
            else len(candidates)
            != sum(
                len(dp_cands)
                for dp in decision_passes
                if isinstance(dp_cands := dp.get("candidates"), list)
            )
        )
        return with_legacy_completeness(
            merged_dp,
            head_sha=head_sha,
            claims=rebound_claims,
            primary_complete=all(
                dp["primary_complete"] is True for dp in decision_passes
            ),
            # Compare the selected inventory with its preselection rows and
            # retain any earlier drift flag, while allowing deterministic
            # duplicate collapse onto surviving assessed candidates.
            inventory_changed=(
                len(kept_candidates) != len(merged_comments)
                or len(candidates) != len(full_candidates)
                or unaccounted_drop
                or (bool(merged_claims) and not rebound_claims)
                or any(
                    dp["candidate_inventory_changed"] is True for dp in decision_passes
                )
            ),
        )
    return merged_dp


def scope_v6_batch_result_to_paths(
    result: ReviewResult,
    batch_paths: Collection[str],
    *,
    batch_id: str | None = None,
    diff_text: str | None = None,
) -> ReviewResult:
    """Filter out findings targeting files outside a batch's assigned ``paths``."""

    allowed = paths_with_rename_sources(batch_paths, verified_diff_renames(diff_text))

    kept_indices = [
        idx for idx, comment in enumerate(result.comments) if comment.path in allowed
    ]
    if len(kept_indices) == len(result.comments):
        return result

    dropped_comments = [
        comment for comment in result.comments if comment.path not in allowed
    ]
    dropped_paths = sorted({comment.path for comment in dropped_comments})
    path_preview = ", ".join(dropped_paths[:10])
    if len(dropped_paths) > 10:
        path_preview = f"{path_preview} (+{len(dropped_paths) - 10} more)"
    _LOGGER.warning(
        "v6 batch %s dropped %d out-of-batch finding(s) targeting path(s) outside batch scope: %s",
        batch_id or "<unknown>",
        len(dropped_comments),
        path_preview,
    )
    if _LOGGER.isEnabledFor(logging.DEBUG):
        for comment in dropped_comments:
            _LOGGER.debug(
                "v6 batch %s dropped finding path=%s line=%s side=%s",
                batch_id or "<unknown>",
                comment.path,
                comment.line,
                comment.side,
            )

    kept_comments = tuple(result.comments[idx] for idx in kept_indices)
    # FindingLifecycleRecord is keyed solely by fingerprint, so preserve any
    # lifecycle whose fingerprint is still backed by a kept finding.
    kept_fps = {
        finding_lifecycle_for_comment(comment).fingerprint for comment in kept_comments
    }
    dropped_fps = {
        finding_lifecycle_for_comment(comment).fingerprint
        for comment in dropped_comments
    }
    omitted_fps = dropped_fps - kept_fps
    filtered_lifecycles = tuple(
        rec for rec in result.finding_lifecycles if rec.fingerprint not in omitted_fps
    )

    filtered_decision_pass = result.decision_pass
    if isinstance(result.decision_pass, Mapping):
        raw_candidates = result.decision_pass.get("candidates")
        if isinstance(raw_candidates, list) and len(raw_candidates) == len(
            result.comments
        ):
            kept_dp_candidates: list[dict[str, object]] = []
            candidates_valid = all(isinstance(cand, Mapping) for cand in raw_candidates)
            if candidates_valid:
                for new_idx, orig_idx in enumerate(kept_indices):
                    copied = dict(raw_candidates[orig_idx])
                    # extract_decision_proposals binds candidates positionally by c{index:04d}.
                    copied["candidate_id"] = f"c{new_idx:04d}"
                    kept_dp_candidates.append(copied)
            if candidates_valid:
                dp_copy = strip_legacy_completeness(result.decision_pass)
                dp_copy["candidates"] = kept_dp_candidates
                dp_copy["input_sha256"] = decision_digest(
                    {
                        "summary": result.summary.strip() or "Review completed.",
                        "comments": [c.to_dict() for c in kept_comments],
                    }
                )
                dp_copy["inventory_sha256"] = decision_digest(
                    [c.to_dict() for c in kept_comments]
                )
                if (
                    dp_copy.get("schema_version") != "2.0"
                    and dp_copy.get("status") == "complete"
                    and not all(
                        c.get("status") == "assessed"
                        and c.get("action") in {"continue", "optional_suggestion"}
                        for c in kept_dp_candidates
                    )
                ):
                    dp_copy["status"] = "incomplete"
                elif (
                    dp_copy.get("schema_version") == "2.0"
                    and dp_copy.get("status") == "complete"
                ):
                    if not (
                        dp_copy.get("primary_complete") is True
                        and all(
                            c.get("settlement")
                            in {
                                "supported_blocker",
                                "same_as_open",
                                "disproven_verified",
                            }
                            or c.get("reason")
                            in {"optional_supported", "optional_abstention"}
                            for c in kept_dp_candidates
                        )
                        and (
                            not any(
                                c.get("reason") == "optional_abstention"
                                for c in kept_dp_candidates
                            )
                            or all(
                                bool(c.get("optional_by_policy"))
                                or c.get("settlement") == "disproven_verified"
                                for c in kept_dp_candidates
                            )
                        )
                    ):
                        dp_copy["status"] = "incomplete"
                unprocessed_kept = sum(
                    1 for c in kept_dp_candidates if c.get("status") == "unprocessed"
                )
                raw_reasons = dp_copy.get("unprocessed_reasons")
                if dp_copy.get("schema_version") == "2.0":
                    dp_copy["unprocessed_reasons"] = dict(
                        Counter(
                            c["dispatch_reason"] or DecisionReason.UNKNOWN.value
                            for c in kept_dp_candidates
                            if c["status"] == "unprocessed"
                        )
                    )
                elif isinstance(raw_reasons, Mapping):
                    orig_unprocessed = sum(
                        1
                        for cand in raw_candidates
                        if cand.get("status") == "unprocessed"
                    )
                    valid_raw_reasons = bool(raw_reasons) and all(
                        isinstance(key, str)
                        and key in _ALLOWED_DECISION_REASONS
                        and type(count) is int
                        and count > 0
                        for key, count in raw_reasons.items()
                    )
                    raw_reasons_sum = (
                        sum(raw_reasons.values()) if valid_raw_reasons else -1
                    )
                    if unprocessed_kept == 0:
                        dp_copy.pop("unprocessed_reasons", None)
                        dp_copy["schema_version"] = "1.0"
                    elif not valid_raw_reasons or raw_reasons_sum != orig_unprocessed:
                        dp_copy.pop("unprocessed_reasons", None)
                        dp_copy["schema_version"] = "1.0"
                    elif result.decision_origin_provenance is not None:
                        reconstructed = _reconstruct_unprocessed_reasons_from_origin(
                            result.decision_origin_provenance,
                            raw_candidates=raw_candidates,
                            raw_reasons=raw_reasons,
                            kept_indices=kept_indices,
                            unprocessed_kept=unprocessed_kept,
                        )
                        if reconstructed is not None:
                            dp_copy["unprocessed_reasons"] = reconstructed
                            dp_copy["schema_version"] = "1.1"
                        else:
                            dp_copy.pop("unprocessed_reasons", None)
                            dp_copy["schema_version"] = "1.0"
                    elif raw_reasons_sum == unprocessed_kept:
                        # No provenance present, and no unprocessed row was dropped.
                        pass
                    elif len(raw_reasons) == 1:
                        only_key = next(iter(raw_reasons))
                        dp_copy["unprocessed_reasons"] = {only_key: unprocessed_kept}
                    else:
                        dp_copy.pop("unprocessed_reasons", None)
                        dp_copy["schema_version"] = "1.0"
                if result.decision_pass.get(
                    "schema_version"
                ) == LEGACY_COMPLETENESS_SCHEMA and isinstance(
                    legacy_head := result.decision_pass.get("head_sha"), str
                ):
                    expected_orig_claims = [
                        finding_instance_fingerprint(c) for c in result.comments
                    ]
                    orig_claims = result.decision_pass.get(
                        LEGACY_CLAIMS, [] if not raw_candidates else None
                    )
                    scoped_claims = (
                        [expected_orig_claims[orig_idx] for orig_idx in kept_indices]
                        if orig_claims == expected_orig_claims
                        and len(kept_dp_candidates) == len(kept_comments)
                        else ()
                    )
                    dp_copy = with_legacy_completeness(
                        dp_copy,
                        head_sha=legacy_head,
                        claims=scoped_claims,
                        primary_complete=result.decision_pass["primary_complete"]
                        is True,
                        inventory_changed=(
                            len(kept_dp_candidates) != len(kept_comments)
                            or result.decision_pass["candidate_inventory_changed"]
                            is True
                        ),
                    )
                filtered_decision_pass = dp_copy
            else:
                _LOGGER.warning(
                    "v6 batch %s dropping decision_pass after scoping because candidate entries are malformed",
                    batch_id or "<unknown>",
                )
                filtered_decision_pass = None
        else:
            _LOGGER.warning(
                "v6 batch %s dropping decision_pass after scoping because candidate count (%s) does not match comments (%d)",
                batch_id or "<unknown>",
                len(raw_candidates) if isinstance(raw_candidates, list) else "invalid",
                len(result.comments),
            )
            filtered_decision_pass = None

    filtered_verdict = result.review_verdict
    if result.review_verdict is not None:
        if all(
            type(c.effective_blocking) is bool
            and type(c.needs_human) is bool
            and not (c.effective_blocking and c.needs_human)
            for c in kept_comments
        ):
            filtered_verdict = replace(
                result.review_verdict,
                selected_comments_sha256=comment_selection_digest(kept_comments),
                selected_admission=comment_admission(kept_comments),
            )
        elif len(result.review_verdict.selected_admission) == len(result.comments):
            kept_admission = "".join(
                result.review_verdict.selected_admission[idx] for idx in kept_indices
            )
            filtered_verdict = replace(
                result.review_verdict,
                selected_comments_sha256=comment_selection_digest(kept_comments),
                selected_admission=kept_admission,
            )
        else:
            _LOGGER.warning(
                "v6 batch %s dropping review_verdict after scoping because selected_admission length (%d) does not match comments (%d)",
                batch_id or "<unknown>",
                len(result.review_verdict.selected_admission),
                len(result.comments),
            )
            filtered_verdict = None

    filtered_origin_provenance = result.decision_origin_provenance
    if filtered_decision_pass is None:
        filtered_origin_provenance = None
    elif isinstance(result.decision_origin_provenance, Mapping):
        orig_cands = result.decision_origin_provenance.get("candidates")
        if isinstance(orig_cands, Mapping):
            scoped_cands: dict[str, dict[str, Any]] = {}
            origin_valid = True
            for new_idx, orig_idx in enumerate(kept_indices):
                orig_cid = f"c{orig_idx:04d}"
                entry = orig_cands.get(orig_cid)
                if not isinstance(entry, Mapping):
                    origin_valid = False
                    break
                scoped_cands[f"c{new_idx:04d}"] = dict(entry)
            if origin_valid:
                filtered_origin_provenance = {
                    **dict(result.decision_origin_provenance),
                    "candidates": scoped_cands,
                }
            else:
                filtered_origin_provenance = None
        else:
            filtered_origin_provenance = None

    return replace(
        result,
        comments=kept_comments,
        finding_lifecycles=filtered_lifecycles,
        decision_pass=filtered_decision_pass,
        decision_origin_provenance=filtered_origin_provenance,
        review_verdict=filtered_verdict,
    )


def _merge_batch_results(
    batch_results: Sequence[ReviewResult],
    *,
    provider_name: str,
    model_name: str | None,
    has_unsupported: bool,
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS,
) -> ReviewResult:
    """Deterministically deduplicate and bound findings, proposals, and decision/verdict state across batches."""

    if not batch_results:
        summary = (
            "No reviewable text diff changes; partial review coverage due to binary or unsupported files."
            if has_unsupported
            else "No reviewable text diff changes; complete file inventory recorded."
        )
        return ReviewResult(
            summary=summary,
            comments=(),
            provider=provider_name,
            model=model_name,
            review_status="partial" if has_unsupported else "complete",
            limits=limits,
        )

    try:
        sel = select_bounded_merge_entries(
            batch_results,
            limits=limits,
            has_unsupported=has_unsupported,
        )
    except ReviewInputError as exc:
        if exc.diagnostic == "v6_batch_decision_inventory_conflict":
            raise V6FreshAnalysisError("v6_batch_decision_inventory_conflict") from exc
        raise

    all_complete = sel.all_complete
    merged_comments_tuple = sel.merged_comments
    capacity_note = (
        "Note: Additional required or human-decision findings exceeded the "
        "review comment limit and were omitted for capacity."
        if (sel.omitted_blocking or sel.omitted_needs_human)
        else ""
    )
    merged_summary = bound_merged_summary(
        sel.summaries,
        max_bytes=limits.max_summary_bytes,
        capacity_note=capacity_note,
    )
    merged_decision_pass = _merge_decision_passes(
        batch_results,
        kept_candidates=sel.kept_decision_candidates,
        merged_comments=merged_comments_tuple,
        merged_summary=merged_summary,
        all_candidates=sel.all_decision_candidates,
    )
    if (
        merged_decision_pass is not None
        and merged_decision_pass.get("status") == "incomplete"
    ):
        all_complete = False

    verdicts = [
        res.review_verdict for res in batch_results if res.review_verdict is not None
    ]
    merged_verdict: ReviewVerdict | None = None
    if (
        len(verdicts) == len(batch_results)
        and verdicts
        and len({v.policy_digest for v in verdicts}) == 1
        and all(
            type(c.effective_blocking) is bool and type(c.needs_human) is bool
            for c in merged_comments_tuple
        )
    ):
        merged_verdict = ReviewVerdict(
            policy_digest=verdicts[0].policy_digest,
            selected_comments_sha256=comment_selection_digest(merged_comments_tuple),
            unselected_blocking_defect=(
                any(v.unselected_blocking_defect for v in verdicts)
                or sel.omitted_blocking
            ),
            unselected_human_decision=(
                any(v.unselected_human_decision for v in verdicts)
                or sel.omitted_needs_human
            ),
            selected_admission=comment_admission(merged_comments_tuple),
        )

    # Optional advisory/proposal truncation keeps review_status complete; any dropped
    # blocking/human obligation marks partial + capacity-exceeded to block approval.
    persistence_status: str | None = None
    if (
        any(res.persistence_status == "capacity-exceeded" for res in batch_results)
        or sel.omitted_blocking
        or sel.omitted_needs_human
    ):
        persistence_status = "capacity-exceeded"
        all_complete = False

    evidence_policy = (
        "confirmed"
        if all(res.evidence_policy == "confirmed" for res in batch_results)
        else "legacy"
    )
    coverage_modes = {res.coverage_mode for res in batch_results}
    if "fallback-full" in coverage_modes:
        coverage_mode = "fallback-full"
    elif "incremental" in coverage_modes:
        coverage_mode = "incremental"
    else:
        coverage_mode = "full"

    def build(
        receipt: Mapping[str, object] | None,
        *,
        summary: str = merged_summary,
        review_status: str = "complete" if all_complete else "partial",
        persistence_status_value: str | None = persistence_status,
    ) -> ReviewResult:
        return ReviewResult(
            summary=summary,
            comments=merged_comments_tuple,
            provider=provider_name,
            model=model_name,
            learning_proposals=sel.kept_proposals,
            review_status=review_status,
            evidence_policy=evidence_policy,
            coverage_mode=coverage_mode,
            finding_lifecycles=sel.merged_lifecycles,
            review_verdict=merged_verdict,
            decision_pass=receipt,
            persistence_status=persistence_status_value,
            limits=limits,
        )

    try:
        return build_result_with_legacy_diagnostics(merged_decision_pass, build)
    except ReviewInputError as exc:
        if exc.diagnostic != "legacy_decision_receipt_capacity_exceeded":
            raise
        # Only the validated aggregate is too large. Keep all selected
        # findings and the original per-batch receipts, never a subset of
        # assessments that could make pending work look complete.
        fallback_summary = bound_merged_summary(
            sel.summaries,
            max_bytes=limits.max_summary_bytes,
            capacity_note=(
                "The merged Decision receipt exceeded its byte limit. "
                "Approval is withheld. " + capacity_note
            ).rstrip(),
        )
        return build(
            None,
            summary=fallback_summary,
            review_status="partial",
            persistence_status_value="capacity-exceeded",
        )


def _load_trusted_configuration(policy_root: Path | None) -> ProductConfiguration:
    """Load repository policy strictly from ``policy_root`` (never untrusted PR head)."""

    if policy_root is None:
        return default_configuration()
    return load_policy(
        policy_root, revision=os.environ.get("V6_EXPECTED_POLICY_COMMIT")
    )


V6_FINDING_CLASSIFICATION = "validated-inputs-v1"
V6_REVIEW_ENVELOPE_VERSION = "reviewsensei:v6:review_envelope:v1"
_REVIEW_ENVELOPE_HINT_KEYS = frozenset(
    {"_v6_review_envelope", "review_body", "comments", "event"}
)


def serialize_v6_finding(comment: ReviewComment) -> dict[str, object]:
    """Retain the original proposal and admission, including explicit nulls."""
    return {
        **comment.to_dict(),
        "line": comment.line,
        "side": comment.side,
        "blocking": comment.blocking,
        "effective_blocking": comment.effective_blocking,
        "needs_human": comment.needs_human,
    }


def restore_v6_finding(finding: Mapping[str, Any]) -> ReviewComment:
    if not {"blocking", "effective_blocking", "needs_human"}.issubset(finding):
        raise ReviewInputError("Missing recorded finding classification")
    return ReviewComment(**finding)


def v6_review_envelope_from_payloads(
    payloads: Sequence[Mapping[str, Any]],
) -> Mapping[str, Any] | None:
    """Distinguish standalone payloads from a single supported review envelope."""
    if not all(isinstance(item, Mapping) for item in payloads):
        raise ReviewInputError(
            "malformed v6 review payload", diagnostic="v6_invalid_review_envelope"
        )
    if not any(_REVIEW_ENVELOPE_HINT_KEYS.intersection(item) for item in payloads):
        return None
    if len(payloads) != 1:
        raise ReviewInputError(
            "review envelope findings_payload must contain exactly one envelope mapping",
            diagnostic="v6_invalid_review_envelope",
        )
    envelope = payloads[0]
    if envelope.get("_v6_review_envelope") != V6_REVIEW_ENVELOPE_VERSION:
        raise ReviewInputError(
            "malformed v6 review envelope", diagnostic="v6_invalid_review_envelope"
        )
    return envelope


def require_saved_review_classification(payloads: Sequence[Mapping[str, Any]]) -> None:
    """Require the assembly-time classification proof before reusing a batch verdict."""
    envelope = v6_review_envelope_from_payloads(payloads)
    if envelope is None:
        return
    # Accepted coverage can qualify a partial review for the same verdict.
    if envelope.get("review_status") in ("complete", "partial"):
        require_classified_review_findings(envelope)


def require_classified_review_findings(envelope: Mapping[str, Any]) -> None:
    """Verify the source classification before using findings from a saved review."""
    findings = envelope.get("findings")
    if (
        envelope.get("finding_classification") == V6_FINDING_CLASSIFICATION
        and isinstance(findings, list)
        and all(isinstance(row, Mapping) for row in findings)
    ):
        try:
            comments = tuple(restore_v6_finding(row) for row in findings)
            if "review_verdict" in envelope:
                verdict = ReviewVerdict.from_dict(envelope["review_verdict"])
                if verdict.restore_comments(comments) != comments:
                    raise ReviewInputError("Conflicting saved finding admission")
            return
        except (ReviewInputError, TypeError):
            pass
    raise ReviewInputError(
        "The saved review does not establish its original finding classification.",
        diagnostic="v6_batch_findings_unverified",
    )


def v6_inline_comment_body(
    comment: ReviewComment,
    result: ReviewResult,
    publication_scope: tuple[int, int, str, str] | None,
    *,
    style: ReviewStyle = ReviewStyle.STRUCTURED,
) -> str:
    """Render the exact native body used for publication and receipt verification."""
    if publication_scope is None:
        # Unscoped rows have no instance marker. Their exact prose is their
        # readback identity, even when two findings render identically in Markdown.
        return comment.body
    repo_id, pr, head, base = publication_scope
    marker = finding_marker(
        repository_id=repo_id,
        pull_request=pr,
        head_sha=head,
        base_sha=base,
        result=result,
        blocking=comment.blocks_approval,
        needs_human=comment.needs_human,
        fingerprint=finding_lifecycle_for_comment(comment).fingerprint,
    )
    # Finding prose is display text. Only the publisher supplies scope.
    suffix = f"\n\n{finding_instance_marker(comment)}\n\n{marker}"
    return render_inline_finding(comment, suffix, style=style)


def _review_result_to_unresolved_payload(
    result: ReviewResult,
    *,
    diff_sha256: str,
    publication_scope: tuple[int, int, str, str] | None = None,
    file_inventory: Sequence[Mapping[str, Any]] = (),
    binding_metadata: Mapping[str, Any] | None = None,
    prior_head_sha: str | None = None,
    resolved_finding_fingerprints: Sequence[str] = (),
    carried_forward_findings: Sequence[Mapping[str, Any]] = (),
    advisory: bool = False,
    prior_finding_dispositions: Sequence[Mapping[str, Any]] = (),
    exception_binding: Mapping[str, Any] | None = None,
    legacy_settlement_binding: Mapping[str, Any] | None = None,
    exact_prior_thread_fixes: Sequence[Mapping[str, Any]] = (),
) -> tuple[Sequence[Mapping[str, Any]], Sequence[str]]:
    """Convert ``ReviewResult`` into lossless ``UnresolvedResultRecord`` payload and digests."""

    targets = {
        comment: FindingTarget.for_comment(comment) for comment in result.comments
    }
    carried = parse_carried_forward_findings(carried_forward_findings)
    cf_targets = [carried_forward_target(pf, raw_cf) for pf, raw_cf in carried]
    ids = FindingTargets((*targets.values(), *cf_targets)).identifiers()
    review_body = render_review_markdown(
        result, finding_ids={c: ids[target.instance] for c, target in targets.items()}
    ).strip()
    if carried_forward_findings:
        review_body = merge_carried_forward_into_review_body(
            review_body,
            carried_forward_findings,
            identifiers=ids,
        ).strip()
    linked = {
        row["new_finding_id"]
        for row in prior_finding_dispositions
        if row.get("status") == "still_present"
        and row.get("thread_id")
        and row.get("new_finding_id")
    }
    inline_comments: list[dict[str, Any]] = []
    for comment in result.comments:
        target = targets.get(comment)
        if (
            comment.line is not None
            and comment.side in {"LEFT", "RIGHT"}
            and (target is None or target.instance not in linked)
        ):
            inline_comments.append(
                {
                    "path": comment.path,
                    "line": comment.line,
                    "side": comment.side,
                    "body": v6_inline_comment_body(comment, result, publication_scope),
                }
            )
    envelope: dict[str, Any] = {
        "_v6_review_envelope": V6_REVIEW_ENVELOPE_VERSION,
        ReviewStyle.STRUCTURED.value: render_review_overview(
            result,
            [pf for pf, _ in carried],
            file_inventory,
            advisory=advisory,
            **(
                {
                    "verdict_mode": "enforce",
                    "head_sha": exception_binding["head_sha"],
                    "finding_ids": ids,
                }
                if exception_binding is not None
                else {}
            ),
        ),
        "review_summary": result.summary,
        "review_body": review_body,
        "event": "COMMENT",
        "comments": inline_comments,
        # Only fresh or classification-verified batch inputs reach assembly.
        # The App-authored result digest binds this assertion even for empty
        # selections, where the final findings cannot describe their inputs.
        "finding_classification": V6_FINDING_CLASSIFICATION,
        "findings": [serialize_v6_finding(c) for c in result.comments],
        "file_inventory": [dict(entry) for entry in file_inventory],
        "provider": result.provider,
        "model": result.model,
        "review_status": result.review_status,
        "content_digest": result.content_digest(),
        **(
            {"coverage": result.coverage.to_dict()}
            if result.coverage is not None
            else {}
        ),
        **(
            {"persistence_status": result.persistence_status}
            if result.persistence_status is not None
            else {}
        ),
        **({"coverage_only_partial": True} if result.coverage_only_partial else {}),
        "prior_head_sha": prior_head_sha,
        "resolved_finding_fingerprints": sorted(set(resolved_finding_fingerprints)),
    }
    if exception_binding is not None:
        envelope["exception_binding"] = dict(exception_binding)
    if legacy_settlement_binding is not None:
        from ..v6_legacy_settlement import LEGACY_SETTLEMENT_BINDING

        envelope[LEGACY_SETTLEMENT_BINDING] = dict(legacy_settlement_binding)
    if exact_prior_thread_fixes:
        envelope["verified_prior_thread_fixes"] = {
            "schema": EXACT_PRIOR_THREAD_PROOF,
            "rows": list(exact_prior_thread_fixes),
        }
    if prior_finding_dispositions:
        envelope["prior_finding_dispositions"] = list(prior_finding_dispositions)
    if carried_forward_findings:
        envelope["carried_forward_findings"] = [
            dict(item) for item in carried_forward_findings
        ]
    if result.evidence_policy != "legacy":
        envelope["evidence_policy"] = result.evidence_policy
    if result.coverage_mode != "full":
        envelope["coverage_mode"] = result.coverage_mode
    if result.finding_lifecycles:
        envelope["finding_lifecycles"] = [
            item.to_dict() for item in result.finding_lifecycles
        ]
    if result.learning_proposals:
        envelope["learning_proposals"] = [
            proposal.to_dict() for proposal in result.learning_proposals
        ]
    if result.review_verdict is not None:
        envelope["review_verdict"] = result.review_verdict.to_dict()
    if result.decision_pass is not None:
        envelope["decision_pass"] = dict(result.decision_pass)
    if result.persistence_status is not None:
        envelope["persistence_status"] = result.persistence_status
    digests: list[str] = [f"diff:sha256:{diff_sha256}"]
    if binding_metadata is not None:
        binding_payload: dict[str, str] = {}
        for key in (
            "base_sha",
            "merge_base_sha",
            "inventory_sha256",
            "policy_digest",
            "configuration_digest",
        ):
            val = binding_metadata.get(key)
            if isinstance(val, str) and val:
                digests.append(f"v6:{key}:{val}")
                binding_payload[key] = val
                if key == "inventory_sha256":
                    envelope[key] = val
        if (
            "base_sha" in binding_payload
            and "policy_digest" in binding_payload
            and "configuration_digest" in binding_payload
        ):
            # Commit policy/config binding inside findings_payload so publication
            # receipts and native effect tags authenticate it directly.
            envelope["review_binding"] = binding_payload
    return (envelope,), tuple(digests)


def v6_provider_settings(
    configuration: ProductConfiguration,
    *,
    provider: str | None = None,
    model: str | None = None,
    provider_base_url: str | None = None,
    allow_custom_endpoint: bool = False,
    stages: tuple[Stage, ...] | None = None,
    expected_plan_sha: str | None = None,
    journal_plan_sha: str | None = None,
) -> tuple[BoundHostedPlan, ProviderSettings]:
    """Resolve the trusted hosted backend for reviews and conversations."""
    # Resolve the plan without copying credentials for other providers. The
    # effective runtime endpoint must be authorized before reading any key.
    plan = bind_routes(
        configuration,
        cli_provider=provider,
        cli_model=model,
        environ=filtered_hosted_environ(),
        stages=stages
        if stages is not None
        else _resolve_trusted_v6_stages(
            configuration,
            policy_root=configuration.root if configuration.shared_routes else None,
        ),
    )
    adapter_name = _BACKEND_ADAPTERS.get(plan.backend)
    if adapter_name is None:
        raise ReviewInputError(
            f"unsupported backend {plan.backend!r} for v6 fresh analysis",
            diagnostic="v6_unsupported_provider_backend",
        )
    effective_base_url = (
        provider_base_url.strip()
        if isinstance(provider_base_url, str) and provider_base_url.strip()
        else plan.base_url
    )
    effective_allow_custom = bool(allow_custom_endpoint) or plan.allow_custom_endpoint
    if (
        adapter_name in OPENAI_CHAT_BACKENDS
        and effective_allow_custom != plan.allow_custom_endpoint
        and (plan.extended or adapter_name == "openai")
    ):
        raise ReviewInputError(
            "trusted inference plan changed", diagnostic="v6_workflow_plan_changed"
        )
    if effective_base_url != plan.base_url:
        if plan.extended:
            raise ReviewInputError(
                "trusted inference plan changed", diagnostic="v6_workflow_plan_changed"
            )
        if adapter_name in OPENAI_CHAT_BACKENDS:
            raise ReviewInputError(
                "Hosted Chat requires the origin and path from trusted policy",
                diagnostic="v6_invalid_provider_endpoint",
            )
        validate_hosted_decision_credential(
            configuration.decision,
            backend=plan.backend,
            base_url=effective_base_url,
            credential_env=plan.credential_env,
        )
    cred_env = plan.credential_env
    if plan.credential_required and cred_env not in WORKFLOW_CREDENTIALS:
        raise ReviewInputError(
            "hosted credential is not declared by the workflow",
            diagnostic="v6_undeclared_provider_credential",
        )
    configuration.validate_role_credentials(
        effective_base_url, cred_env if plan.credential_required else None
    )
    effective_plan = replace(
        plan, base_url=effective_base_url, allow_custom_endpoint=effective_allow_custom
    )
    verify_workflow_plan(
        effective_plan,
        expected_plan_sha=expected_plan_sha,
        journal_plan_sha=journal_plan_sha,
    )
    api_key = (
        os.environ.get(cred_env, "").strip()
        if plan.credential_required and cred_env
        else None
    )
    if plan.credential_required and not api_key:
        raise ReviewInputError(
            f"environment variable {cred_env} is unavailable",
            diagnostic="v6_missing_provider_credential",
        )
    plan = replace(plan, credential_present=bool(api_key))

    settings = ProviderSettings(
        name=adapter_name,
        model=plan.model,
        freeze_model=plan.extended
        or adapter_name in OPENAI_CHAT_BACKENDS
        or plan.allow_custom_endpoint,
        require_chat_metadata=adapter_name in OPENAI_CHAT_BACKENDS,
        reasoning_effort=plan.route("primary").effort,
        base_url=effective_base_url,
        api_key=api_key,
        timeout_seconds=plan.timeout_seconds,
        # Preserve the old CLI flag in replay identities. Only the native
        # policy's permission may reach the admitted Chat transport.
        allow_custom_endpoint=plan.allow_custom_endpoint
        if adapter_name in OPENAI_CHAT_BACKENDS
        else effective_allow_custom,
        openrouter_policy=(
            OpenRouterRoutingPolicy(plan.upstream_provider)
            if plan.backend == "openrouter" and plan.upstream_provider is not None
            else None
        ),
    ).with_limits(plan.route("primary").limits)
    return plan, settings


def _targeted_diff_evidence(
    snapshot: EvidenceSnapshot,
    inventory: Sequence[Mapping[str, Any]],
    files: Sequence[tuple[DiffFileRecord, tuple[str, ...]]],
    *,
    allowed_paths: Sequence[str],
    max_diff_bytes: int,
    verified_mirrors: Sequence[VerifiedMirrorAttestation],
) -> TargetedDiffEvidence:
    """Index only reviewable, blob-reconciled changes, including both sides of renames."""
    counts = Counter(row["path"] for row in inventory)
    approved: dict[str, set[str]] = {}
    for row in inventory:
        path = row["path"]
        if row["disposition"] != "text" or counts[path] != 1:
            continue
        previous_path = row.get("previous_path")
        if previous_path is None:
            approved[path] = {path}
        elif isinstance(previous_path, str) and previous_path:
            approved[path] = {path, previous_path}
    mirrors = tuple(
        path for rule in verified_mirrors if rule.verified for path in rule.mirror_paths
    )
    selected = {}
    for record, _ in files:
        path = record.canonical_path
        if not path or set(record.coverage_paths) != approved.get(path):
            continue
        if not all(
            safe_source_path(p)
            and not is_generated_path(p)
            and lockfile_kind(p) != "unsupported"
            and (
                not allowed_paths
                or any(repository_path_matches(p, pattern) for pattern in allowed_paths)
            )
            and not any(mirror_path_matches(p, pattern) for pattern in mirrors)
            for p in record.coverage_paths
        ):
            continue
        if len(record.text.encode("utf-8")) > max_diff_bytes:
            continue
        try:
            assert_no_secrets_in_text(record.text, context="targeted diff")
        except V6LedgerIntegrityError:
            continue
        selected[path] = EvidenceRecord.from_diff_record(record, snapshot)
    return TargetedDiffEvidence(snapshot, selected)
