"""Lazy fresh-PR ReviewSensei analysis subpackage module."""

from __future__ import annotations

import hashlib
import subprocess
import time
from collections import Counter
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from review_sensei.budgets import (
    MAX_TOTAL_OUTPUT_BYTES,
    EffectiveWorkBudget,
)
from review_sensei.configuration import DEFAULT_CONFIG_FILENAME, GeneratedMirrorRule
from review_sensei.context import (
    ContextSnapshot,
    PromptContextOverflow,
    RepositoryContextStore,
    SymbolAwareContextPolicy,
    build_review_context_selection,
)
from review_sensei.convergence import (
    admit_review_result,
    resolve_review_convergence_policy,
)
from review_sensei.diff import (
    DiffAnalysis,
    DiffFileRecord,
    analyze_materialized_file_diff,
)
from review_sensei.discovery_work import measure_discovery_request_bytes
from review_sensei.document_context import SupplementalDocumentPolicy
from review_sensei.errors import ReviewInputError
from review_sensei.evidence import (
    EvidenceSnapshot,
    HunkFragment,
    TargetedDiffEvidence,
)
from review_sensei.generated_mirrors import (
    VerifiedMirrorAttestation,
    load_pinned_mirror_rules,
    verify_generated_mirrors,
)
from review_sensei.human_file_review import coverage_only_binary
from review_sensei.learnings import load_repository_learnings
from review_sensei.models import (
    LearningEntry,
    ReviewRequest,
    ReviewResult,
)
from review_sensei.outbound_privacy import (
    OutboundPrivacyRefused,
    privacy_run,
    require_outbound_clean,
)
from review_sensei.outcomes import (
    DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS,
    ResourceBudget,
    ResourceBudgetTracker,
)
from review_sensei.primary_diff_planner import (
    plan_primary_diff,
)
from review_sensei.providers.base import ReviewProvider
from review_sensei.remaining_progress import (
    coverage_units,
    matches_remaining_coverage,
)
from review_sensei.request_packing import has_primary_wire_encoder
from review_sensei.review_decision_receipt import LEGACY_COMPLETENESS_SCHEMA
from review_sensei.review_verdict import (
    bind_review_verdict,
)
from review_sensei.service import (
    ReviewRun,
    ReviewService,
)
from review_sensei.stage_limits import provider_stage_limits
from review_sensei.validation import (
    DEFAULT_REVIEW_LIMITS,
    DEFAULT_TOTAL_WORK_BUDGET,
    DEFAULT_TOTAL_WORK_MAX_PROVIDER_CALLS,
    ReviewLimits,
)

from ..v6_batch_progress import (
    BatchProgressError,
    BatchWindow,
    matches_discovery_receipt,
    new_batch_tracker,
    run_batch_pass,
)
from ..v6_coverage_evidence import build_authenticated_coverage_manifest
from ..v6_credential_matrix import (
    GitHubEventKind,
    RepositoryVisibility,
)
from ..v6_decision_evidence import (
    build_authenticated_file_evidence_index,
)
from ..v6_deferred_decision import (
    decision_deadline_run_kwargs,
)
from ..v6_finding_equivalence import assess_associations
from ..v6_finding_history import (
    _MAX_PRIOR_INSTRUCTIONS_BYTES,
    PriorFinding,
    PriorFindingHistory,
    PriorFindingResolution,
    build_prior_findings_metadata,
    format_prior_findings_instructions,
    reconcile_prior_findings,
)
from ..v6_prior_finding_verification import (
    MAX_VERIFICATION_PROMPT_BYTES,
    MAX_VERIFICATION_RESPONSE_BYTES,
    verify_carried_forward_prior_findings,
)
from ..v6_recovery_ledger import (
    PARTIAL_BATCH_REASONS,
    SERVICE_SETUP_EVIDENCE,
    SERVICE_SETUP_FAILURE,
    canonical_sha256,
)
from ..v6_transport import DualCredentialGitHubClient, DualCredentialTransport
from .decision_scoping import (
    V6_FINDING_CLASSIFICATION,
    _batch_prior_findings,
    _compute_inventory_budget_cap,
    _format_batch_prior_instructions,
    _load_trusted_configuration,
    _merge_batch_results,
    _pad_sizing_instructions,
    _prior_findings_for_paths,
    _resolve_batch_inventory_budget,
    _review_result_to_unresolved_payload,
    _shrink_inventory_budget,
    _targeted_diff_evidence,
    scope_v6_batch_result_to_paths,
    v6_provider_settings,
)
from .git_inventory import (
    _build_authoritative_inventory_and_diffs,
    _compute_hunk_id,
    _extract_compare_files_summary,
    _fetch_compare_and_merge_base,
    _fetch_compare_diff_records,
    _resolve_trusted_v6_stages,
    compute_trusted_policy_and_config_digests,
    verify_live_pr_head,
)
from .models import (
    _LOGGER,
    _MIN_BATCH_INVENTORY_BYTES,
    _PROBE_DIFF_TEXT,
    _REAL_REVIEW_SERVICE,
    DEFAULT_BATCH_MAX_FILES,
    DEFAULT_BATCH_MAX_HUNKS,
    V6DiffUnit,
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    V6PartialBatchError,
    V6PlannedBatch,
    V6ReadOnlyAnalysisStage,
    _facade,
    _is_40_hex,
    _ReadOnlyAppTransport,
)


def prepare_v6_fresh_analysis_context(
    *,
    owner: str,
    repo: str,
    pull_request: int,
    head_sha: str,
    workflow_token_transport: DualCredentialTransport,
    repository_id: int | None = None,
    event: GitHubEventKind = GitHubEventKind.PULL_REQUEST,
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC,
    granted_scopes: Collection[str] = (),
    policy_root: Path | None = None,
    policy_commit: str | None = None,
    provider: str | None = None,
    model: str | None = None,
    provider_base_url: str | None = None,
    allow_custom_endpoint: bool = False,
    is_ghec: bool = False,
    clock: Callable[[], float] = time.time,
    batch_max_bytes: int | None = None,
    batch_max_files: int = DEFAULT_BATCH_MAX_FILES,
    batch_max_hunks: int = DEFAULT_BATCH_MAX_HUNKS,
    batch_prompt_bytes: int | None = None,
    instructions: str | None = None,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
    on_stage: Callable[[V6ReadOnlyAnalysisStage], None] | None = None,
    include_prior_findings: bool = True,
) -> V6FreshAnalysisContext:
    """Build prompt-budgeted batches from verified ancestry and inventory.

    Explicit read-only rescans skip the prior finding ledger so the returned
    context has no prior findings or instructions derived from them.
    """

    # Mypy checks each literal stage label against V6ReadOnlyAnalysisStage.
    record_stage: Callable[[V6ReadOnlyAnalysisStage], None] = on_stage or (
        lambda _stage: None
    )
    record_stage("pr_metadata")
    read_client = DualCredentialGitHubClient(
        workflow_token_transport=workflow_token_transport,
        broker_app_transport=_ReadOnlyAppTransport(),
        is_ghec=is_ghec,
    )

    pr_body = verify_live_pr_head(
        owner=owner,
        repo=repo,
        pull_request=pull_request,
        expected_head_sha=head_sha,
        workflow_token_transport=workflow_token_transport,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        is_ghec=is_ghec,
        clock=clock,
    )
    raw_title = pr_body.get("title")
    pr_title = raw_title if isinstance(raw_title, str) and raw_title.strip() else None
    base_info = pr_body.get("base")
    base_repo = base_info.get("repo") if isinstance(base_info, Mapping) else None
    history_repo_id = base_repo.get("id") if isinstance(base_repo, Mapping) else None
    raw_base_sha = base_info.get("sha") if isinstance(base_info, Mapping) else None
    if not _is_40_hex(raw_base_sha):
        raise ReviewInputError(
            f"PR metadata missing 40-hex base.sha for {owner}/{repo}#{pull_request}",
            diagnostic="v6_pr_metadata_invalid",
        )
    base_sha = str(raw_base_sha)

    record_stage("merge_base")
    merge_base_sha, compare_json, compare_too_large = _fetch_compare_and_merge_base(
        read_client=read_client,
        owner=owner,
        repo=repo,
        base_sha=base_sha,
        head_sha=head_sha,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        clock=clock,
    )

    compare_files_by_path, compare_files_complete, compare_files_truncated = (
        _extract_compare_files_summary(
            compare_json, compare_too_large=compare_too_large
        )
    )
    compare_diff_records_by_path = _fetch_compare_diff_records(
        read_client=read_client,
        owner=owner,
        repo=repo,
        base_sha=base_sha,
        head_sha=head_sha,
        compare_files_complete=compare_files_complete,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        clock=clock,
    )

    record_stage("diff_inventory")
    try:
        text_diffs, file_inventory = _build_authoritative_inventory_and_diffs(
            read_client=read_client,
            owner=owner,
            repo=repo,
            merge_base_sha=merge_base_sha,
            head_sha=head_sha,
            compare_files_by_path=compare_files_by_path,
            compare_diff_records_by_path=compare_diff_records_by_path,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            clock=clock,
            pull_request=pull_request,
            expected_base_sha=base_sha,
            allow_pr_files_rename_fallback=(
                compare_too_large or compare_json is None or compare_files_truncated
            ),
            fail_closed_on_pr_files_error=False,
        )
    except ReviewInputError as exc:
        if exc.diagnostic != "v6_github_response_incomplete":
            raise
        # Recovery persists inventory failures with the operation's prior call count.
        raise V6FreshAnalysisError(
            "v6_diff_inventory_incomplete", str(exc), provider_calls=0
        ) from exc

    if not text_diffs and not file_inventory:
        raise ReviewInputError(
            f"PR diff is empty or unreadable for {owner}/{repo}#{pull_request}",
            diagnostic="v6_empty_pr_diff",
        )

    record_stage("provider_setup")
    configuration = _load_trusted_configuration(policy_root)
    mirror_repository: Path | None = None
    mirror_rules: tuple[GeneratedMirrorRule, ...] = ()
    if (
        policy_root is not None
        and policy_commit is not None
        and _is_40_hex(policy_commit)
    ):
        try:
            top = subprocess.run(
                ["git", "-C", str(policy_root), "rev-parse", "--show-toplevel"],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired):
            top = None
        if top is not None and top.returncode == 0 and top.stdout.strip():
            mirror_repository = Path(top.stdout.rstrip("\r\n"))
            mirror_rules = load_pinned_mirror_rules(
                mirror_repository, policy_root / DEFAULT_CONFIG_FILENAME, policy_commit
            )
    from ..v6_exception_policy import eligible_repository_change

    exception_eligible = (
        configuration.decision.verdict_mode == "enforce"
        and eligible_repository_change(pr_body, file_inventory, repository_id)
    )
    resolved_stages = _resolve_trusted_v6_stages(configuration, policy_root=policy_root)
    plan, settings = v6_provider_settings(
        configuration,
        provider=provider,
        model=model,
        provider_base_url=provider_base_url,
        allow_custom_endpoint=allow_custom_endpoint,
        stages=resolved_stages,
    )
    configuration = replace(configuration, decision=plan.decision)
    real_decision = plan.decision
    if real_decision.verdict_mode == "shadow" or (
        real_decision.verdict_mode == "enforce" and not exception_eligible
    ):
        real_decision = real_decision.legacy_configuration()
    registry = _facade().default_registry()
    review_provider, stage_providers = _facade().bind_stage_providers(
        registry=registry,
        settings=settings,
        stages=resolved_stages,
        **plan.stage_options(),
    )
    # Share only the admitted slot. The Decision factory cannot discover another
    # credential through the runner's process environment.
    selected_key = (
        {plan.credential_env: settings.api_key}
        if real_decision.enabled
        and plan.credential_env
        and real_decision.api_key_env == plan.credential_env
        and settings.api_key
        else {}
    )
    decision_registry = _facade().default_decision_registry()
    decision_provider = decision_registry.create(real_decision, selected_key)
    equivalence = None
    if real_decision.enabled:
        equivalent_model = plan.route("finding-equivalence").model
        if equivalent_model != real_decision.model:
            equivalent = replace(real_decision, model=equivalent_model)
            equivalent_provider = decision_registry.create(equivalent, selected_key)
            if equivalent_provider is None:
                raise ReviewInputError("hosted equivalence role is unavailable")
            equivalence = (equivalent, equivalent_provider)

    def review_role(role: str) -> ReviewProvider | None:
        selected = plan.route(role)
        if (selected.model, selected.effort, selected.limits) == (
            settings.model,
            settings.reasoning_effort,
            settings.stage_limits,
        ):
            return None
        return registry.create(plan.settings_for(role, settings))

    prior_provider = review_role("prior-verification")
    # Inheriting a scoped allowance cannot enable a Decision-only verifier.
    evidence_provider = (
        review_role("evidence-verification") if real_decision.enabled else None
    )
    max_provider_calls = (
        configuration.advanced.resources.max_provider_calls
        or DEFAULT_TOTAL_WORK_MAX_PROVIDER_CALLS
    )
    review_deadline_seconds = configuration.advanced.resources.review_deadline_seconds
    budget_kwargs: dict[str, Any] = {
        "limits": DEFAULT_REVIEW_LIMITS,
        "max_provider_calls": max_provider_calls,
        "max_prompt_bytes": configuration.advanced.review_work.prompt_resource_limit(
            DEFAULT_REVIEW_LIMITS
        ),
    }
    if review_deadline_seconds is not None:
        budget_kwargs["timeout_ms"] = review_deadline_seconds * 1000
    resource_budget = ResourceBudget.create(**budget_kwargs)

    try:
        service = _facade().ReviewService(
            review_provider,
            stages=resolved_stages,
            stage_providers=stage_providers,
            work_budgets=configuration.advanced.review_work,
            budget=resource_budget,
            decision_configuration=real_decision,
            decision_provider=decision_provider,
            verification_provider=evidence_provider,
            generated_mirrors=mirror_rules,
        )
    except ReviewInputError as exc:
        # Only construction precedes review dispatch. Keep typed failures and
        # their accounting intact, and never persist arbitrary adapter messages.
        if type(exc) is not ReviewInputError:
            raise
        raise V6FreshAnalysisError(
            SERVICE_SETUP_FAILURE,
            SERVICE_SETUP_EVIDENCE,
            provider_calls=0,
        ) from None

    effective_work_budget: EffectiveWorkBudget = (
        configuration.advanced.review_work.effective(
            limits=DEFAULT_REVIEW_LIMITS,
            resource=resource_budget,
            mode="discovery",
        )
    )
    ceiling_bytes = effective_work_budget.effective_prompt_ceiling_bytes()
    if isinstance(service, _REAL_REVIEW_SERVICE):
        ceiling_bytes = service.request_window_bytes(
            ReviewRequest(diff=_PROBE_DIFF_TEXT, model=settings.model), resource_budget
        )
    prompt_ceiling_bytes = min(
        ceiling_bytes,
        effective_work_budget.batch_prompt_bytes,
        batch_prompt_bytes if batch_prompt_bytes is not None else ceiling_bytes,
    )

    policy_digest, configuration_digest = compute_trusted_policy_and_config_digests(
        configuration,
        provider_name=settings.name,
        model_name=settings.model,
        base_url=settings.base_url,
        # Historical plans fingerprinted the invocation flag even at the
        # packaged endpoint. It is identity data here, never a transport grant.
        allow_custom_endpoint=bool(allow_custom_endpoint)
        or settings.allow_custom_endpoint,
        upstream_provider=plan.upstream_provider,
        timeout_seconds=settings.timeout_seconds,
        policy_root=policy_root,
        stages=resolved_stages,
        bound_plan=plan,
    )

    mode_arg = "advisory" if configuration.github.reviews == "advisory" else None
    convergence_policy = resolve_review_convergence_policy(
        mode=mode_arg,
        quality=configuration.review.quality,
    )

    record_stage("review_context")
    combined_diff_text = "".join(text_diffs)
    combined_analysis = None
    changed_lines_map: dict[str, frozenset[int]] = {}
    deleted_lines_map: dict[str, frozenset[int]] = {}
    decision_file_hunk_ids: dict[str, tuple[str, ...]] | None = (
        {} if configuration.decision.enabled else None
    )
    parsed_decision_records: list[tuple[DiffFileRecord, tuple[str, ...]]] = []
    if combined_diff_text.strip():
        for file_diff_text in text_diffs:
            file_analysis = analyze_materialized_file_diff(file_diff_text)
            record = file_analysis.file_records[0]
            file_path = record.canonical_path
            if file_path is not None:
                ordered_ids = tuple(
                    _compute_hunk_id(file_path, hunk) for hunk in record.hunks
                )
                parsed_decision_records.append((record, ordered_ids))
                if decision_file_hunk_ids is not None:
                    # Reconciled Compare inventory IDs use document-wide ordinals.
                    # Batches use the immutable file's own ordinals before subdivision.
                    decision_file_hunk_ids[file_path] = ordered_ids
            for p, lines in file_analysis.changed_lines.items():
                changed_lines_map[p] = changed_lines_map.get(p, frozenset()) | lines
            for p, lines in file_analysis.deleted_lines.items():
                deleted_lines_map[p] = deleted_lines_map.get(p, frozenset()) | lines
        combined_analysis = _facade().analyze_diff(
            combined_diff_text,
            limits=DEFAULT_REVIEW_LIMITS,
            allow_incomplete=True,
        )

    changed_paths = tuple(
        dict.fromkeys(
            [
                *(
                    combined_analysis.changed_paths
                    if combined_analysis is not None
                    else ()
                ),
                *(
                    str(entry["path"])
                    for entry in file_inventory
                    if isinstance(entry.get("path"), str) and entry.get("path")
                ),
            ]
        )
    )

    learnings: tuple[LearningEntry, ...] = ()
    if policy_root is not None:
        learning_store = load_repository_learnings(policy_root)
        learnings = learning_store.for_paths(changed_paths)

    context_store = (
        RepositoryContextStore(policy_root) if policy_root is not None else None
    )
    symbol_cfg = configuration.advanced.context.symbol_context
    source_policy = SymbolAwareContextPolicy(enabled=False)
    context_snapshot: ContextSnapshot | None = None
    untrusted_head_sha: str | None = None
    if symbol_cfg.enabled:
        allowed_paths = symbol_cfg.allowed_paths or ("**",)
        source_policy = SymbolAwareContextPolicy(
            enabled=True,
            allowed_paths=allowed_paths,
            max_files=symbol_cfg.max_files,
            max_bytes=symbol_cfg.max_bytes,
            max_depth=symbol_cfg.max_depth,
        )
        context_snapshot = ContextSnapshot(merge_base_sha, kind="base")
        untrusted_head_sha = head_sha
    document_policy = SupplementalDocumentPolicy.from_configuration(configuration)

    default_categories = tuple(
        {cat.id: cat for stage in resolved_stages for cat in stage.categories}.values()
    )
    service_categories = getattr(service, "review_categories", None)
    review_categories = (
        service_categories
        if isinstance(service_categories, Sequence) and service_categories
        else default_categories
    )
    context_selection = build_review_context_selection(
        review_categories,
        changed_paths=changed_paths,
        learnings=learnings,
        context_store=context_store,
        source_context_policy=source_policy,
        snapshot=context_snapshot,
        changed_lines=changed_lines_map,
        diff_analysis=combined_analysis,
        document_policy=document_policy,
    )

    verified_mirrors: tuple[VerifiedMirrorAttestation, ...] = ()
    if mirror_repository is not None and policy_commit is not None and mirror_rules:
        verified_mirrors = verify_generated_mirrors(
            mirror_repository,
            rules=mirror_rules,
            base_sha=merge_base_sha,
            head_sha=head_sha,
            policy_commit=policy_commit,
            changed_paths=changed_paths,
        )

    propose_learnings = configuration.github.learning != "disabled"

    record_stage("prior_findings")
    prior_history = PriorFindingHistory()
    if include_prior_findings:
        prior_history = _facade().load_prior_finding_history(
            owner=owner,
            repo=repo,
            pull_request=pull_request,
            current_head_sha=head_sha,
            repository_id=repository_id
            or (history_repo_id if type(history_repo_id) is int else None),
            workflow_token_transport=workflow_token_transport,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            is_ghec=is_ghec,
            clock=clock,
            expected_app_id=expected_app_id,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        )
    prior_instructions = format_prior_findings_instructions(
        prior_history.prior_findings,
        prior_head_sha=prior_history.prior_head_sha,
        base_instructions=instructions,
    )
    prior_metadata = build_prior_findings_metadata(
        prior_history.prior_findings,
        prior_head_sha=prior_history.prior_head_sha,
    )

    def _measure_fn_with_instructions(
        candidate_diff: str,
        candidate_instructions: str | None,
        *,
        metadata: Mapping[str, str] | None = None,
    ) -> int:
        return _facade()._measure_prompt_bytes(
            service,
            owner=owner,
            repo=repo,
            pull_request=pull_request,
            pr_title=pr_title,
            base_sha=merge_base_sha,
            head_sha=head_sha,
            model_name=settings.model,
            instructions=candidate_instructions,
            metadata=prior_metadata if metadata is None else metadata,
            diff_text=candidate_diff,
            max_prompt_bytes=prompt_ceiling_bytes,
            learnings=learnings,
            propose_learnings=propose_learnings,
            active_category_ids=context_selection.active_category_ids,
            lens_contexts=context_selection.lens_contexts,
            source_context=context_selection.source_context,
            untrusted_head_sha=untrusted_head_sha,
            verified_mirrors=verified_mirrors,
        )

    snapshot = EvidenceSnapshot(
        repository=f"{owner}/{repo}",
        pull_request=pull_request,
        base_sha=merge_base_sha,
        head_sha=head_sha,
    )
    use_serialized_sizing = isinstance(service, _REAL_REVIEW_SERVICE) and any(
        has_primary_wire_encoder(service._provider_for_stage(stage))
        for stage in service.stages
    )
    unified_wire = use_serialized_sizing and service.work_budgets.mode == "unified"
    targeted_sizing = (
        _targeted_diff_evidence(
            snapshot,
            file_inventory,
            parsed_decision_records,
            allowed_paths=symbol_cfg.allowed_paths,
            max_diff_bytes=effective_work_budget.batch_diff_bytes,
            verified_mirrors=verified_mirrors,
        )
        if unified_wire and configuration.advanced.context.targeted_diff_evidence
        else None
    )
    original_by_path = {
        record.canonical_path: record for record, _ in parsed_decision_records
    }

    def measure_wire(
        diff_text: str,
        analysis: DiffAnalysis,
        selected_instructions: str | None,
        metadata: Mapping[str, str],
        selected_targeted: TargetedDiffEvidence | None,
    ) -> int:
        candidate = ReviewRequest(
            diff=diff_text,
            repository=f"{owner}/{repo}",
            pull_request_number=pull_request,
            title=pr_title,
            base_sha=merge_base_sha,
            head_sha=head_sha,
            model=settings.model,
            instructions=selected_instructions,
            metadata=dict(metadata),
            learnings=learnings,
            propose_learnings=propose_learnings,
            active_category_ids=context_selection.active_category_ids,
            lens_contexts=context_selection.lens_contexts,
            source_context=context_selection.source_context,
            untrusted_head_sha=untrusted_head_sha,
            verified_mirrors=verified_mirrors,
            targeted_diff_evidence=selected_targeted,
        )
        if not unified_wire:
            try:
                _, size = service.admit_legacy_batch(
                    candidate, window=prompt_ceiling_bytes
                )
            except PromptContextOverflow:
                return prompt_ceiling_bytes + 1
            return size
        partial_paths = {
            record.canonical_path
            for record in analysis.file_records
            if record.canonical_path is not None
            and record.canonical_path in original_by_path
            and record.text != original_by_path[record.canonical_path].text
        }
        return measure_discovery_request_bytes(
            service,
            candidate,
            window=prompt_ceiling_bytes,
            partial_paths=partial_paths,
            compact_summary=not real_decision.enabled,
        )

    record_stage("batch_planning")

    def inventory_limits(
        selected: tuple[PriorFinding, ...],
        prior_text: str | None,
        metadata: Mapping[str, str],
    ) -> tuple[int, int]:
        probe_prompt_bytes = _measure_fn_with_instructions(
            _PROBE_DIFF_TEXT, prior_text, metadata=metadata
        )
        base_prompt_bytes = max(
            0, probe_prompt_bytes - len(_PROBE_DIFF_TEXT.encode("utf-8"))
        )
        available_headroom = max(0, prompt_ceiling_bytes - base_prompt_bytes)
        prior_bytes = len(prior_text.encode("utf-8")) if prior_text else 0
        base_instr_bytes = len(instructions.encode("utf-8")) + 2 if instructions else 0
        max_prior_bytes = prior_bytes
        if (
            selected
            and prior_text is not None
            and "additional prior finding(s) omitted)" in prior_text
        ):
            prior_cap = base_instr_bytes + min(
                _MAX_PRIOR_INSTRUCTIONS_BYTES,
                max(0, DEFAULT_REVIEW_LIMITS.max_instructions_bytes - base_instr_bytes),
            )
            max_prior_bytes = max(prior_bytes, prior_cap)
        prior_slack = max(0, max_prior_bytes - prior_bytes)
        remaining_instr_bytes = max(
            0,
            DEFAULT_REVIEW_LIMITS.max_instructions_bytes
            - max_prior_bytes
            - (2 if max_prior_bytes else 0),
        )
        inventory_budget_bytes = _compute_inventory_budget_cap(
            prompt_ceiling_bytes=prompt_ceiling_bytes,
            available_headroom=available_headroom,
            remaining_instr_bytes=remaining_instr_bytes,
        )
        return inventory_budget_bytes, prior_slack

    inventory_budget_bytes, prior_slack = inventory_limits(
        prior_history.prior_findings,
        prior_instructions,
        prior_metadata,
    )
    sizing_instructions = _pad_sizing_instructions(
        prior_instructions,
        # Preserve prior-finding authority. The inventory display is a
        # redundant, optional view of the already verified plan, not evidence
        # or a capability. Admit it only after complete required work is packed.
        target_additional_bytes=prior_slack
        + (0 if use_serialized_sizing else inventory_budget_bytes),
    )

    def _measure_fn(candidate_diff: str) -> int:
        return _measure_fn_with_instructions(candidate_diff, sizing_instructions)

    def _measure_wire_fn(candidate_diff: str) -> int:
        analysis = _facade().analyze_diff(candidate_diff)
        # Admission and dispatch both carry the complete applicable batch prior,
        # never the history of unrelated paths. Whole-PR settlement retains it.
        scoped_prior = _prior_findings_for_paths(
            prior_history.prior_findings,
            paths={
                record.canonical_path
                for record in analysis.file_records
                if record.canonical_path is not None
            },
            diff_renames=dict(analysis.renamed_paths),
            incremental_renames=prior_history.incremental_renames,
        )
        return measure_wire(
            candidate_diff,
            analysis,
            _format_batch_prior_instructions(
                scoped_prior,
                prior_head_sha=prior_history.prior_head_sha,
                base_instructions=instructions,
                required_only=unified_wire,
            ),
            build_prior_findings_metadata(
                scoped_prior, prior_head_sha=prior_history.prior_head_sha
            ),
            targeted_sizing,
        )

    try:
        primary_plan = plan_primary_diff(
            text_diffs,
            snapshot=snapshot,
            batch_max_bytes=configuration.advanced.review_work.diff_resource_limit(
                batch_max_bytes
            ),
            batch_max_files=batch_max_files,
            batch_max_hunks=batch_max_hunks,
            prompt_ceiling_bytes=prompt_ceiling_bytes,
            measure_prompt_fn=_measure_fn,
            measure_input_fn=_measure_wire_fn if use_serialized_sizing else None,
        )
    except ReviewInputError as exc:
        if exc.diagnostic == "v6_batch_partition_invalid":
            raise V6FreshAnalysisError("v6_batch_partition_invalid", str(exc)) from exc
        raise
    review_units = primary_plan.units
    sub_hunks_by_parent = primary_plan.sub_hunks_by_parent
    unsupported_by_path = primary_plan.unsupported_by_path

    # Keep the authoritative parent hunk inventory. The plan holds only admitted
    # primary IDs in batches and only unadmitted ranges in non_text_changes.
    reviewable_paths = {unit.file_path for unit in review_units}
    non_text_changes: list[dict[str, Any]] = []
    for entry in file_inventory:
        path = entry["path"]
        if path not in unsupported_by_path:
            if entry["disposition"] != "text":
                non_text_changes.append(dict(entry))
            continue
        gap = unsupported_by_path[path]
        gaps = [u.to_dict() for u in gap.unsupported_hunks]
        gap_entry = {
            **entry,
            "status": "unsupported",
            "disposition": "unsupported",
            "reason": "hunk_exceeds_review_limit"
            if gaps
            else "file_exceeds_review_limit",
            "hunk_ids": [item["hunk_id"] for item in gaps],
            "unsupported_hunks": gaps,
        }
        non_text_changes.append(gap_entry)
        entry["disposition"] = (
            "partial_text" if path in reviewable_paths else "unsupported"
        )
        # Compare numbers hunks across files. Bind these gaps to the per-file
        # parent IDs used in their batches, including parents with no fitting part.
        entry["hunk_ids"] = list(gap.parent_hunk_ids)
        entry["unsupported_hunks"] = gaps
        if entry["disposition"] == "unsupported":
            entry["status"] = "unsupported"
            entry["reason"] = gap_entry["reason"]

    planned_batches = tuple(
        V6PlannedBatch.from_planned_batch(batch) for batch in primary_plan.batches
    )

    def _finalize_batch_prompt_bytes(
        cap_bytes: int,
        selected: tuple[PriorFinding, ...],
        partition: tuple[V6PlannedBatch, ...],
        *,
        prior_head_sha: str | None = None,
    ) -> tuple[tuple[V6PlannedBatch, ...], int]:
        effective_prior_head_sha = (
            prior_history.prior_head_sha if prior_head_sha is None else prior_head_sha
        )
        updated: list[V6PlannedBatch] = []
        max_excess = 0
        for batch_idx, batch in enumerate(partition):
            batch_instructions = _facade().build_v6_batch_instructions(
                context_instructions=instructions,
                prior_findings=selected,
                prior_head_sha=effective_prior_head_sha,
                incremental_renames=prior_history.incremental_renames,
                inventory=file_inventory,
                planned_batches=partition,
                batch=batch,
                batch_index=batch_idx,
                max_inventory_bytes=cap_bytes,
                required_prior_instructions_only=unified_wire,
            )
            batch_metadata = None
            if use_serialized_sizing:
                batch_metadata = build_prior_findings_metadata(
                    _batch_prior_findings(
                        selected,
                        batch,
                        prior_history.incremental_renames,
                    ),
                    prior_head_sha=effective_prior_head_sha,
                )
            measured_bytes = _measure_fn_with_instructions(
                batch.diff_text, batch_instructions, metadata=batch_metadata
            )
            measured_input = measured_bytes
            if batch_metadata is not None:
                measured_input = measure_wire(
                    batch.diff_text,
                    _facade().analyze_diff(batch.diff_text),
                    batch_instructions,
                    batch_metadata,
                    targeted_sizing,
                )
                if not unified_wire:
                    measured_input = max(measured_input, measured_bytes)
            if measured_input > prompt_ceiling_bytes:
                max_excess = max(max_excess, measured_input - prompt_ceiling_bytes)
            updated.append(
                replace(
                    batch,
                    prompt_bytes=measured_bytes,
                    input_window_bytes=prompt_ceiling_bytes if unified_wire else None,
                    sized_request_bytes=(
                        measured_input
                        if unified_wire and measured_input <= prompt_ceiling_bytes
                        else None
                    ),
                )
            )
        return tuple(updated), max_excess

    def size_partition(
        selected: tuple[PriorFinding, ...],
        partition: tuple[V6PlannedBatch, ...],
        inventory_budget_bytes: int,
        *,
        prior_head_sha: str | None = None,
    ) -> tuple[tuple[V6PlannedBatch, ...], int]:
        if not partition:
            return (), inventory_budget_bytes
        finalized_batches, max_excess = _finalize_batch_prompt_bytes(
            inventory_budget_bytes,
            selected,
            partition,
            prior_head_sha=prior_head_sha,
        )
        for _ in range(4):
            if max_excess <= 0 or inventory_budget_bytes <= 0:
                break
            if use_serialized_sizing:
                # The pure sizing probe reports a bound on rejected frames,
                # not their exact excess. Test a shorter display instead of
                # subtracting the synthetic one-byte overflow marker.
                inventory_budget_bytes //= 2
                if inventory_budget_bytes < _MIN_BATCH_INVENTORY_BYTES:
                    inventory_budget_bytes = 0
            else:
                inventory_budget_bytes = _shrink_inventory_budget(
                    inventory_budget_bytes, max_excess
                )
            finalized_batches, max_excess = _finalize_batch_prompt_bytes(
                inventory_budget_bytes,
                selected,
                partition,
                prior_head_sha=prior_head_sha,
            )
        if max_excess > 0 and inventory_budget_bytes > 0:
            inventory_budget_bytes = 0
            finalized_batches, max_excess = _finalize_batch_prompt_bytes(
                0,
                selected,
                partition,
                prior_head_sha=prior_head_sha,
            )
        if use_serialized_sizing and max_excess > 0:
            raise V6FreshAnalysisError(
                "v6_primary_wire_plan_unfit",
                "The final required primary request does not fit the wire window.",
                provider_calls=0,
            )
        return finalized_batches, inventory_budget_bytes

    planned_batches, inventory_budget_bytes = size_partition(
        prior_history.prior_findings,
        planned_batches,
        inventory_budget_bytes,
    )

    def measure_retained_priors(
        selected: tuple[PriorFinding, ...],
        partition: tuple[V6PlannedBatch, ...],
        *,
        prior_head_sha: str | None = None,
    ) -> tuple[V6PlannedBatch, ...]:
        # Reconstruct the historical partition from the exact current diff and
        # historical prior inputs under the unchanged request ceiling, never
        # copying original sizes, relaxing the ceiling, or restoring live priors.
        effective_prior_head_sha = (
            prior_history.prior_head_sha if prior_head_sha is None else prior_head_sha
        )
        prior_text = format_prior_findings_instructions(
            selected,
            prior_head_sha=effective_prior_head_sha,
            base_instructions=instructions,
        )
        metadata = build_prior_findings_metadata(
            selected, prior_head_sha=effective_prior_head_sha
        )
        cap, slack = inventory_limits(selected, prior_text, metadata)
        selected_sizing_instructions = _pad_sizing_instructions(
            prior_text,
            target_additional_bytes=slack + (0 if use_serialized_sizing else cap),
        )

        def _selected_measure_fn(candidate_diff: str) -> int:
            return _measure_fn_with_instructions(
                candidate_diff,
                selected_sizing_instructions,
                metadata=metadata,
            )

        def _selected_measure_wire_fn(candidate_diff: str) -> int:
            analysis = _facade().analyze_diff(candidate_diff)
            scoped_prior = _prior_findings_for_paths(
                selected,
                paths={
                    record.canonical_path
                    for record in analysis.file_records
                    if record.canonical_path is not None
                },
                diff_renames=dict(analysis.renamed_paths),
                incremental_renames=prior_history.incremental_renames,
            )
            return measure_wire(
                candidate_diff,
                analysis,
                _format_batch_prior_instructions(
                    scoped_prior,
                    prior_head_sha=effective_prior_head_sha,
                    base_instructions=instructions,
                    required_only=unified_wire,
                ),
                build_prior_findings_metadata(
                    scoped_prior, prior_head_sha=effective_prior_head_sha
                ),
                targeted_sizing,
            )

        try:
            rebuilt_plan = plan_primary_diff(
                text_diffs,
                snapshot=snapshot,
                batch_max_bytes=configuration.advanced.review_work.diff_resource_limit(
                    batch_max_bytes
                ),
                batch_max_files=batch_max_files,
                batch_max_hunks=batch_max_hunks,
                prompt_ceiling_bytes=prompt_ceiling_bytes,
                measure_prompt_fn=_selected_measure_fn,
                measure_input_fn=(
                    _selected_measure_wire_fn if use_serialized_sizing else None
                ),
            )
        except ReviewInputError as exc:
            if exc.diagnostic == "v6_batch_partition_invalid":
                raise V6FreshAnalysisError(
                    "v6_batch_partition_invalid", str(exc)
                ) from exc
            raise
        if rebuilt_plan.unsupported_by_path:
            raise V6FreshAnalysisError(
                "v6_primary_wire_plan_unfit",
                "The reconstructed historical primary plan has unsupported ranges.",
                provider_calls=0,
            )
        rebuilt_batches = tuple(
            V6PlannedBatch.from_planned_batch(batch) for batch in rebuilt_plan.batches
        )
        return size_partition(
            selected,
            rebuilt_batches,
            cap,
            prior_head_sha=effective_prior_head_sha,
        )[0]

    inventory_tuple = tuple(dict(entry) for entry in file_inventory)
    inventory_sha256 = canonical_sha256(inventory_tuple)
    all_expected_hunk_ids = tuple(u.hunk_id for u in review_units)
    combined_diff_sha256 = hashlib.sha256(
        combined_diff_text.encode("utf-8")
    ).hexdigest()
    has_unsupported = any(
        entry.get("disposition") in {"partial_text", "unsupported", "binary"}
        for entry in inventory_tuple
    )

    decision_file_evidence = build_authenticated_file_evidence_index(
        base_sha=merge_base_sha,
        head_sha=head_sha,
        file_records=parsed_decision_records,
        inventory=inventory_tuple,
        fragment_units=[
            (
                u.hunk_id,
                u.parent_hunk_id,
                u.sub_hunk_index,
                u.sub_hunk_count,
                u.patch_text,
            )
            for u in review_units
            if u.is_fragment
        ],
    )

    context = V6FreshAnalysisContext(
        targeted_diff_evidence=(
            _targeted_diff_evidence(
                snapshot,
                inventory_tuple,
                parsed_decision_records,
                allowed_paths=symbol_cfg.allowed_paths,
                max_diff_bytes=effective_work_budget.batch_diff_bytes,
                verified_mirrors=verified_mirrors,
            )
            if configuration.advanced.review_work.mode == "unified"
            and configuration.advanced.context.targeted_diff_evidence
            else None
        ),
        exception_eligible=exception_eligible,
        owner=owner,
        repo=repo,
        repository_id=repository_id,
        pull_request=pull_request,
        pr_title=pr_title,
        base_sha=base_sha,
        merge_base_sha=merge_base_sha,
        head_sha=head_sha,
        inventory_sha256=inventory_sha256,
        inventory=inventory_tuple,
        decision_file_hunk_ids=decision_file_hunk_ids,
        decision_file_evidence=decision_file_evidence,
        non_text_changes=tuple(non_text_changes),
        policy_digest=policy_digest,
        configuration_digest=configuration_digest,
        max_provider_calls=max_provider_calls,
        planned_batches=planned_batches,
        discovery_hunk_records=_discovery_hunk_records(review_units, planned_batches),
        discovery_hunk_fragments=_discovery_hunk_fragments(
            review_units, planned_batches
        ),
        all_expected_hunk_ids=all_expected_hunk_ids,
        sub_hunks_by_parent=sub_hunks_by_parent,
        combined_diff_sha256=combined_diff_sha256,
        provider_name=settings.name,
        model_name=settings.model,
        service=service,
        prior_verification=(
            (prior_provider, plan.route("prior-verification").model)
            if prior_provider is not None
            else None
        ),
        equivalence=equivalence,
        instructions=instructions,
        has_unsupported=has_unsupported,
        review_deadline_seconds=review_deadline_seconds,
        learnings=learnings,
        propose_learnings=propose_learnings,
        active_category_ids=context_selection.active_category_ids,
        lens_contexts=context_selection.lens_contexts,
        source_context=context_selection.source_context,
        untrusted_head_sha=untrusted_head_sha,
        verified_mirrors=verified_mirrors,
        review_quality=convergence_policy.quality,
        review_mode=convergence_policy.mode,
        changed_lines=changed_lines_map,
        deleted_lines=deleted_lines_map,
        prior_head_sha=prior_history.prior_head_sha,
        prior_findings=prior_history.prior_findings,
        resolved_prior_findings=prior_history.resolved_prior_findings,
        incremental_changed_paths=prior_history.incremental_changed_paths,
        incremental_changed_lines=prior_history.incremental_changed_lines,
        incremental_deleted_lines=prior_history.incremental_deleted_lines,
        incremental_removed_paths=prior_history.incremental_removed_paths,
        incremental_diff_text=prior_history.incremental_diff_text,
        incremental_diff_covered_paths=prior_history.incremental_diff_covered_paths,
        incremental_renames=prior_history.incremental_renames,
        batch_inventory_max_bytes=inventory_budget_bytes,
        request_window_bytes=prompt_ceiling_bytes if unified_wire else None,
        measure_retained_priors=(
            measure_retained_priors
            if unified_wire
            and event == GitHubEventKind.ISSUE_COMMENT
            and (prior_history.prior_head_sha or prior_history.resolved_prior_findings)
            else None
        ),
        legacy_prompt_ceiling_bytes=(
            prompt_ceiling_bytes if use_serialized_sizing and not unified_wire else None
        ),
        provider_call_reserve=(
            configuration.advanced.resources.provider_call_reserve
            if unified_wire
            else 0
        ),
    )
    if exception_eligible:
        from review_sensei.review_decision_evidence import DecisionEvidenceSession

        from ..v6_decision_evidence_fetch import make_v6_decision_evidence_fetcher

        fetcher = make_v6_decision_evidence_fetcher(
            context=context,
            workflow_token_transport=workflow_token_transport,
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            is_ghec=is_ghec,
            clock=clock,
            allowed_paths=configuration.advanced.context.symbol_context.allowed_paths
            or ("**",),
        )
        return replace(
            context,
            evidence_session=DecisionEvidenceSession(real_decision, fetcher, head_sha),
        )
    return context


def _run_budgeted_discovery(
    service: ReviewService,
    request: ReviewRequest,
    budget: ResourceBudget,
    *,
    wall_clock_ms: Callable[[], int] | None = None,
    outer_deadline_ms: int | None = None,
    stage_usage: dict[str, tuple[int, int]] | None = None,
) -> ReviewRun:
    # Unified discovery already intersects these allowances on entry. Bind the
    # same effective budget and absolute deadline to every remaining-work pass.
    remaining_chunks = {
        stage.name: request.work_budget.max_chunks for stage in service.stages
    }
    tracker = ResourceBudgetTracker(
        replace(
            budget,
            max_provider_calls=min(
                budget.max_provider_calls, request.work_budget.max_provider_calls
            ),
        ),
        remaining_discovery_chunks=remaining_chunks,
    )
    if stage_usage is not None:
        tracker.stage_usage = stage_usage
    prior = None
    while True:
        before_calls = tracker.provider_calls
        run = service.run(
            request,
            tracker=tracker,
            prior_partial=prior,
            **decision_deadline_run_kwargs(
                service.run,
                wall_clock_ms=wall_clock_ms,
                outer_deadline_ms=outer_deadline_ms,
            ),
        )
        result = run.result
        has_receipt = result is not None and result.bounded_work_receipt is not None
        verified = run.outcome.provider_calls == tracker.provider_calls
        if result is not None and has_receipt:
            verified = (
                verified
                and run.analysis_accounted
                and matches_discovery_receipt(result, tracker)
            )
        if prior is not None and result is not None:
            terminal_no_progress = (
                result.review_status == "partial"
                and not has_receipt
                and run.outcome.diagnostic == "no-progress"
            )
            minimum_calls = before_calls if terminal_no_progress else before_calls + 1
            verified = (
                verified
                and run.analysis_accounted
                and tracker.provider_calls >= minimum_calls
                and matches_remaining_coverage(
                    prior, result, expect_progress=not terminal_no_progress
                )
            )
        if not verified:
            raise V6FreshAnalysisError(
                "v6_batch_continuation_unverified",
                provider_calls=tracker.provider_calls,
            )
        if result is None or not has_receipt:
            return run
        assert result.coverage is not None
        inventory, reviewed = coverage_units(result.coverage)
        if (
            not reviewed
            or reviewed == inventory
            or tracker.provider_calls >= tracker.budget.max_provider_calls
            or tracker.remaining_seconds() <= 0
        ):
            return run
        if 0 in remaining_chunks.values():
            return replace(run, pending_reasons=("discovery-chunk-limit",))
        prior = result


def _discovery_hunk_records(
    units: Sequence[V6DiffUnit], batches: Sequence[V6PlannedBatch]
) -> dict[str, tuple[str, ...]]:
    fragment_paths = {
        unit.hunk_id: unit.file_path for unit in units if unit.is_fragment
    }
    if not fragment_paths:
        return {}
    result = {}
    for batch in batches:
        paths = {
            fragment_paths[unit_id]
            for unit_id in batch.primary_hunk_ids
            if unit_id in fragment_paths
        }
        if not paths or len(batch.primary_hunk_ids) < 2:
            continue
        # The packer can emit several sections for one file, including intact
        # hunks next to fragments. Bind only those sections, including their headers.
        records = _facade().analyze_diff(batch.diff_text).file_records
        counts = Counter(r.canonical_path for r in records)
        digests = tuple(
            hashlib.sha256(r.text.encode("utf-8")).hexdigest()
            for r in records
            if r.canonical_path in paths and counts[r.canonical_path] > 1
        )
        if digests:
            result[batch.diff_sha256] = digests
    return result


def _discovery_hunk_fragments(
    units: Sequence[V6DiffUnit], batches: Sequence[V6PlannedBatch]
) -> dict[str, tuple[tuple[str, HunkFragment], ...]]:
    proofs = {
        unit.hunk_id: (
            hashlib.sha256(unit.patch_text.encode("utf-8")).hexdigest(),
            unit.fragment,
        )
        for unit in units
        if unit.fragment is not None
    }
    return {
        batch.diff_sha256: tuple(
            proofs[identity]
            for identity in batch.primary_hunk_ids
            if identity in proofs
        )
        for batch in batches
    }


def _decision_whole_diff_paths(
    inventory: tuple[dict[str, Any], ...],
    batch: V6PlannedBatch,
    file_hunk_ids: Mapping[str, tuple[str, ...]] | None,
) -> tuple[str, ...] | None:
    """Admit file-level decisions only over complete original diff hunks."""
    admitted: set[str] = set()
    primary = frozenset(batch.primary_hunk_ids)
    batch_paths = frozenset(batch.paths)
    for entry in inventory:
        if entry.get("path") not in batch_paths or entry.get("disposition") != "text":
            continue
        path = entry["path"]
        if file_hunk_ids is None:
            # Preserve the request scope bound into existing discovery checkpoints.
            required = entry.get("hunk_ids")
            complete = required and primary.issuperset(required)
        else:
            # _compute_hunk_id appends the final "#h" after the entire path.
            # Keep fragment suffixes and multiplicity when matching the originals.
            present = tuple(
                hunk_id
                for hunk_id in batch.primary_hunk_ids
                if hunk_id.rpartition("#h")[0] == path
            )
            complete = bool(present) and present == file_hunk_ids.get(path)
        if complete:
            admitted.add(path)
            if entry.get("previous_path") in batch.alias_paths:
                admitted.add(entry["previous_path"])
    return (
        None
        if admitted == batch_paths.union(batch.alias_paths)
        else tuple(sorted(admitted))
    )


def execute_v6_batch(
    context: V6FreshAnalysisContext,
    batch: V6PlannedBatch,
    *,
    remaining_provider_calls: int,
    window: BatchWindow | None = None,
    outer_deadline_ms: int | None = None,
    stage_usage: dict[str, tuple[int, int]] | None = None,
) -> tuple[ReviewResult, int]:
    """Execute one planned batch against the configured ``ReviewService`` within budget."""

    if remaining_provider_calls < 1:
        raise V6FreshAnalysisError(
            "review_provider_call_budget_exhausted",
            "review-wide provider call budget exhausted before batch dispatch",
            provider_calls=0,
        )
    batch_prior = _batch_prior_findings(
        context.prior_findings, batch, context.incremental_renames or {}
    )
    prior_instructions = _format_batch_prior_instructions(
        batch_prior,
        prior_head_sha=context.prior_head_sha,
        base_instructions=context.instructions,
        required_only=context.primary_input_window_bytes is not None,
    )
    batch_index = next(
        (
            idx
            for idx, planned_batch in enumerate(context.planned_batches)
            if planned_batch.batch_id == batch.batch_id
        ),
        0,
    )
    if context.targeted_diff_evidence is not None and (
        not context.planned_batches or batch != context.planned_batches[batch_index]
    ):
        raise V6FreshAnalysisError("v6_targeted_diff_batch_mismatch", provider_calls=0)
    max_inventory_bytes = _resolve_batch_inventory_budget(
        context,
        batch,
        prior_instructions=prior_instructions,
        batch_index=batch_index,
    )
    batch_instructions = _facade().build_v6_batch_instructions(
        context_instructions=context.instructions,
        prior_findings=context.prior_findings,
        prior_head_sha=context.prior_head_sha,
        incremental_renames=context.incremental_renames,
        inventory=context.inventory,
        planned_batches=context.planned_batches,
        batch=batch,
        batch_index=batch_index,
        max_inventory_bytes=max_inventory_bytes,
        required_prior_instructions_only=context.primary_input_window_bytes is not None,
    )
    batch_metadata = build_prior_findings_metadata(
        batch_prior,
        prior_head_sha=context.prior_head_sha,
    )
    source_digest = hashlib.sha256(batch.diff_text.encode("utf-8")).hexdigest()
    # Anchor the plan to the operation, never to a transient remaining window.
    # The tracker separately intersects the remaining calls and absolute deadline.
    work_budget = DEFAULT_TOTAL_WORK_BUDGET
    if (
        context.budgeted_discovery
        and context.max_provider_calls > work_budget.max_provider_calls
    ):
        work_budget = replace(
            work_budget,
            max_provider_calls=context.max_provider_calls,
            max_chunks=context.max_provider_calls,
        )
    req = ReviewRequest(
        work_budget=work_budget,
        diff=batch.diff_text,
        targeted_diff_evidence=context.targeted_diff_evidence,
        repository=f"{context.owner}/{context.repo}",
        pull_request_number=context.pull_request,
        title=context.pr_title,
        base_sha=context.merge_base_sha,
        head_sha=context.head_sha,
        model=context.model_name,
        instructions=batch_instructions,
        metadata=batch_metadata,
        learnings=context.learnings,
        propose_learnings=context.propose_learnings,
        active_category_ids=context.active_category_ids,
        lens_contexts=context.lens_contexts,
        source_context=context.source_context,
        untrusted_head_sha=context.untrusted_head_sha,
        verified_mirrors=context.verified_mirrors,
        decision_whole_diff_paths=_decision_whole_diff_paths(
            context.inventory, batch, context.decision_file_hunk_ids
        ),
        discovery_hunk_fragments=context.discovery_hunk_fragments.get(
            source_digest, ()
        ),
        discovery_hunk_record_digests=context.discovery_hunk_records.get(
            source_digest, ()
        ),
    )
    if hasattr(context.service, "run") and callable(context.service.run):
        budget_kwargs: dict[str, Any] = {
            "limits": DEFAULT_REVIEW_LIMITS,
            "max_provider_calls": remaining_provider_calls,
        }
        if context.review_deadline_seconds is not None:
            budget_kwargs["timeout_ms"] = context.review_deadline_seconds * 1000
        if outer_deadline_ms is not None:
            remaining_ms = outer_deadline_ms - int(_facade().time.time() * 1000)
            if remaining_ms <= 0:
                raise V6FreshAnalysisError("deadline_exceeded", provider_calls=0)
            budget_kwargs["timeout_ms"] = min(
                remaining_ms,
                budget_kwargs.get("timeout_ms", DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS),
            )
        service_budget = getattr(context.service, "budget", None)
        if isinstance(service_budget, ResourceBudget):
            budget_kwargs["max_prompt_bytes"] = service_budget.max_prompt_bytes
            budget_kwargs["max_output_bytes"] = service_budget.max_output_bytes
            if context.request_window_bytes is not None:
                budget_kwargs["max_retry_attempts"] = service_budget.max_retry_attempts
        if (
            batch.input_window_bytes is not None
            and batch.input_window_bytes != context.request_window_bytes
        ):
            raise V6FreshAnalysisError(
                "v6_batch_request_window_mismatch", provider_calls=0
            )
        dispatch_ceiling = (
            context.request_window_bytes
            if context.request_window_bytes is not None
            else context.legacy_prompt_ceiling_bytes
        )
        if dispatch_ceiling is not None:
            budget_kwargs["max_prompt_bytes"] = min(
                budget_kwargs.get("max_prompt_bytes", dispatch_ceiling),
                dispatch_ceiling,
            )
        budget = ResourceBudget.create(**budget_kwargs)
        if (
            context.legacy_prompt_ceiling_bytes is not None
            and any(lens.documents for lens in req.lens_contexts)
            and callable(getattr(context.service, "admit_legacy_batch", None))
        ):
            try:
                req, _ = context.service.admit_legacy_batch(
                    req, window=budget.max_prompt_bytes
                )
            except PromptContextOverflow as exc:
                raise V6FreshAnalysisError("prompt_budget", provider_calls=0) from exc
        budgeted_discovery = context.budgeted_discovery
        batch_wall_clock = (
            (lambda: int(window.now() * 1000))
            if window is not None
            else (lambda: int(_facade().time.time() * 1000))
        )
        batch_outer_deadline = outer_deadline_ms
        if window is not None:
            batch_outer_deadline = window.deadline_ms
        elif (
            batch_outer_deadline is None and context.review_deadline_seconds is not None
        ):
            batch_outer_deadline = (
                int(_facade().time.time() * 1000)
                + context.review_deadline_seconds * 1000
            )
        if (
            budgeted_discovery
            and window is not None
            and (batch.hunk_checkpoints or window.accounting is not None)
        ):
            try:
                run, calls, cause, progress = run_batch_pass(
                    context.service, req, budget, window
                )
            except BatchProgressError as exc:
                raise V6FreshAnalysisError(
                    "v6_batch_continuation_unverified", provider_calls=exc.calls
                ) from exc
            if run.result is not None and run.result.review_status == "partial":
                prefix = (
                    "v6_batch_partial"
                    if progress is not None
                    else "v6_batch_unverified"
                )
                error = V6PartialBatchError(f"{prefix}:{cause}", provider_calls=calls)
                error.progress = progress
                raise error
            # The tracker includes the prior checkpoint's charge. The dispatch
            # record owns exactly the new increment.
            run = replace(run, outcome=replace(run.outcome, provider_calls=calls))
        elif budgeted_discovery:
            run = _run_budgeted_discovery(
                context.service,
                req,
                budget,
                wall_clock_ms=batch_wall_clock,
                outer_deadline_ms=batch_outer_deadline,
                stage_usage=stage_usage,
            )
        else:
            tracker = (
                new_batch_tracker(budget, window)
                if window is not None and window.accounting is not None
                else None
            )
            if tracker is None and stage_usage is not None:
                tracker = ResourceBudgetTracker(budget)
                tracker.stage_usage = stage_usage
            try:
                run = context.service.run(
                    req,
                    budget=budget,
                    **({"tracker": tracker} if tracker is not None else {}),
                    **(
                        {
                            "evidence_session": context.evidence_session,
                            "candidate_namespace": batch.batch_id,
                            "finding_classification": V6_FINDING_CLASSIFICATION
                            if context.review_quality == "high-signal"
                            else None,
                            "decision_admit_primary": (
                                lambda primary: _admit_primary_for_current_policy(
                                    context, primary
                                )
                            )
                            if context.review_quality == "high-signal"
                            else None,
                            "unresolved_carried_blockers": any(
                                pf.blocks_approval or pf.needs_human
                                for pf in context.prior_findings
                            ),
                        }
                        if context.exception_eligible
                        else {}
                    ),
                    **decision_deadline_run_kwargs(
                        context.service.run,
                        wall_clock_ms=batch_wall_clock,
                        outer_deadline_ms=batch_outer_deadline,
                    ),
                )
            finally:
                if window is not None and tracker is not None:
                    window.record_usage(tracker, tracker.provider_calls)
        raw_calls = getattr(getattr(run, "outcome", None), "provider_calls", None)
        calls_made: int | None = (
            raw_calls if (type(raw_calls) is int and raw_calls >= 0) else None
        )
        if run.result is None or run.outcome.status in {
            "provider_failed",
            "budget_exhausted",
            "failed",
        }:
            diag = (
                getattr(run.outcome, "diagnostic", None) or "v6_batch_inference_failed"
            )
            raise V6FreshAnalysisError(
                str(diag),
                f"batch {batch.batch_id} failed during provider execution ({run.outcome.status})",
                provider_calls=calls_made,
            )
        if calls_made is None:
            raise V6FreshAnalysisError(
                "v6_batch_provider_calls_unknown",
                f"batch {batch.batch_id} completed without a valid integer outcome.provider_calls",
                provider_calls=None,
            )
        if isinstance(run, ReviewRun) and run.result.review_status == "partial":
            reason = next(
                (code for code in PARTIAL_BATCH_REASONS if code in run.pending_reasons),
                "no-progress" if run.outcome.diagnostic == "no-progress" else None,
            )
            if reason is not None:
                prefix = (
                    "v6_batch_partial"
                    if budgeted_discovery and run.analysis_accounted
                    else "v6_batch_unverified"
                )
                raise V6PartialBatchError(
                    f"{prefix}:{reason}", provider_calls=calls_made
                )
            if run.analysis_complete is False or run.pending_reasons:
                raise V6FreshAnalysisError(
                    "v6_batch_incomplete_coverage",
                    f"batch {batch.batch_id} returned incomplete analysis before decision pass",
                    provider_calls=calls_made,
                )
        scoped_result = scope_v6_batch_result_to_paths(
            run.result,
            (*batch.paths, *batch.alias_paths),
            batch_id=batch.batch_id,
            diff_text=batch.diff_text,
        )
        return scoped_result, calls_made

    res = context.service.review(req)
    scoped_res = scope_v6_batch_result_to_paths(
        res,
        (*batch.paths, *batch.alias_paths),
        batch_id=batch.batch_id,
        diff_text=batch.diff_text,
    )
    return scoped_res, 1


def is_decision_only_partial_result(result: ReviewResult) -> bool:
    """Return True when analysis covered all text hunks and only decision_pass is incomplete."""

    return (
        result.review_status == "partial"
        and result.persistence_status is None
        and (result.coverage is None or result.coverage.fully_reviewed)
        and isinstance(result.decision_pass, Mapping)
        and result.decision_pass.get("status") == "incomplete"
    )


def batch_has_complete_analysis_coverage(result: ReviewResult) -> bool:
    """Return True when a batch result established complete analysis coverage."""

    if (
        result.decision_pass
        and result.decision_pass.get("schema_version") == "2.0"
        and result.decision_pass.get("primary_complete") is not True
    ):
        return False
    return result.review_status == "complete" or is_decision_only_partial_result(result)


def verify_expected_hunks_reviewed(
    context: V6FreshAnalysisContext,
    reviewed_hunk_ids: Collection[str],
) -> None:
    """Verify every expected primary hunk/sub-hunk was covered after successful batches."""

    reviewed_set = set(reviewed_hunk_ids)
    expected: set[str] = set()
    for hid in context.all_expected_hunk_ids:
        sub_ids = context.sub_hunks_by_parent.get(hid)
        if sub_ids:
            expected.update(sub_ids)
        else:
            expected.add(hid)
    missing = sorted(expected - reviewed_set)
    if missing:
        raise V6FreshAnalysisError(
            "v6_batch_incomplete_coverage",
            f"missing reviewed coverage for expected hunk(s): {missing[:5]}",
        )


def _attach_authenticated_coverage(
    result: ReviewResult,
    context: V6FreshAnalysisContext,
    batch_results: Sequence[ReviewResult],
) -> ReviewResult:
    """Attach inventory coverage proven by completed batch hunk ids."""

    if len(batch_results) > len(context.planned_batches):
        return _coverage_construction_failure(
            result,
            ReviewInputError("batch results exceed planned batches"),
        )
    reviewed: list[str] = []
    for batch, batch_result in zip(context.planned_batches, batch_results):
        if batch_result.persistence_status is not None:
            continue
        if not batch_has_complete_analysis_coverage(batch_result):
            continue
        if (
            batch_result.coverage is not None
            and not batch_result.coverage.fully_reviewed
        ):
            continue
        primary_hunk_ids = getattr(batch, "primary_hunk_ids", ())
        if primary_hunk_ids:
            reviewed.extend(primary_hunk_ids)
    parent_ids: list[str] = []
    for batch in getattr(context, "planned_batches", ()) or ():
        raw_parents = getattr(batch, "parent_hunk_ids", None)
        if raw_parents is None and isinstance(batch, Mapping):
            raw_parents = batch.get("parent_hunk_ids")
        if not isinstance(raw_parents, Sequence) or isinstance(
            raw_parents, (str, bytes, bytearray)
        ):
            continue
        for hunk_id in raw_parents:
            if isinstance(hunk_id, str) and hunk_id and hunk_id not in parent_ids:
                parent_ids.append(hunk_id)
    try:
        coverage = build_authenticated_coverage_manifest(
            inventory=getattr(context, "inventory", ()),
            reviewed_unit_ids=reviewed,
            sub_hunks_by_parent=getattr(context, "sub_hunks_by_parent", None),
            non_text_changes=getattr(context, "non_text_changes", ()),
            batch_parent_hunk_ids=parent_ids,
        )
    except ReviewInputError as exc:
        return _coverage_construction_failure(result, exc)
    if coverage is None:
        return result
    flag = (
        result.review_status == "partial"
        and result.persistence_status is None
        and coverage_only_binary(coverage)
    )
    try:
        return replace(result, coverage=coverage, coverage_only_partial=flag)
    except ReviewInputError as exc:
        return _coverage_construction_failure(result, exc)


def _coverage_construction_failure(
    result: ReviewResult, exc: ReviewInputError
) -> ReviewResult:
    text = str(exc)
    if result.persistence_status == "capacity-exceeded":
        return result
    if "size limit" in text or "too many" in text or "capacity" in text:
        return replace(
            result,
            review_status="partial",
            persistence_status="capacity-exceeded",
            coverage=None,
            coverage_only_partial=False,
        )
    return result


def _merge_and_admit_batch_results(
    context: V6FreshAnalysisContext,
    batch_results: Sequence[ReviewResult],
    *,
    limits: ReviewLimits | None = None,
) -> ReviewResult:
    if len(batch_results) != len(context.planned_batches):
        raise V6FreshAnalysisError(
            "v6_batch_incomplete_coverage",
            f"expected {len(context.planned_batches)} batch result(s), got {len(batch_results)}",
        )
    svc_limits = getattr(context.service, "limits", None)
    effective_limits = (
        limits
        if limits is not None
        else (
            svc_limits
            if isinstance(svc_limits, ReviewLimits)
            else DEFAULT_REVIEW_LIMITS
        )
    )
    scoped_batch_results: Sequence[ReviewResult] = tuple(
        scope_v6_batch_result_to_paths(
            res,
            (*batch.paths, *batch.alias_paths),
            batch_id=batch.batch_id,
            diff_text=batch.diff_text,
        )
        for batch, res in zip(context.planned_batches, batch_results, strict=True)
    )
    if context.review_quality == "high-signal":
        unique_comments = {
            (c.path, c.line, c.side, c.body.strip())
            for res in scoped_batch_results
            for c in res.comments
        }
        if len(unique_comments) > effective_limits.max_comments:
            scoped_batch_results = tuple(
                _admit_primary_for_current_policy(context, res)
                for res in scoped_batch_results
            )

    merged_result = _merge_batch_results(
        scoped_batch_results,
        provider_name=context.provider_name,
        model_name=context.model_name,
        has_unsupported=context.has_unsupported,
        limits=effective_limits,
    )
    admitted = _admit_primary_for_current_policy(context, merged_result)
    return _attach_authenticated_coverage(
        admitted,
        context,
        scoped_batch_results,
    )


def _admit_primary_for_current_policy(
    context: V6FreshAnalysisContext, merged_result: ReviewResult
) -> ReviewResult:
    """Identical trusted admission before the decision lane and at publication."""
    if context.review_quality == "high-signal":
        mode_arg = "advisory" if context.review_mode == "advisory" else None
        convergence_policy = resolve_review_convergence_policy(
            mode=mode_arg,
            quality=context.review_quality,
        )
        changed_paths = tuple(
            dict.fromkeys(
                str(entry["path"])
                for entry in context.inventory
                if isinstance(entry.get("path"), str) and entry.get("path")
            )
        )
        merged_result = admit_review_result(
            merged_result,
            convergence_policy,
            changed_paths=changed_paths,
            changed_lines=context.changed_lines,
            deleted_lines=context.deleted_lines,
        )
        merged_result = bind_review_verdict(merged_result, policy=convergence_policy)
    return merged_result


def _unsupported_context_paths(context: V6FreshAnalysisContext) -> set[str]:
    return {
        str(entry["path"])
        for entry in context.non_text_changes
        if entry.get("disposition") in {"unsupported", "binary"}
        and isinstance(entry.get("path"), str)
    }


def merge_and_admit_v6_batch_results(
    context: V6FreshAnalysisContext,
    batch_results: Sequence[ReviewResult],
) -> ReviewResult:
    """Merge verified per-batch ``ReviewResult``s and apply admission/verdict binding once."""

    return _facade()._merge_and_admit_batch_results(context, batch_results)


def verify_context_carried_forward_fixes(
    context: V6FreshAnalysisContext,
    *,
    merged_result: ReviewResult,
    batch_results: Sequence[ReviewResult] = (),
    remaining_provider_calls: int,
    timeout_seconds: float | None = None,
    total_input_limit: int | None = None,
    total_output_limit: int = MAX_TOTAL_OUTPUT_BYTES,
    tracker: ResourceBudgetTracker | None = None,
) -> tuple[dict[str, PriorFindingResolution], int]:
    """Use the shared remaining allowance for verification and semantic association."""
    from ..v6_exception_policy import has_open_link_candidate

    partial_link_only = (
        merged_result.review_status == "partial"
        and context.exception_eligible
        and not context.has_unsupported
        and has_open_link_candidate(merged_result, context.head_sha)
    )
    exact_partial = _has_exact_prior_thread_fix_scope(
        context, merged_result, batch_results
    )
    if not context.prior_findings or (
        merged_result.review_status != "complete"
        and not (partial_link_only or exact_partial)
    ):
        return {}, 0
    if remaining_provider_calls <= 0 and (
        tracker is None or tracker.count_decision_api_against_call_limit
    ):
        _LOGGER.info(
            "v6 carried-forward verification skipped (reason=provider_budget_exhausted)"
        )
        return {}, 0
    started = _facade().time.monotonic()
    provider = getattr(context.service, "provider", None)
    prior_model = context.model_name
    if prior_role := getattr(context, "prior_verification", None):
        provider, prior_model = prior_role
    max_prompt_bytes = MAX_VERIFICATION_PROMPT_BYTES
    max_response_bytes = MAX_VERIFICATION_RESPONSE_BYTES
    effective_timeout = timeout_seconds
    if effective_timeout is None and context.review_deadline_seconds is not None:
        effective_timeout = float(context.review_deadline_seconds)

    service_budget = getattr(context.service, "budget", None)
    if isinstance(service_budget, ResourceBudget):
        max_prompt_bytes = min(max_prompt_bytes, service_budget.max_prompt_bytes)
        max_response_bytes = min(max_response_bytes, service_budget.max_output_bytes)
        budget_timeout = service_budget.timeout_ms / 1000.0
        effective_timeout = (
            min(effective_timeout, budget_timeout)
            if effective_timeout is not None
            else budget_timeout
        )
    if effective_timeout is not None and effective_timeout <= 0:
        return {}, 0

    if context.request_window_bytes is not None:
        max_prompt_bytes = min(max_prompt_bytes, context.request_window_bytes)
    verified, verify_calls = verify_carried_forward_prior_findings(
        head_sha=context.head_sha,
        prior_head_sha=context.prior_head_sha,
        prior_findings=context.prior_findings,
        merged_result=merged_result,
        incremental_changed_paths=context.incremental_changed_paths,
        incremental_diff_text=context.incremental_diff_text,
        incremental_diff_covered_paths=context.incremental_diff_covered_paths,
        unsupported_paths=_unsupported_context_paths(context),
        provider=provider,
        model=prior_model,
        remaining_provider_calls=remaining_provider_calls,
        timeout_seconds=effective_timeout,
        max_prompt_bytes=max_prompt_bytes,
        max_response_bytes=max_response_bytes,
        exact_partial_thread_fixes=exact_partial,
        tracker=tracker,
        total_input_limit=total_input_limit,
        total_output_limit=total_output_limit,
    )
    if exact_partial:
        # A historical thread fix is local to its exact finding. Keep the
        # incomplete Decision result and all new claims as published, including
        # any claim presented to this narrow verifier as a possible recurrence.
        return verified, verify_calls
    remaining_seconds = (
        effective_timeout if effective_timeout is not None else 120.0
    ) - (_facade().time.monotonic() - started)
    assessments, decision_calls = assess_associations(
        context,
        merged_result,
        verified,
        remaining_calls=remaining_provider_calls - verify_calls,
        timeout_seconds=remaining_seconds,
        tracker=tracker,
        total_input_limit=total_input_limit,
        total_output_limit=total_output_limit,
        **({"partial_link_only": True} if partial_link_only else {}),
    )
    return assessments, verify_calls + decision_calls


def _has_exact_prior_thread_fix_scope(
    context: V6FreshAnalysisContext,
    result: ReviewResult,
    batch_results: Sequence[ReviewResult],
) -> bool:
    decision_pass = result.decision_pass or {}
    schema_version = decision_pass.get("schema_version")
    decision_schema_ok = schema_version in ("1.0", "1.1") or (
        schema_version == LEGACY_COMPLETENESS_SCHEMA
        and decision_pass.get("primary_complete") is True
        and decision_pass.get("head_sha") == context.head_sha
    )
    if (
        context.has_unsupported
        or not context.planned_batches
        or not context.inventory
        or any(item.get("disposition") != "text" for item in context.inventory)
        or result.coverage_only_partial
        or not is_decision_only_partial_result(result)
        or not decision_schema_ok
        or len(batch_results) != len(context.planned_batches)
        or any(
            r.coverage_only_partial or not batch_has_complete_analysis_coverage(r)
            for r in batch_results
        )
    ):
        return False
    try:
        verify_expected_hunks_reviewed(
            context,
            [
                hid
                for batch in context.planned_batches
                for hid in batch.primary_hunk_ids
            ],
        )
    except V6FreshAnalysisError:
        return False
    return True


def finalize_v6_fresh_analysis_result(
    context: V6FreshAnalysisContext,
    batch_results: Sequence[ReviewResult],
    assessments: Mapping[str, PriorFindingResolution] | None = None,
    *,
    merged_result: ReviewResult | None = None,
    exception_plan_sha256: str | None = None,
    legacy_settlement_plan_sha256: str | None = None,
    legacy_settlement_covered_hunks: Sequence[str] = (),
) -> tuple[Sequence[Mapping[str, Any]], Sequence[str]]:
    """Merge verified per-batch ``ReviewResult``s into an unresolved envelope payload."""

    resolved_merged = (
        merged_result
        if merged_result is not None
        else _facade()._merge_and_admit_batch_results(context, batch_results)
    )

    dispositions: tuple[dict[str, Any], ...] = ()
    resolved_fingerprints: tuple[str, ...] = ()
    carried_forward_dicts: tuple[dict[str, Any], ...] = ()
    exact_thread_fixes: tuple[Mapping[str, Any], ...] = ()
    if context.prior_head_sha is not None or context.prior_findings:
        from ..v6_exception_policy import (
            has_open_link_candidate,
            link_confirmed_original_threads,
        )

        linkable = bool(
            context.exception_eligible
            and not context.has_unsupported
            and has_open_link_candidate(resolved_merged, context.head_sha)
        )
        reconciliation = reconcile_prior_findings(
            partial_link_only=linkable,
            exact_partial_thread_fixes=_has_exact_prior_thread_fix_scope(
                context, resolved_merged, batch_results
            ),
            prior_head_sha=context.prior_head_sha,
            prior_findings=context.prior_findings,
            merged_result=resolved_merged,
            head_sha=context.head_sha,
            unsupported_paths=_unsupported_context_paths(context),
            assessments=assessments,
            incremental_renames=context.incremental_renames or {},
            review_renames={
                row["previous_path"]: row["path"]
                for row in context.inventory
                if isinstance(row.get("previous_path"), str)
                and isinstance(row.get("path"), str)
            },
        )
        dispositions = tuple(
            row.ledger_row(pf)
            for pf, row in zip(
                context.prior_findings, reconciliation.resolutions, strict=True
            )
        )
        if linkable:
            resolved_merged = link_confirmed_original_threads(
                resolved_merged, dispositions, context.head_sha
            )
        resolved_merged = replace(
            resolved_merged,
            finding_lifecycles=reconciliation.finding_lifecycles,
        )
        resolved_fingerprints = reconciliation.resolved_finding_fingerprints
        exact_thread_fixes = reconciliation.exact_thread_fixes
        carried_forward_dicts = tuple(
            pf.to_dict() for pf in reconciliation.carried_forward_findings
        )

    legacy_binding = None
    if (
        legacy_settlement_plan_sha256
        and not context.exception_eligible
        and not context.has_unsupported
        and not context.non_text_changes
        and len(batch_results) == len(context.planned_batches)
        and all(batch_has_complete_analysis_coverage(r) for r in batch_results)
    ):
        from ..v6_legacy_settlement import build_legacy_settlement_binding

        legacy_binding = build_legacy_settlement_binding(
            result=resolved_merged,
            repository_id=context.repository_id,
            head_sha=context.head_sha,
            plan_sha256=legacy_settlement_plan_sha256,
            diff_sha256=context.combined_diff_sha256,
            covered_hunks=legacy_settlement_covered_hunks,
        )

    return _review_result_to_unresolved_payload(
        resolved_merged,
        diff_sha256=context.combined_diff_sha256,
        legacy_settlement_binding=legacy_binding,
        advisory=context.review_mode == "advisory",
        publication_scope=(
            (
                context.repository_id,
                context.pull_request,
                context.head_sha,
                context.base_sha,
            )
            if context.repository_id is not None
            else None
        ),
        file_inventory=context.inventory,
        binding_metadata={
            "base_sha": context.base_sha,
            "merge_base_sha": context.merge_base_sha,
            "inventory_sha256": context.inventory_sha256,
            "policy_digest": context.policy_digest,
            "configuration_digest": context.configuration_digest,
        },
        prior_head_sha=context.prior_head_sha,
        resolved_finding_fingerprints=resolved_fingerprints,
        carried_forward_findings=carried_forward_dicts,
        prior_finding_dispositions=dispositions,
        exact_prior_thread_fixes=exact_thread_fixes,
        exception_binding={
            "eligible": True,
            "head_sha": context.head_sha,
            "base_sha": context.base_sha,
            "merge_base_sha": context.merge_base_sha,
            "plan_sha256": exception_plan_sha256,
            "diff_sha256": context.combined_diff_sha256,
            "inventory_sha256": context.inventory_sha256,
            "policy_digest": context.policy_digest,
            "configuration_digest": context.configuration_digest,
            "decision_digest": context.service.decision_configuration.digest(),
            "repository_id": context.repository_id,
            "primary_complete": (
                not context.has_unsupported
                and len(batch_results) == len(context.planned_batches)
                and all(
                    batch_has_complete_analysis_coverage(r)
                    and not r.coverage_only_partial
                    and isinstance(r.decision_pass, Mapping)
                    and r.decision_pass.get("primary_complete") is True
                    for r in batch_results
                )
            ),
        }
        if context.exception_eligible and exception_plan_sha256
        else None,
    )


def run_v6_fresh_pr_analysis(
    *,
    owner: str,
    repo: str,
    pull_request: int,
    head_sha: str,
    workflow_token_transport: DualCredentialTransport,
    repository_id: int | None = None,
    event: GitHubEventKind = GitHubEventKind.PULL_REQUEST,
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC,
    granted_scopes: Collection[str] = (),
    policy_root: Path | None = None,
    policy_commit: str | None = None,
    provider: str | None = None,
    model: str | None = None,
    provider_base_url: str | None = None,
    allow_custom_endpoint: bool = False,
    is_ghec: bool = False,
    clock: Callable[[], float] = time.time,
    batch_max_bytes: int | None = None,
    batch_max_files: int = DEFAULT_BATCH_MAX_FILES,
    batch_max_hunks: int = DEFAULT_BATCH_MAX_HUNKS,
    batch_prompt_bytes: int | None = None,
    instructions: str | None = None,
    expected_app_id: int | None = None,
    expected_bot_login: str | None = None,
    expected_bot_user_id: int | None = None,
) -> tuple[Sequence[Mapping[str, Any]], Sequence[str]]:
    """Fetch immutable ``merge_base...head`` diff + complete inventory, batch review, and return v6 payload."""

    context = prepare_v6_fresh_analysis_context(
        owner=owner,
        repo=repo,
        repository_id=repository_id,
        pull_request=pull_request,
        head_sha=head_sha,
        workflow_token_transport=workflow_token_transport,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        policy_root=policy_root,
        policy_commit=policy_commit,
        provider=provider,
        model=model,
        provider_base_url=provider_base_url,
        allow_custom_endpoint=allow_custom_endpoint,
        is_ghec=is_ghec,
        clock=clock,
        batch_max_bytes=batch_max_bytes,
        batch_max_files=batch_max_files,
        batch_max_hunks=batch_max_hunks,
        batch_prompt_bytes=batch_prompt_bytes,
        instructions=instructions,
        expected_app_id=expected_app_id,
        expected_bot_login=expected_bot_login,
        expected_bot_user_id=expected_bot_user_id,
    )

    evidence, digests, _ = analyze_v6_context(context)
    return evidence, digests


def analyze_v6_context(
    context: V6FreshAnalysisContext,
    *,
    enforce_whole_review_deadline: bool = False,
) -> tuple[Sequence[Mapping[str, Any]], Sequence[str], int]:
    """Complete the immutable batch plan and account for provider calls without publishing."""
    started = _facade().time.monotonic()
    timeout = (
        context.review_deadline_seconds * 1000
        if context.review_deadline_seconds is not None
        else DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS
    )
    deadline_ms = (
        int(_facade().time.time() * 1000) + timeout
        if enforce_whole_review_deadline
        else None
    )
    batch_results: list[ReviewResult] = []
    reviewed_hunk_ids: list[str] = []
    calls_used = 0
    # This in-memory path has no BatchWindow to carry operation-wide counters.
    shared_usage: dict[str, tuple[int, int]] = {}
    metered = isinstance(context.service, _REAL_REVIEW_SERVICE) and any(
        provider_stage_limits(adapter).metered
        for adapter in (
            context.service.provider,
            *context.service.stage_providers.values(),
        )
    )
    for batch in context.planned_batches:
        remaining = context.max_provider_calls - calls_used
        if deadline_ms is not None and _facade().time.time() * 1000 >= deadline_ms:
            raise V6FreshAnalysisError("deadline_exceeded", provider_calls=calls_used)
        try:
            result, batch_calls = _facade().execute_v6_batch(
                context,
                batch,
                remaining_provider_calls=remaining,
                **(
                    {"outer_deadline_ms": deadline_ms}
                    if deadline_ms is not None
                    else {}
                ),
                **({"stage_usage": shared_usage} if metered else {}),
            )
        except V6FreshAnalysisError as exc:
            if exc.provider_calls is not None:
                exc.provider_calls += calls_used
            raise
        calls_used += batch_calls
        if not batch_has_complete_analysis_coverage(result):
            raise V6FreshAnalysisError(
                "v6_batch_incomplete_coverage",
                f"batch {batch.batch_id} returned incomplete review_status={result.review_status!r}",
                provider_calls=calls_used,
            )
        reviewed_hunk_ids.extend(batch.primary_hunk_ids)
        batch_results.append(result)

    if deadline_ms is not None and _facade().time.time() * 1000 >= deadline_ms:
        raise V6FreshAnalysisError("deadline_exceeded", provider_calls=calls_used)
    verify_expected_hunks_reviewed(context, reviewed_hunk_ids)
    in_memory_parts: list[Any] = []
    local_plan_sha = canonical_sha256(
        {
            "planned_batches": [b.to_plan_dict() for b in context.planned_batches],
            "combined_diff_sha256": context.combined_diff_sha256,
            "head_sha": context.head_sha,
        }
    )
    deadline_seconds = (
        float(context.review_deadline_seconds)
        if context.review_deadline_seconds is not None
        else 900.0
    )

    def _persist_in_memory_part(rec: Any) -> int:
        in_memory_parts.append(rec)
        return len(in_memory_parts)

    deferred_outcome = _facade().run_deferred_decision_pass(
        context=context,
        plan_sha256=local_plan_sha,
        operation_id=f"local:{context.head_sha[:12]}",
        batch_results=batch_results,
        outputs_by_id=None,
        remaining_review_calls=max(0, context.max_provider_calls - calls_used),
        verify_deadline_ms=deadline_ms
        if deadline_ms is not None
        else int(
            (
                _facade().time.time()
                + max(0.0, deadline_seconds - (_facade().time.monotonic() - started))
            )
            * 1000
        ),
        now_fn=_facade().time.time,
        existing_parts=in_memory_parts,
        persist_part=_persist_in_memory_part,
    )
    batch_results = list(deferred_outcome.batch_results)
    calls_used += deferred_outcome.new_calls
    merged_result = merge_and_admit_v6_batch_results(context, batch_results)
    remaining_for_verify = context.max_provider_calls - calls_used
    if remaining_for_verify <= 0:
        assessments: dict[str, PriorFindingResolution] = {}
        verify_calls = 0
        if context.prior_findings:
            _LOGGER.info(
                "v6 carried-forward verification skipped (reason=provider_budget_exhausted)"
            )
    else:
        assessments, verify_calls = _facade().verify_context_carried_forward_fixes(
            context,
            merged_result=merged_result,
            batch_results=batch_results,
            remaining_provider_calls=remaining_for_verify,
            timeout_seconds=(
                context.review_deadline_seconds - (_facade().time.monotonic() - started)
                if context.review_deadline_seconds is not None
                else None
            ),
        )
        if calls_used + verify_calls > context.max_provider_calls:
            raise V6FreshAnalysisError(
                "review_provider_call_budget_exhausted",
                "carried-forward verification exceeded max_provider_calls budget",
                provider_calls=calls_used + verify_calls,
            )
    calls_used += verify_calls
    findings, digests = finalize_v6_fresh_analysis_result(
        context,
        batch_results,
        assessments=assessments,
        merged_result=merged_result,
    )
    try:
        if privacy_run() is not None:
            require_outbound_clean(
                {"findings": list(findings), "digests": list(digests)},
                surface="hosted_review_handoff",
            )
    except OutboundPrivacyRefused:
        raise V6FreshAnalysisError(
            "sanitization_unavailable", provider_calls=calls_used
        ) from None
    return findings, digests, calls_used
