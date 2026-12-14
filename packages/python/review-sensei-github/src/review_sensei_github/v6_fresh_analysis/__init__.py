"""Lazy fresh-PR ReviewSensei analysis for v6 pilot runs under active write leases."""

from __future__ import annotations

import base64  # noqa: F401
import hashlib  # noqa: F401
import heapq  # noqa: F401
import logging  # noqa: F401
import os  # noqa: F401
import subprocess  # noqa: F401
import time  # noqa: F401
import unicodedata  # noqa: F401
from collections import (
    Counter as Counter,
)
from collections import (
    deque as deque,
)
from collections.abc import (
    Callable as Callable,
)
from collections.abc import (
    Collection as Collection,
)
from collections.abc import (
    Mapping as Mapping,
)
from collections.abc import (
    Sequence as Sequence,
)
from dataclasses import (
    dataclass as dataclass,
)
from dataclasses import (
    field as field,
)
from dataclasses import (
    replace as replace,
)
from datetime import (
    datetime as datetime,
)
from datetime import (
    timezone as timezone,
)
from pathlib import (
    Path as Path,
)
from typing import (
    Any as Any,
)
from typing import (
    Literal as Literal,
)

import review_sensei  # noqa: F401
from review_sensei.budgets import (
    MAX_TOTAL_OUTPUT_BYTES as MAX_TOTAL_OUTPUT_BYTES,
)
from review_sensei.budgets import (
    EffectiveWorkBudget as EffectiveWorkBudget,
)
from review_sensei.budgets import (
    ProviderCapabilities as ProviderCapabilities,
)
from review_sensei.budgets import (
    ReviewWorkBudgets as ReviewWorkBudgets,
)
from review_sensei.configuration import (
    DEFAULT_CONFIG_FILENAME as DEFAULT_CONFIG_FILENAME,
)
from review_sensei.configuration import (
    ProductConfiguration as ProductConfiguration,
)
from review_sensei.configuration import (
    customization_directories as customization_directories,
)
from review_sensei.configuration import (
    default_configuration as default_configuration,
)
from review_sensei.configuration import (
    load_configuration as load_configuration,
)
from review_sensei.context import (
    ContextSnapshot as ContextSnapshot,
)
from review_sensei.context import (
    PromptContextOverflow as PromptContextOverflow,
)
from review_sensei.context import (
    RepositoryContextStore as RepositoryContextStore,
)
from review_sensei.context import (
    SymbolAwareContextPolicy as SymbolAwareContextPolicy,
)
from review_sensei.context import (
    build_review_context_selection as build_review_context_selection,
)
from review_sensei.context import (
    finding_lifecycle_for_comment as finding_lifecycle_for_comment,
)
from review_sensei.context import (
    repository_path_matches as repository_path_matches,
)
from review_sensei.convergence import (
    admit_review_result as admit_review_result,
)
from review_sensei.convergence import (
    resolve_review_convergence_policy as resolve_review_convergence_policy,
)
from review_sensei.decision_diagnostics import (
    DecisionReason as DecisionReason,
)
from review_sensei.decision_provider import canonical as decision_canonical  # noqa: F401,
from review_sensei.decision_provider import digest as decision_digest  # noqa: F401,
from review_sensei.dependencies import (
    lockfile_kind as lockfile_kind,
)
from review_sensei.diff import (
    DiffAnalysis as DiffAnalysis,
)
from review_sensei.diff import (
    DiffFileRecord as DiffFileRecord,
)
from review_sensei.diff import (
    analyze_diff as analyze_diff,
)
from review_sensei.diff import (
    analyze_materialized_file_diff as analyze_materialized_file_diff,
)
from review_sensei.discovery_work import (
    measure_discovery_request_bytes as measure_discovery_request_bytes,
)
from review_sensei.document_context import (
    SupplementalDocumentPolicy as SupplementalDocumentPolicy,
)
from review_sensei.errors import (
    ReviewInputError as ReviewInputError,
)
from review_sensei.evidence import (
    EvidenceRecord as EvidenceRecord,
)
from review_sensei.evidence import (
    EvidenceSnapshot as EvidenceSnapshot,
)
from review_sensei.evidence import (
    HunkFragment as HunkFragment,
)
from review_sensei.evidence import (
    TargetedDiffEvidence as TargetedDiffEvidence,
)
from review_sensei.generated_mirrors import (
    VerifiedMirrorAttestation as VerifiedMirrorAttestation,
)
from review_sensei.generated_mirrors import (
    mirror_path_matches as mirror_path_matches,
)
from review_sensei.generated_mirrors import (
    verify_generated_mirrors as verify_generated_mirrors,
)
from review_sensei.hosted import (
    HostedPlan as HostedPlan,
)
from review_sensei.hosted import (
    plan_hosted_execution as plan_hosted_execution,
)
from review_sensei.hosted import (
    validate_hosted_decision_credential as validate_hosted_decision_credential,
)
from review_sensei.human_assessment import (
    finding_instance_fingerprint as finding_instance_fingerprint,
)
from review_sensei.learnings import (
    load_repository_learnings as load_repository_learnings,
)
from review_sensei.models import (
    LearningEntry as LearningEntry,
)
from review_sensei.models import (
    ReviewComment as ReviewComment,
)
from review_sensei.models import (
    ReviewLensContext as ReviewLensContext,
)
from review_sensei.models import (
    ReviewRequest as ReviewRequest,
)
from review_sensei.models import (
    ReviewResult as ReviewResult,
)
from review_sensei.models import (
    ReviewTransaction as ReviewTransaction,
)
from review_sensei.models import (
    build_transaction_configuration_context as build_transaction_configuration_context,
)
from review_sensei.models import (
    transaction_stage_identity as transaction_stage_identity,
)
from review_sensei.outcomes import (
    DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS as DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS,
)
from review_sensei.outcomes import (
    ResourceBudget as ResourceBudget,
)
from review_sensei.outcomes import (
    ResourceBudgetTracker as ResourceBudgetTracker,
)
from review_sensei.planning import (
    is_generated_path as is_generated_path,
)
from review_sensei.presentation import (
    render_review_markdown as render_review_markdown,
)
from review_sensei.primary_diff_planner import (
    DEFAULT_PRIMARY_BATCH_MAX_BYTES as DEFAULT_PRIMARY_BATCH_MAX_BYTES,
)
from review_sensei.primary_diff_planner import (
    DEFAULT_PRIMARY_BATCH_MAX_FILES as DEFAULT_PRIMARY_BATCH_MAX_FILES,
)
from review_sensei.primary_diff_planner import (
    DEFAULT_PRIMARY_BATCH_MAX_HUNKS as DEFAULT_PRIMARY_BATCH_MAX_HUNKS,
)
from review_sensei.primary_diff_planner import (
    PlannedDiffBatch as PlannedDiffBatch,
)
from review_sensei.primary_diff_planner import (
    PrimaryDiffUnit as PrimaryDiffUnit,
)
from review_sensei.primary_diff_planner import (
    build_group_keys as build_group_keys,
)
from review_sensei.primary_diff_planner import (
    compute_hunk_id as compute_hunk_id,
)
from review_sensei.primary_diff_planner import (
    file_group_identity as file_group_identity,
)
from review_sensei.primary_diff_planner import (
    pack_units_into_batches as pack_units_into_batches,
)
from review_sensei.primary_diff_planner import (
    plan_primary_diff as plan_primary_diff,
)
from review_sensei.primary_diff_planner import (
    render_batch_diff_text as render_batch_diff_text,
)
from review_sensei.primary_diff_planner import (
    split_and_group_diff_units as split_and_group_diff_units,
)
from review_sensei.providers.decision import (
    default_decision_registry as default_decision_registry,
)
from review_sensei.providers.openai_compatible import (
    validate_openai_compatible_endpoint as validate_openai_compatible_endpoint,
)
from review_sensei.providers.openrouter import (
    OpenRouterRoutingPolicy as OpenRouterRoutingPolicy,
)
from review_sensei.providers.registry import (
    ProviderSettings as ProviderSettings,
)
from review_sensei.providers.registry import (
    default_registry as default_registry,
)
from review_sensei.providers.routing import (
    bind_stage_providers as bind_stage_providers,
)
from review_sensei.remaining_progress import (
    coverage_units as coverage_units,
)
from review_sensei.remaining_progress import (
    matches_remaining_coverage as matches_remaining_coverage,
)
from review_sensei.request_packing import (
    PACKING_POLICY as PACKING_POLICY,
)
from review_sensei.request_packing import (
    has_primary_wire_encoder as has_primary_wire_encoder,
)
from review_sensei.review_decision_evidence import (
    safe_source_path as safe_source_path,
)
from review_sensei.review_decision_receipt import (
    LEGACY_CLAIMS as LEGACY_CLAIMS,
)
from review_sensei.review_decision_receipt import (
    LEGACY_COMPLETENESS_SCHEMA as LEGACY_COMPLETENESS_SCHEMA,
)
from review_sensei.review_decision_receipt import (
    MAX_RECEIPT_BYTES as MAX_RECEIPT_BYTES,
)
from review_sensei.review_decision_receipt import (
    build_result_with_legacy_diagnostics as build_result_with_legacy_diagnostics,
)
from review_sensei.review_decision_receipt import (
    canonical_decision_receipt as canonical_decision_receipt,
)
from review_sensei.review_decision_receipt import (
    strip_legacy_completeness as strip_legacy_completeness,
)
from review_sensei.review_decision_receipt import (
    with_legacy_completeness as with_legacy_completeness,
)
from review_sensei.review_verdict import (
    ReviewVerdict as ReviewVerdict,
)
from review_sensei.review_verdict import (
    bind_review_verdict as bind_review_verdict,
)
from review_sensei.review_verdict import (
    comment_admission as comment_admission,
)
from review_sensei.review_verdict import (
    comment_selection_digest as comment_selection_digest,
)
from review_sensei.service import (
    DEFAULT_STAGES as DEFAULT_STAGES,
)
from review_sensei.service import (
    ReviewRun as ReviewRun,
)
from review_sensei.service import (
    ReviewService as ReviewService,
)
from review_sensei.service import (
    measure_review_prompt_bytes as measure_review_prompt_bytes,
)
from review_sensei.service import (
    review_work_policy_digest as review_work_policy_digest,
)
from review_sensei.stages import (
    Stage as Stage,
)
from review_sensei.stages import (
    category_catalog_for_configured_stages as category_catalog_for_configured_stages,
)
from review_sensei.stages import (
    load_stages_from_dir as load_stages_from_dir,
)
from review_sensei.validation import (
    DEFAULT_REVIEW_LIMITS as DEFAULT_REVIEW_LIMITS,
)
from review_sensei.validation import (
    DEFAULT_TOTAL_WORK_MAX_PROVIDER_CALLS as DEFAULT_TOTAL_WORK_MAX_PROVIDER_CALLS,
)
from review_sensei.validation import (
    ReviewLimits as ReviewLimits,
)

from ..errors import (
    GitHubHTTPError as GitHubHTTPError,
)
from ..errors import (
    GitHubResponseTooLargeError as GitHubResponseTooLargeError,
)
from ..v6_batch_progress import (
    BatchProgress as BatchProgress,
)
from ..v6_batch_progress import (
    BatchProgressError as BatchProgressError,
)
from ..v6_batch_progress import (
    BatchWindow as BatchWindow,
)
from ..v6_batch_progress import (
    matches_discovery_receipt as matches_discovery_receipt,
)
from ..v6_batch_progress import (
    new_batch_tracker as new_batch_tracker,
)
from ..v6_batch_progress import (
    run_batch_pass as run_batch_pass,
)
from ..v6_blob_diff import (
    BlobLineEvidence as BlobLineEvidence,
)
from ..v6_credential_matrix import (
    CredentialKind as CredentialKind,
)
from ..v6_credential_matrix import (
    GitHubEventKind as GitHubEventKind,
)
from ..v6_credential_matrix import (
    RepositoryVisibility as RepositoryVisibility,
)
from ..v6_decision_evidence import (
    AuthenticatedFileDiffEvidence as AuthenticatedFileDiffEvidence,
)
from ..v6_decision_evidence import (
    build_authenticated_file_evidence_index as build_authenticated_file_evidence_index,
)
from ..v6_deferred_decision import (
    decision_deadline_run_kwargs as decision_deadline_run_kwargs,
)
from ..v6_deferred_decision import (
    run_deferred_decision_pass as run_deferred_decision_pass,
)
from ..v6_finding_equivalence import (
    assess_associations as assess_associations,
)
from ..v6_finding_history import (
    _MAX_PRIOR_INSTRUCTIONS_BYTES as _MAX_PRIOR_INSTRUCTIONS_BYTES,
)
from ..v6_finding_history import (
    EXACT_PRIOR_THREAD_PROOF as EXACT_PRIOR_THREAD_PROOF,
)
from ..v6_finding_history import (
    PriorFinding as PriorFinding,
)
from ..v6_finding_history import (
    PriorFindingHistory as PriorFindingHistory,
)
from ..v6_finding_history import (
    PriorFindingResolution as PriorFindingResolution,
)
from ..v6_finding_history import (
    build_prior_findings_metadata as build_prior_findings_metadata,
)
from ..v6_finding_history import (
    carried_forward_target as carried_forward_target,
)
from ..v6_finding_history import (
    format_prior_findings_instructions as format_prior_findings_instructions,
)
from ..v6_finding_history import (
    load_prior_finding_history as load_prior_finding_history,
)
from ..v6_finding_history import (
    merge_carried_forward_into_review_body as merge_carried_forward_into_review_body,
)
from ..v6_finding_history import (
    parse_carried_forward_findings as parse_carried_forward_findings,
)
from ..v6_finding_history import (
    paths_with_rename_sources as paths_with_rename_sources,
)
from ..v6_finding_history import (
    reconcile_prior_findings as reconcile_prior_findings,
)
from ..v6_finding_history import (
    verified_diff_renames as verified_diff_renames,
)
from ..v6_finding_markers import (
    finding_instance_marker as finding_instance_marker,
)
from ..v6_finding_markers import (
    finding_marker as finding_marker,
)
from ..v6_finding_targets import (
    FindingTarget as FindingTarget,
)
from ..v6_finding_targets import (
    FindingTargets as FindingTargets,
)
from ..v6_large_pr_merge import (
    bound_merged_summary as bound_merged_summary,
)
from ..v6_large_pr_merge import (
    resolve_pr_file_edited_renames as resolve_pr_file_edited_renames,
)
from ..v6_large_pr_merge import (
    select_bounded_merge_entries as select_bounded_merge_entries,
)
from ..v6_prior_finding_verification import (
    MAX_VERIFICATION_PROMPT_BYTES as MAX_VERIFICATION_PROMPT_BYTES,
)
from ..v6_prior_finding_verification import (
    MAX_VERIFICATION_RESPONSE_BYTES as MAX_VERIFICATION_RESPONSE_BYTES,
)
from ..v6_prior_finding_verification import (
    verify_carried_forward_prior_findings as verify_carried_forward_prior_findings,
)
from ..v6_recovery_ledger import (
    PARTIAL_BATCH_REASONS as PARTIAL_BATCH_REASONS,
)
from ..v6_recovery_ledger import (
    V6LedgerIntegrityError as V6LedgerIntegrityError,
)
from ..v6_recovery_ledger import (
    assert_no_secrets_in_text as assert_no_secrets_in_text,
)
from ..v6_recovery_ledger import (
    canonical_sha256 as canonical_sha256,
)
from ..v6_review_presentation import (
    ReviewStyle as ReviewStyle,
)
from ..v6_review_presentation import (
    render_inline_finding as render_inline_finding,
)
from ..v6_review_presentation import (
    render_review_overview as render_review_overview,
)
from ..v6_review_reads import (
    RAW_BLOB_MEDIA as RAW_BLOB_MEDIA,
)
from ..v6_review_reads import (
    GitBlob as GitBlob,
)
from ..v6_review_reads import (
    complete_tree_entries as complete_tree_entries,
)
from ..v6_transport import (
    DualCredentialGitHubClient as DualCredentialGitHubClient,
)
from ..v6_transport import (
    DualCredentialTransport as DualCredentialTransport,
)
from .batch_execution import (
    _admit_primary_for_current_policy as _admit_primary_for_current_policy,
)
from .batch_execution import (
    _decision_whole_diff_paths as _decision_whole_diff_paths,
)
from .batch_execution import (
    _discovery_hunk_fragments as _discovery_hunk_fragments,
)
from .batch_execution import (
    _discovery_hunk_records as _discovery_hunk_records,
)
from .batch_execution import (
    _has_exact_prior_thread_fix_scope as _has_exact_prior_thread_fix_scope,
)
from .batch_execution import (
    _merge_and_admit_batch_results as _merge_and_admit_batch_results,
)
from .batch_execution import (
    _run_budgeted_discovery as _run_budgeted_discovery,
)
from .batch_execution import (
    _unsupported_context_paths as _unsupported_context_paths,
)
from .batch_execution import (
    analyze_v6_context as analyze_v6_context,
)
from .batch_execution import (
    batch_has_complete_analysis_coverage as batch_has_complete_analysis_coverage,
)
from .batch_execution import (
    execute_v6_batch as execute_v6_batch,
)
from .batch_execution import (
    finalize_v6_fresh_analysis_result as finalize_v6_fresh_analysis_result,
)
from .batch_execution import (
    is_decision_only_partial_result as is_decision_only_partial_result,
)
from .batch_execution import (
    merge_and_admit_v6_batch_results as merge_and_admit_v6_batch_results,
)
from .batch_execution import (
    prepare_v6_fresh_analysis_context as prepare_v6_fresh_analysis_context,
)
from .batch_execution import (
    run_v6_fresh_pr_analysis as run_v6_fresh_pr_analysis,
)
from .batch_execution import (
    verify_context_carried_forward_fixes as verify_context_carried_forward_fixes,
)
from .batch_execution import (
    verify_expected_hunks_reviewed as verify_expected_hunks_reviewed,
)
from .decision_scoping import (
    _REVIEW_ENVELOPE_HINT_KEYS as _REVIEW_ENVELOPE_HINT_KEYS,
)
from .decision_scoping import (
    V6_FINDING_CLASSIFICATION as V6_FINDING_CLASSIFICATION,
)
from .decision_scoping import (
    V6_REVIEW_ENVELOPE_VERSION as V6_REVIEW_ENVELOPE_VERSION,
)
from .decision_scoping import (
    _batch_prior_findings as _batch_prior_findings,
)
from .decision_scoping import (
    _compute_inventory_budget_cap as _compute_inventory_budget_cap,
)
from .decision_scoping import (
    _format_batch_prior_instructions as _format_batch_prior_instructions,
)
from .decision_scoping import (
    _load_trusted_configuration as _load_trusted_configuration,
)
from .decision_scoping import (
    _max_inventory_cap_for_ceiling as _max_inventory_cap_for_ceiling,
)
from .decision_scoping import (
    _merge_batch_results as _merge_batch_results,
)
from .decision_scoping import (
    _merge_decision_passes as _merge_decision_passes,
)
from .decision_scoping import (
    _pack_units_into_planned_batches as _pack_units_into_planned_batches,
)
from .decision_scoping import (
    _pad_sizing_instructions as _pad_sizing_instructions,
)
from .decision_scoping import (
    _prior_findings_for_paths as _prior_findings_for_paths,
)
from .decision_scoping import (
    _render_batch_diff_text as _render_batch_diff_text,
)
from .decision_scoping import (
    _resolve_batch_inventory_budget as _resolve_batch_inventory_budget,
)
from .decision_scoping import (
    _resolve_service_prompt_ceiling as _resolve_service_prompt_ceiling,
)
from .decision_scoping import (
    _review_result_to_unresolved_payload as _review_result_to_unresolved_payload,
)
from .decision_scoping import (
    _shrink_inventory_budget as _shrink_inventory_budget,
)
from .decision_scoping import (
    _split_and_group_diff_units as _split_and_group_diff_units,
)
from .decision_scoping import (
    _targeted_diff_evidence as _targeted_diff_evidence,
)
from .decision_scoping import (
    _verify_merged_exception_receipt as _verify_merged_exception_receipt,
)
from .decision_scoping import (
    build_v6_batch_instructions as build_v6_batch_instructions,
)
from .decision_scoping import (
    require_classified_review_findings as require_classified_review_findings,
)
from .decision_scoping import (
    require_saved_review_classification as require_saved_review_classification,
)
from .decision_scoping import (
    restore_v6_finding as restore_v6_finding,
)
from .decision_scoping import (
    scope_v6_batch_result_to_paths as scope_v6_batch_result_to_paths,
)
from .decision_scoping import (
    serialize_v6_finding as serialize_v6_finding,
)
from .decision_scoping import (
    v6_inline_comment_body as v6_inline_comment_body,
)
from .decision_scoping import (
    v6_provider_settings as v6_provider_settings,
)
from .decision_scoping import (
    v6_review_envelope_from_payloads as v6_review_envelope_from_payloads,
)
from .git_inventory import (
    _STRUCTURAL_MANIFEST_CACHE as _STRUCTURAL_MANIFEST_CACHE,
)
from .git_inventory import (
    _bounded_inventory_manifest as _bounded_inventory_manifest,
)
from .git_inventory import (
    _build_authoritative_inventory_and_diffs as _build_authoritative_inventory_and_diffs,
)
from .git_inventory import (
    _build_group_keys as _build_group_keys,
)
from .git_inventory import (
    _compute_hunk_id as _compute_hunk_id,
)
from .git_inventory import (
    _decode_blob_bytes as _decode_blob_bytes,
)
from .git_inventory import (
    _fetch_blob_text_or_binary as _fetch_blob_text_or_binary,
)
from .git_inventory import (
    _fetch_compare_and_merge_base as _fetch_compare_and_merge_base,
)
from .git_inventory import (
    _fetch_complete_tree as _fetch_complete_tree,
)
from .git_inventory import (
    _file_group_identity as _file_group_identity,
)
from .git_inventory import (
    _format_compare_file_diff as _format_compare_file_diff,
)
from .git_inventory import (
    _measure_prompt_bytes as _measure_prompt_bytes,
)
from .git_inventory import (
    _parse_commit_timestamp as _parse_commit_timestamp,
)
from .git_inventory import (
    _resolve_merge_base_via_git_commits as _resolve_merge_base_via_git_commits,
)
from .git_inventory import (
    _resolve_trusted_v6_stages as _resolve_trusted_v6_stages,
)
from .git_inventory import (
    _resolve_trusted_v6_subdir as _resolve_trusted_v6_subdir,
)
from .git_inventory import (
    _sanitize_untrusted_inventory_text as _sanitize_untrusted_inventory_text,
)
from .git_inventory import (
    compute_trusted_policy_and_config_digests as compute_trusted_policy_and_config_digests,
)
from .git_inventory import (
    filtered_hosted_environ as filtered_hosted_environ,
)
from .git_inventory import (
    format_batch_inventory_instructions as format_batch_inventory_instructions,
)
from .git_inventory import (
    materialize_v6_reassessment_diffs as materialize_v6_reassessment_diffs,
)
from .git_inventory import (
    precompute_cross_batch_structural_items as precompute_cross_batch_structural_items,
)
from .git_inventory import (
    verify_live_pr_head as verify_live_pr_head,
)
from .models import (
    _ALLOWED_ENV_KEYS as _ALLOWED_ENV_KEYS,
)
from .models import (
    _BACKEND_ADAPTERS as _BACKEND_ADAPTERS,
)
from .models import (
    _COMPARE_MAX_FILES_THRESHOLD as _COMPARE_MAX_FILES_THRESHOLD,
)
from .models import (
    _HEX_CHARS as _HEX_CHARS,
)
from .models import (
    _LCA_PARENT1 as _LCA_PARENT1,
)
from .models import (
    _LCA_PARENT2 as _LCA_PARENT2,
)
from .models import (
    _LCA_RESULT as _LCA_RESULT,
)
from .models import (
    _LCA_STALE as _LCA_STALE,
)
from .models import (
    _LOGGER as _LOGGER,
)
from .models import (
    _MAX_BATCH_INVENTORY_BYTES_LARGE as _MAX_BATCH_INVENTORY_BYTES_LARGE,
)
from .models import (
    _MAX_BATCH_INVENTORY_BYTES_SMALL as _MAX_BATCH_INVENTORY_BYTES_SMALL,
)
from .models import (
    _MAX_INVENTORY_PATH_CHARS as _MAX_INVENTORY_PATH_CHARS,
)
from .models import (
    _MAX_LCA_COMMIT_FETCHES as _MAX_LCA_COMMIT_FETCHES,
)
from .models import (
    _MIN_BATCH_INVENTORY_BYTES as _MIN_BATCH_INVENTORY_BYTES,
)
from .models import (
    _PROBE_DIFF_TEXT as _PROBE_DIFF_TEXT,
)
from .models import (
    _REAL_REVIEW_SERVICE as _REAL_REVIEW_SERVICE,
)
from .models import (
    _SPECIAL_GIT_MODES as _SPECIAL_GIT_MODES,
)
from .models import (
    DEFAULT_BATCH_MAX_BYTES as DEFAULT_BATCH_MAX_BYTES,
)
from .models import (
    DEFAULT_BATCH_MAX_FILES as DEFAULT_BATCH_MAX_FILES,
)
from .models import (
    DEFAULT_BATCH_MAX_HUNKS as DEFAULT_BATCH_MAX_HUNKS,
)
from .models import (
    V6DiffUnit as V6DiffUnit,
)
from .models import (
    V6FreshAnalysisContext as V6FreshAnalysisContext,
)
from .models import (
    V6FreshAnalysisError as V6FreshAnalysisError,
)
from .models import (
    V6PartialBatchError as V6PartialBatchError,
)
from .models import (
    V6PlannedBatch as V6PlannedBatch,
)
from .models import (
    V6ReadOnlyAnalysisStage as V6ReadOnlyAnalysisStage,
)
from .models import (
    _FileCoverageGap as _FileCoverageGap,
)
from .models import (
    _is_40_hex as _is_40_hex,
)
from .models import (
    _ReadOnlyAppTransport as _ReadOnlyAppTransport,
)
from .models import (
    _TreeEntry as _TreeEntry,
)
