from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .budgets import ProviderCapabilities, ReviewWorkBudgets, provider_output_tokens
from .concurrency import ReviewConcurrencyPlan
from .configuration import GeneratedMirrorRule
from .context import (
    PROMPT_CONTEXT_POLICY,
    FindingLifecycle,
    IncrementalReviewPlan,
    PromptContextOverflow,
    ReviewContextCache,
    ReviewContextCacheKey,
    admit_prompt_context,
    build_review_context_cache_key,
    cache_key_is_compatible,
    finding_lifecycle_for_comment,
    reconcile_finding_set,
    stage_applies_to_paths,
)
from .coverage import CoverageManifest
from .decision_configuration import DecisionConfiguration
from .dependencies import dependency_review_note
from .diff import DiffAnalysis, analyze_diff
from .errors import (
    ChunkPreflightError,
    ContextLoadError,
    ProviderError,
    ReviewFormatError,
    ReviewInputError,
    ReviewSenseiError,
)
from .execution_ledger import record_review_created
from .models import (
    FindingLifecycleRecord,
    LearningProposal,
    ProviderRequest,
    ReviewComment,
    ReviewLensContext,
    ReviewRequest,
    ReviewResult,
)
from .outcomes import (
    ResourceBudget,
    ResourceBudgetTracker,
    RunOutcome,
    sanitize_diagnostic,
)
from .planning import (
    LargeChangePlan,
    ReviewChunk,
    _bounded_scope_manifest,
    _format_scope_label,
    _format_scoped_summary,
    apply_chunk_outcomes,
    merge_chunk_coverage,
    plan_change,
)
from .providers.base import ReviewProvider
from .request_packing import (
    RequestHeld,
    bind_primary_model,
    dispatch_primary,
    has_primary_wire_encoder,
    probe_primary_wire,
    route_input_ceiling,
)
from .review_decision_contract import ReviewDecisionProvider
from .sanitization import sanitization_scope
from .stage_limits import provider_stage_limits
from .stages import (
    ReviewCategory,
    Stage,
    load_review_categories_from_dir,
    load_stages_from_dir,
)
from .validation import utf8_size, validate_bounded_text

SHARED_DOCUMENT_PROMPT_FORMAT = "shared-review-documents-v1"


def _lens_prompt_payload(contexts: Sequence[ReviewLensContext]) -> list[object]:
    """Render shared documents once without changing lens selection or provenance."""
    documents = {}
    repeated = False
    for context in contexts:
        for document in context.documents:
            repeated |= document.path in documents
            documents[document.path] = document
    if not repeated:
        return [context.to_prompt_dict() for context in contexts]
    payload: list[object] = [
        {
            "kind": SHARED_DOCUMENT_PROMPT_FORMAT,
            "documents": [document.to_prompt_dict() for document in documents.values()],
        }
    ]
    for context in contexts:
        lens = context.to_prompt_dict()
        lens["documents"] = [
            {"document_ref": document.path, "sha256": document.sha256}
            for document in context.documents
        ]
        payload.append(lens)
    return payload


if TYPE_CHECKING:
    from .work_recovery import WorkRecoveryStore

DEFAULT_CATEGORY_CATALOG = load_review_categories_from_dir(
    Path(__file__).parent / "default_categories"
)
DEFAULT_STAGES = tuple(
    load_stages_from_dir(
        Path(__file__).parent / "default_stages",
        category_catalog=DEFAULT_CATEGORY_CATALOG,
    )
)
_PROMPT_PLACEHOLDER = re.compile(r"\{([a-z][a-z0-9_]*)\}")
_RETRYABLE_PROVIDER_OUTPUT_INPUT_MESSAGES = frozenset(
    {
        "provider response must be a string",
        "provider response must be valid UTF-8",
        "provider response must be non-empty",
    }
)
_LOGGER = logging.getLogger(__name__)
_RESULT_WORK_POLICY_DIGESTS: dict[str, str] = {}


def _remember_result_work_policy(
    result: ReviewResult, work_policy_digest: str | None
) -> ReviewResult:
    if not work_policy_digest:
        return result
    object.__setattr__(result, "work_policy_digest", work_policy_digest)
    object.__setattr__(result, "_work_policy_digest", work_policy_digest)
    if len(_RESULT_WORK_POLICY_DIGESTS) >= 256:
        _RESULT_WORK_POLICY_DIGESTS.pop(next(iter(_RESULT_WORK_POLICY_DIGESTS)))
    _RESULT_WORK_POLICY_DIGESTS[result.content_digest()] = work_policy_digest
    return result


_PROVIDER_OUTPUT_CORRECTION = """

<review-output-correction>
Your previous response failed validation. Return a fresh response matching the
requested JSON structure. Every inline comment must use a validated location:
a new-file line with side RIGHT (the default), a deleted old-file line with
side LEFT, or a changed-path file-level finding with side FILE and no line.
If a finding cannot be bound to a validated inline line, emit it as a FILE
comment on the changed path rather than dropping the concern.
For each actionable inline finding, classify the independent dimensions: whether
it is merge-blocking (`blocking`: true or false), severity (`critical`, `high`,
`medium`, or `low`), fix effort (`trivial`, `small`, `moderate`, `large`, or
`unknown`), and the configured category id as the lens source. A non-blocking
finding is a follow-up and does not independently prevent approval. Do not
combine these dimensions into one priority value.
</review-output-correction>
""".strip()
_COVERAGE_APPENDIX = """
<review-coverage>
Coverage mode: {mode}.
Reviewed paths: {reviewed}
Related dependency context retained for cross-file and test regressions: {related}
Do not treat absence of a prior finding in this pass as proof that it is fixed.
</review-coverage>
""".strip()
MAX_COVERAGE_PATHS = 64


def _coverage_appendix_text(
    *,
    coverage_mode: str,
    reviewed_paths: tuple[str, ...],
    related_paths: tuple[str, ...],
) -> str:
    if coverage_mode == "full" and not related_paths:
        return ""
    reviewed = ", ".join(reviewed_paths[:MAX_COVERAGE_PATHS]) or "(current diff)"
    related = ", ".join(related_paths[:MAX_COVERAGE_PATHS]) or "(none)"
    return "\n\n" + _COVERAGE_APPENDIX.format(
        mode=coverage_mode, reviewed=reviewed, related=related
    )


def _render_stage_prompt(
    stage: Stage,
    request: ReviewRequest,
    *,
    active_categories: tuple[ReviewCategory, ...],
    coverage_mode: str = "full",
    reviewed_paths: tuple[str, ...] = (),
    related_paths: tuple[str, ...] = (),
    max_prompt_bytes: int | None = None,
    analysis: DiffAnalysis | None = None,
    coverage_appendix_fn: Callable[..., str] | None = None,
    compact_context: bool = False,
) -> str:
    active_ids = {category.id for category in active_categories}
    lens_learning_ids = {
        learning.id
        for context in request.lens_contexts
        if context.category_id in active_ids
        for learning in context.learnings
    }
    general_learnings = tuple(
        learning
        for learning in request.learnings
        if learning.id not in lens_learning_ids
    )
    learning_text = (
        json.dumps(
            [learning.to_prompt_dict() for learning in general_learnings],
            ensure_ascii=False,
            indent=2,
        )
        if general_learnings
        else "No approved repository learnings were provided."
    )
    proposal_instruction = (
        "Propose only durable repository facts that should influence future reviews; "
        "return an empty learning_proposals array when there is nothing durable to record."
        if request.propose_learnings
        else "Do not propose repository learnings; return an empty learning_proposals array."
    )
    context: list[str] = []
    if request.repository:
        context.append(f"Repository: {request.repository}")
    if request.pull_request_number is not None:
        context.append(f"Pull request: #{request.pull_request_number}")
    if request.title:
        context.append(f"Pull request title: {request.title}")
    context_text = "\n".join(context) or "No repository metadata was provided."
    extra = (
        request.instructions.strip()
        if request.instructions
        else "No additional instructions were provided."
    )

    category_payload = [category.to_prompt_dict() for category in active_categories]
    review_context_payload = _lens_prompt_payload(
        tuple(
            context
            for context in request.lens_contexts
            if context.category_id in active_ids
        )
    )
    if request.source_context is not None:
        from .context import SourceContextSelection

        if isinstance(request.source_context, SourceContextSelection):
            review_context_payload.append(request.source_context.to_prompt_dict())
    replacements = {
        "diff": request.diff,
        "repository": request.repository or "",
        "pull_request": str(request.pull_request_number or ""),
        "title": request.title or "",
        "instructions": extra,
        "learnings": learning_text,
        "context_text": context_text,
        "proposal_instruction": proposal_instruction,
        "review_categories": json.dumps(category_payload, ensure_ascii=False, indent=2),
        "review_context": json.dumps(
            review_context_payload, ensure_ascii=False, indent=2
        ),
    }
    appendix_builder = coverage_appendix_fn or _coverage_appendix_text
    appendix = appendix_builder(
        coverage_mode=coverage_mode,
        reviewed_paths=reviewed_paths,
        related_paths=related_paths,
    )

    def render() -> str:
        return (
            _PROMPT_PLACEHOLDER.sub(
                lambda match: replacements[match.group(1)],
                stage.prompt_template,
            )
            + appendix
        )

    prompt = render()
    remaining = (max_prompt_bytes or request.limits.max_prompt_bytes) - utf8_size(
        prompt, label="review prompt"
    )
    if compact_context:
        # Keep even the optional dependency note on the original allowance.
        # Re-render only generated JSON; never rewrite opaque prompt text.
        replacements["review_categories"] = json.dumps(
            category_payload, ensure_ascii=False, separators=(",", ":")
        )
        replacements["review_context"] = json.dumps(
            review_context_payload, ensure_ascii=False, separators=(",", ":")
        )
        prompt = render()
    return prompt + dependency_review_note(
        analysis or analyze_diff(request.diff, limits=request.limits),
        max_bytes=max(0, remaining),
    )


def measure_review_prompt_bytes(
    request: ReviewRequest,
    *,
    stages: Sequence[Stage] = DEFAULT_STAGES,
    max_prompt_bytes: int | None = None,
    render_stage_fn: Callable[..., str] | None = None,
) -> int:
    """Measure the largest rendered review prompt UTF-8 byte size without inference.

    Uses the same stage prompt renderer, active-category filtering, and
    ``admit_prompt_context`` sizing as a live review without requiring a
    provider instance or executing model calls.  This measures rendered review
    prompt UTF-8 bytes, not Decision API wire bytes.
    """

    effective_max = (
        max_prompt_bytes
        if max_prompt_bytes is not None
        else request.limits.max_prompt_bytes
    )
    renderer = render_stage_fn or _render_stage_prompt
    analysis = (
        analyze_diff(request.diff, limits=request.limits) if request.diff else None
    )
    changed_paths = analysis.changed_paths if analysis is not None else ()
    active_ids = request.active_category_ids

    def _measure_stage(
        stage: Stage, stage_categories: tuple[ReviewCategory, ...]
    ) -> int:
        if request.lens_contexts:
            try:
                admission = admit_prompt_context(
                    request,
                    active_category_ids=tuple(cat.id for cat in stage_categories),
                    changed_paths=changed_paths,
                    render=lambda selected: renderer(
                        stage,
                        selected,
                        active_categories=stage_categories,
                        max_prompt_bytes=effective_max,
                        analysis=analysis,
                    ),
                    fits=lambda prompt: len(prompt.encode("utf-8")) <= effective_max,
                    prompt_ceiling_bytes=effective_max,
                )
                return len(admission.prompt.encode("utf-8"))
            except PromptContextOverflow as exc:
                return (
                    exc.rendered_prompt_bytes
                    if exc.rendered_prompt_bytes is not None
                    else effective_max + 1
                )
        rendered = renderer(
            stage,
            request,
            active_categories=stage_categories,
            max_prompt_bytes=effective_max,
            analysis=analysis,
        )
        return len(rendered.encode("utf-8"))

    max_rendered = 0
    for stage in stages:
        stage_categories = (
            tuple(cat for cat in stage.categories if cat.id in active_ids)
            if active_ids is not None
            else stage.categories
        )
        if not stage_categories:
            continue
        max_rendered = max(max_rendered, _measure_stage(stage, stage_categories))
    return max_rendered


def _chunk_context_note(
    related_paths: tuple[str, ...],
    *,
    chunk_index: int | None = None,
    total_chunks: int | None = None,
    chunk_paths: tuple[str, ...] = (),
    total_changed_paths: int | None = None,
    max_paths_bytes: int = 8192,
) -> str:
    slice_desc = (
        f"Chunk {chunk_index}/{total_chunks}"
        if chunk_index is not None and total_chunks is not None
        else "This chunk"
    )
    lines = [
        f"{slice_desc} is one partial slice of a multi-chunk PR review; sibling chunks review the remaining changed files and/or remaining hunks of split files."
    ]
    if chunk_paths:
        in_chunk, _ = _bounded_scope_manifest(
            chunk_paths,
            max_paths=MAX_COVERAGE_PATHS,
            max_bytes=max(256, max_paths_bytes // 2),
        )
        if in_chunk:
            lines.append(f"Files in this chunk: {in_chunk}")
    lines.append(
        "Do NOT report absent sibling files, chunk boundaries, or symbols defined in sibling chunks/files as truncation, syntax errors, or blocking defects. "
        "Scope `summary` strictly to the files and hunks supplied in THIS chunk."
    )
    if related_paths:
        expected_other = (
            max(len(related_paths), total_changed_paths - len(set(chunk_paths)))
            if total_changed_paths is not None
            else len(related_paths)
        )
        related_manifest, _ = _bounded_scope_manifest(
            related_paths,
            max_paths=MAX_COVERAGE_PATHS,
            max_bytes=max(256, max_paths_bytes),
            total_count=expected_other,
        )
        lines.append("")
        lines.append("<related-changed-paths-not-in-chunk>")
        lines.append(related_manifest)
        lines.append("</related-changed-paths-not-in-chunk>")
    return "\n".join(lines)


def _chunk_scope_label(
    chunk: ReviewChunk,
    *,
    total_chunks: int,
    analysis: DiffAnalysis,
) -> str:
    items: tuple[str, ...] = chunk.paths
    if len(chunk.paths) == 1 and chunk.hunk_indexes:
        path = chunk.paths[0]
        file_hunk_indexes = {
            hunk.index
            for hunk in analysis.hunk_records
            if path in (hunk.new_path, hunk.old_path)
        }
        if file_hunk_indexes - set(chunk.hunk_indexes):
            shown_hunks = ", ".join(f"#{idx}" for idx in chunk.hunk_indexes[:3])
            extra = len(chunk.hunk_indexes) - 3
            if extra > 0:
                shown_hunks += f", +{extra} more"
            items = (f"{path} hunk {shown_hunks}",)
    return _format_scope_label("Chunk", chunk.index, total_chunks, items)


@dataclass(frozen=True)
class _CoverageDecision:
    mode: str
    skip_provider: bool
    reviewed_paths: tuple[str, ...]
    reviewed_paths_bound: tuple[str, ...] | None
    related_paths: tuple[str, ...]
    previous_findings: tuple[FindingLifecycle, ...]
    generation: int
    evidence_confirmed: tuple[str, ...]
    current_key: ReviewContextCacheKey | None


@dataclass(frozen=True)
class _ValidatedStageOutput:
    summary: str | None
    comments: tuple[ReviewComment, ...]
    proposals: tuple[LearningProposal, ...]


@dataclass(frozen=True)
class ReviewRun:
    """Structured outcome for one ``ReviewService`` attempt.

    ``result`` is present only when a publisher-ready aggregate was produced.
    ``error`` preserves the original fail-closed exception for callers of
    ``review()``; logs and ``outcome.diagnostic`` never include that text.
    ``context_admission`` is the per-batch document admission record for
    executed unified batches; it is a log diagnostic, never published.
    """

    outcome: RunOutcome
    result: ReviewResult | None = None
    error: BaseException | None = None
    context_admission: Mapping[str, object] | None = None
    bounded_stop_execution: str | None = None
    pending_reasons: tuple[str, ...] = ()
    analysis_accounted: bool = False
    analysis_complete: bool | None = None
    # Non-sensitive local sanitization provenance recorded during this run.
    sanitization_provenance: tuple[dict[str, object], ...] = ()
    # Ephemeral primary snapshot only for an explicit post-finalization shadow
    # replay. It is not serialized into real output, checkpoints or publication.
    shadow_primary: ReviewResult | None = None
    _reconciliation_coverage: _CoverageDecision | None = field(
        default=None, repr=False, compare=False
    )


def _reconcile_lifecycles(
    comments: tuple[ReviewComment, ...],
    coverage: _CoverageDecision,
    *,
    review_complete: bool,
) -> tuple[FindingLifecycleRecord, ...]:
    current = tuple(
        finding_lifecycle_for_comment(comment, generation=coverage.generation)
        for comment in comments
    )
    lifecycles = reconcile_finding_set(
        coverage.previous_findings,
        current,
        review_complete=review_complete,
        reviewed_paths=coverage.reviewed_paths_bound,
        evidence_confirmed_concerns=coverage.evidence_confirmed,
        generation=coverage.generation,
    )
    return tuple(
        FindingLifecycleRecord(item.fingerprint, item.state) for item in lifecycles
    )


def _withhold_provider_completion(result: ReviewResult) -> ReviewResult:
    return replace(
        result,
        review_status=(
            "partial" if result.review_status == "complete" else result.review_status
        ),
        provider_completion="unqualified",
        coverage_only_partial=False,
        publication_selection=None,
    )


def same_admitted_primary(primary: ReviewResult, admitted: ReviewResult) -> bool:
    """ReviewResult verifies the verdict's comment and admission digests."""
    return (
        isinstance(admitted, ReviewResult)
        and admitted.review_verdict is not None
        and len(primary.comments) == len(admitted.comments)
        and all(
            left.to_dict() == right.to_dict() and type(right.effective_blocking) is bool
            for left, right in zip(primary.comments, admitted.comments, strict=True)
        )
    )


def _location_valid(comment: ReviewComment, analysis: DiffAnalysis) -> bool:
    if comment.side == "FILE":
        return comment.path in analysis.changed_paths
    if comment.side == "LEFT":
        return comment.line in analysis.deleted_lines.get(comment.path, frozenset())
    return comment.line in analysis.changed_lines.get(comment.path, frozenset())


def _retain_comment(comment: ReviewComment, analysis: DiffAnalysis) -> ReviewComment:
    if _location_valid(comment, analysis):
        return comment
    if comment.path in analysis.changed_paths:
        return replace(comment, line=None, side="FILE")
    return comment


def review_work_policy_digest(
    work_budgets: ReviewWorkBudgets,
    budget: ResourceBudget,
    capabilities: ProviderCapabilities | None = None,
    *,
    decision: DecisionConfiguration | None = None,
    generated_mirrors: Sequence[GeneratedMirrorRule] = (),
) -> str | None:
    """Compute review configuration identity without constructing a provider."""

    if decision is not None and decision.verdict_mode == "shadow":
        decision = decision.legacy_configuration()
    if decision is not None and decision.enabled:
        from .decision_provider import digest

        return digest(
            {
                "review": review_work_policy_digest(
                    work_budgets,
                    budget,
                    capabilities,
                    generated_mirrors=generated_mirrors,
                ),
                "decision": decision.digest(),
            }
        )
    if work_budgets.mode != "unified":
        return None
    from .evidence import evidence_digest
    from .hunk_subdivision import HUNK_SUBDIVISION_POLICY
    from .request_packing import PRIMARY_WIRE_ADMISSION_POLICY

    payload: dict[str, object] = {
        "primary_wire_admission": PRIMARY_WIRE_ADMISSION_POLICY,
        "mechanism": "unified:v1",
        "hunk_subdivision_policy": HUNK_SUBDIVISION_POLICY,
        "shared_document_prompt_format": SHARED_DOCUMENT_PROMPT_FORMAT,
        "prompt_context_policy": PROMPT_CONTEXT_POLICY,
        "budgets": work_budgets.policy_document(),
        "resource_budget": asdict(budget),
        "capabilities": asdict(capabilities) if capabilities else None,
    }
    if generated_mirrors:
        from .mirror_sandbox import MIRROR_SANDBOX_IMAGE

        payload["generated_mirrors"] = [asdict(rule) for rule in generated_mirrors]
        payload["generated_mirror_isolation"] = MIRROR_SANDBOX_IMAGE
    return evidence_digest(payload)


class ReviewService:
    """Run and validate a review independently of GitHub and model vendors.

    Instances are reusable, but ``review()`` is not thread-safe: concurrent
    calls would race on the per-run ``_provider_calls`` budget counter.
    """

    @property
    def _uses_stage_limits(self) -> bool:
        return any(
            provider_stage_limits(self._provider_for_stage(stage)).overridden
            for stage in self.stages
        )

    @property
    def work_policy_digest(self) -> str | None:
        policy = review_work_policy_digest(
            self.work_budgets,
            self.budget,
            self.capabilities,
            decision=self.decision_configuration,
            generated_mirrors=self.generated_mirrors,
        )
        decision_transport = getattr(self.decision_provider, "transport_identity", None)
        if (
            not self._uses_stage_limits
            and getattr(self.provider, "transport_identity", None) is None
            and decision_transport is None
        ):
            return policy
        providers = {
            stage.name: self._provider_for_stage(stage) for stage in self.stages
        }
        from .evidence import evidence_digest
        from .execution import provider_work_identity

        return evidence_digest(
            {
                "domain": "reviewsensei:review-stage-limits:v1",
                "work": policy,
                "stages": {
                    stage: provider_work_identity(adapter)
                    for stage, adapter in providers.items()
                },
                "resource_budget": asdict(self.budget),
                **(
                    {"decision_transport": decision_transport}
                    if decision_transport
                    else {}
                ),
            }
        )

    def __init__(
        self,
        provider: ReviewProvider,
        *,
        enforce_locations: bool = True,
        stages: Sequence[Stage] | None = None,
        stage_providers: Mapping[str, ReviewProvider] | None = None,
        budget: ResourceBudget | None = None,
        cache: ReviewContextCache | None = None,
        work_budgets: ReviewWorkBudgets | None = None,
        capabilities: ProviderCapabilities | None = None,
        decision_provider: ReviewDecisionProvider | None = None,
        verification_provider: ReviewProvider | None = None,
        decision_configuration: DecisionConfiguration | None = None,
        generated_mirrors: Sequence[GeneratedMirrorRule] = (),
    ) -> None:
        self.decision_configuration = decision_configuration or DecisionConfiguration()
        self.decision_provider = decision_provider
        self.verification_provider = verification_provider
        if self.decision_configuration.enabled and (
            decision_provider is None
            or decision_provider.name != self.decision_configuration.provider
            or decision_provider.model != self.decision_configuration.model
        ):
            raise ReviewInputError(
                "enabled decision adapter does not match configuration"
            )
        if not self.decision_configuration.enabled and (
            decision_provider is not None or verification_provider is not None
        ):
            raise ReviewInputError(
                "decision adapter requires explicit opt-in configuration"
            )
        self.provider = provider
        self.enforce_locations = enforce_locations
        self.stages = tuple(stages) if stages is not None else DEFAULT_STAGES
        self.stage_providers = dict(stage_providers or {})
        self.budget = budget if budget is not None else ResourceBudget.create()
        self._provider_calls = 0
        self.cache = cache
        self.work_budgets = work_budgets or ReviewWorkBudgets()
        self.capabilities = capabilities
        self.generated_mirrors = tuple(generated_mirrors)
        if any(
            not isinstance(rule, GeneratedMirrorRule) for rule in self.generated_mirrors
        ):
            raise ReviewInputError(
                "generated_mirrors must contain only GeneratedMirrorRule values"
            )
        if not isinstance(self.work_budgets, ReviewWorkBudgets) or (
            capabilities is not None
            and not isinstance(capabilities, ProviderCapabilities)
        ):
            raise ReviewInputError("review work configuration is invalid")
        if not self.stages:
            raise ReviewInputError("review must contain at least one configured stage")
        if any(not isinstance(stage, Stage) for stage in self.stages):
            raise ReviewInputError("review stages must contain only Stage values")
        stage_names = [stage.name.strip() for stage in self.stages]
        if len(stage_names) != len(set(stage_names)):
            raise ReviewInputError("review stage names must be unique")
        category_definitions: dict[str, ReviewCategory] = {}
        for stage in self.stages:
            for category in stage.categories:
                existing = category_definitions.setdefault(category.id, category)
                if existing != category:
                    raise ReviewInputError(
                        "review category ids must have consistent definitions across stages"
                    )
        self.review_categories = tuple(category_definitions.values())
        if any(
            not isinstance(name, str) or not name.strip()
            for name in self.stage_providers
        ):
            raise ReviewInputError("stage provider names must be non-empty strings")
        unknown_stage_providers = set(self.stage_providers) - set(stage_names)
        if unknown_stage_providers:
            raise ReviewInputError("stage providers must match configured stage names")
        if not isinstance(self.budget, ResourceBudget):
            raise ReviewInputError("review budget must be a ResourceBudget value")

    def _provider_for_stage(
        self, stage: Stage, *, default: ReviewProvider | None = None
    ) -> ReviewProvider:
        return self.stage_providers.get(stage.name, default or self.provider)

    def request_window_bytes(
        self,
        request: ReviewRequest,
        resource: ResourceBudget,
        *,
        provider_override: ReviewProvider | None = None,
    ) -> int:
        """Resolve the shared window from the selected stage and Decision routes."""
        caps = []
        for stage in self.stages:
            provider = self._provider_for_stage(stage, default=provider_override)
            model = (
                request.model
                if getattr(provider, "allow_model_override", True)
                else None
            ) or provider.model
            if self.capabilities is not None:
                self.capabilities.require_provider(provider, model=model)
            effective = self.work_budgets.effective(
                limits=request.limits,
                resource=resource,
                mode="discovery",
                capabilities=self.capabilities,
                output_tokens=provider_output_tokens(provider),
                context_output_reserve_tokens=provider_stage_limits(
                    provider
                ).context_output_reserve_tokens,
            )
            ceiling = effective.effective_prompt_ceiling_bytes()
            caps.append(route_input_ceiling(provider, ceiling))
        live_decision = self.decision_configuration
        if live_decision.verdict_mode == "shadow":
            live_decision = live_decision.legacy_configuration()
        if live_decision.enabled:
            # Verification has its own admitted input window even when every
            # discovery stage has a separate route.
            caps.extend(
                (
                    route_input_ceiling(
                        self.decision_provider, resource.max_prompt_bytes
                    ),
                    route_input_ceiling(
                        self.verification_provider
                        or provider_override
                        or self.provider,
                        resource.max_prompt_bytes,
                    ),
                )
            )
        return min(caps)

    def context_cache_key(
        self,
        request: ReviewRequest,
        *,
        profile: str = "default",
        provider_override: ReviewProvider | None = None,
    ) -> ReviewContextCacheKey | None:
        """Resolve the same provider/model selection used for actual execution."""
        active = provider_override or self.provider

        def selected_model(provider: ReviewProvider) -> str | None:
            if getattr(provider, "allow_model_override", True):
                return request.model or provider.model
            return provider.model

        model = selected_model(active)
        if not isinstance(model, str) or not model.strip():
            return None
        bindings: dict[str, tuple[str, str]] = {}
        for stage in self.stages:
            selected = self._provider_for_stage(stage, default=active)
            stage_model = selected_model(selected)
            if not isinstance(stage_model, str) or not stage_model.strip():
                return None
            bindings[stage.name] = (selected.name, stage_model)
        if self.work_policy_digest is not None:
            if request.work_policy_digest not in {None, self.work_policy_digest}:
                raise ReviewInputError("review request work policy identity is invalid")
            request = replace(request, work_policy_digest=self.work_policy_digest)
        return build_review_context_cache_key(
            request,
            provider_name=active.name,
            stages=self.stages,
            profile=profile,
            effective_model=model,
            stage_provider_bindings=bindings,
        )

    def _continuation_scope_digest(
        self,
        request: ReviewRequest,
        *,
        provider: ReviewProvider,
        profile: str,
        budget: ResourceBudget,
        incremental: IncrementalReviewPlan | None,
    ) -> str:
        """Bind reusable coverage to the complete request and public execution identity."""
        from .evidence import evidence_digest

        scope_request = asdict(
            replace(
                request, metadata=dict(request.metadata), targeted_diff_evidence=None
            )
        )
        if request.targeted_diff_evidence is not None:
            scope_request["targeted_diff_evidence"] = (
                request.targeted_diff_evidence.digest
            )
        else:
            scope_request.pop("targeted_diff_evidence")
        # Bind host-provided evidence on continuation while preserving legacy empty scopes.
        if not request.discovery_hunk_record_digests:
            scope_request.pop("discovery_hunk_record_digests")
        if request.decision_whole_diff_paths is None:
            scope_request.pop("decision_whole_diff_paths")
        return evidence_digest(
            {
                "domain": "reviewsensei:partial-continuation-scope:v1",
                "request": scope_request,
                "stages": [asdict(stage) for stage in self.stages],
                "routing": [
                    {
                        "stage": stage.name,
                        "provider": selected.name,
                        "model": selected.model,
                        **(
                            {"operational_limits": limits.identity()}
                            if (limits := provider_stage_limits(selected)).overridden
                            else {}
                        ),
                        **(
                            {"reasoning_effort": effort}
                            if (effort := getattr(selected, "reasoning_effort", None))
                            is not None
                            else {}
                        ),
                    }
                    for stage in self.stages
                    for selected in (self._provider_for_stage(stage, default=provider),)
                ],
                "profile": profile,
                "enforce_locations": self.enforce_locations,
                "work_budgets": self.work_budgets.policy_document(),
                "resource_budget": asdict(budget),
                "capabilities": asdict(self.capabilities)
                if self.capabilities
                else None,
                "incremental": asdict(incremental) if incremental is not None else None,
            }
        )

    @staticmethod
    def _bind_continuation_scope(run: ReviewRun, digest: str) -> ReviewRun:
        if run.result is None:
            return run
        try:
            result = replace(run.result, continuation_scope_digest=digest)
            if run.bounded_stop_execution is not None:
                from .remaining_progress import execution_receipt

                result = replace(
                    result,
                    bounded_work_receipt=execution_receipt(
                        result,
                        execution_identity=run.bounded_stop_execution,
                        provider_calls=run.outcome.provider_calls,
                    ),
                )
        except ReviewInputError as exc:
            if "review result exceeds the configured size limit" not in str(exc):
                raise
            return replace(
                run,
                outcome=replace(
                    run.outcome, status="budget_exhausted", diagnostic="output_budget"
                ),
                result=None,
                error=None,
            )
        return replace(run, result=result)

    @staticmethod
    def _source_context_coverage(request: ReviewRequest) -> object | None:
        source = request.source_context
        if source is None:
            return None
        from .context import SourceContextSelection

        if not isinstance(source, SourceContextSelection):
            return None
        return source.coverage(untrusted_head_sha=request.untrusted_head_sha)

    def concurrency_plan(self, request: ReviewRequest) -> ReviewConcurrencyPlan:
        """Return the host-enforced concurrency policy for ``request``."""

        return ReviewConcurrencyPlan.for_request(
            request, provider_name=self.provider.name
        )

    def _attach_coverage(
        self, result: ReviewResult, coverage: CoverageManifest
    ) -> ReviewResult:
        from .human_file_review import coverage_only_binary

        status = self._status_with_coverage(result.review_status, coverage)
        updated = replace(
            result,
            coverage=coverage,
            review_status=status,
            coverage_only_partial=(
                (result.coverage_only_partial and coverage_only_binary(coverage))
                or (
                    result.review_status == "complete"
                    and coverage_only_binary(coverage)
                )
            ),
        )
        return _remember_result_work_policy(
            updated,
            self.work_policy_digest
            if self.work_budgets.mode == "unified" or self._uses_stage_limits
            else None,
        )

    @staticmethod
    def _status_with_coverage(status: str, coverage: CoverageManifest) -> str:
        if status == "complete" and not coverage.fully_reviewed:
            if not coverage.enumeration_complete:
                status = "incomplete"
            else:
                status = "partial"
        return status

    @staticmethod
    def _run_outcome_for_result(result: ReviewResult) -> tuple[str, str | None]:
        status = result.review_status
        if status == "partial":
            return "partial", "partial_coverage"
        if status == "incomplete":
            return "partial", "no_validated_result"
        if status == "summary-only":
            return "partial", "partial_coverage"
        return "reviewed", None

    def _review_chunks_run(
        self,
        request: ReviewRequest,
        plan: LargeChangePlan,
        *,
        provider: ReviewProvider,
        tracker: ResourceBudgetTracker,
        stage_summary: dict[str, str],
        incremental: IncrementalReviewPlan | None,
        current_key: ReviewContextCacheKey | None,
        trusted_base_sha: str | None,
        trusted_head_sha: str | None,
        profile: str,
        prior_partial: ReviewResult | None = None,
    ) -> ReviewRun:
        """Run bounded chunk orchestration against one shared resource budget."""
        tracker.budget = replace(
            tracker.budget,
            max_provider_calls=min(
                tracker.budget.max_provider_calls,
                request.work_budget.max_provider_calls,
            ),
        )
        accumulated_summary = ""
        accumulated_comments: list[ReviewComment] = []
        accumulated_proposals: list[LearningProposal] = []
        prior_reviewed_files = 0
        prior_reviewed_hunks = 0
        if (
            prior_partial is not None
            and prior_partial.review_status == "partial"
            and prior_partial.coverage is not None
            and prior_partial.coverage.enumeration_complete
        ):
            prior_reviewed_files = sum(
                1
                for entry in prior_partial.coverage.files
                if entry.outcome == "reviewed"
            )
            prior_reviewed_hunks = sum(
                1
                for entry in prior_partial.coverage.hunks
                if entry.outcome == "reviewed"
            )
            if prior_reviewed_files > 0 or prior_reviewed_hunks > 0:
                accumulated_summary = prior_partial.summary
                accumulated_comments.extend(prior_partial.comments)
                accumulated_proposals.extend(prior_partial.learning_proposals)
        coverage = plan.coverage
        actual_failure = False
        clean_limit_stop = False
        chunks_completed = 0
        last_model = request.model

        def tracker_exhausted() -> bool:
            return (
                tracker.elapsed_ms() >= tracker.budget.timeout_ms
                or tracker.metered_provider_calls >= tracker.budget.max_provider_calls
            )

        def call_limit_reached() -> bool:
            return tracker.metered_provider_calls >= tracker.budget.max_provider_calls

        for chunk in plan.reviewable_chunks:
            if tracker_exhausted():
                clean_limit_stop = call_limit_reached()
                coverage = apply_chunk_outcomes(
                    coverage,
                    paths=chunk.paths,
                    hunk_indexes=chunk.hunk_indexes,
                    outcome="budget-exhausted",
                    reason="provider-call-budget",
                    limits=request.limits,
                )
                for item in plan.reviewable_chunks:
                    if item.index > chunk.index:
                        coverage = apply_chunk_outcomes(
                            coverage,
                            paths=item.paths,
                            hunk_indexes=item.hunk_indexes,
                            outcome="budget-exhausted",
                            reason="provider-call-budget",
                            limits=request.limits,
                        )
                break
            instructions: str | None = request.instructions
            if (
                len(plan.reviewable_chunks) > 1
                or chunk.related_paths
                or set(chunk.paths) != set(plan.analysis.changed_paths)
            ):
                base_instruction_bytes = (
                    len(request.instructions.encode("utf-8")) + 2
                    if request.instructions
                    else 0
                )
                remaining_instruction_bytes = max(
                    0, request.limits.max_instructions_bytes - base_instruction_bytes
                )
                note = _chunk_context_note(
                    chunk.related_paths,
                    chunk_index=chunk.index,
                    total_chunks=len(plan.reviewable_chunks),
                    chunk_paths=chunk.paths,
                    total_changed_paths=len(plan.analysis.changed_paths),
                    max_paths_bytes=min(
                        8192, max(256, remaining_instruction_bytes - 1024)
                    ),
                )
                if len(note.encode("utf-8")) <= remaining_instruction_bytes:
                    instructions = (
                        f"{request.instructions}\n\n{note}"
                        if request.instructions
                        else note
                    )
            chunk_request = replace(
                request,
                diff=chunk.diff,
                instructions=instructions,
                orchestrate_large_changes=False,
            )
            try:
                chunk_run = self._run_analysis(
                    chunk_request,
                    incremental=incremental,
                    current_key=current_key,
                    trusted_base_sha=trusted_base_sha,
                    trusted_head_sha=trusted_head_sha,
                    profile=profile,
                    tracker=tracker,
                    provider_override=provider,
                    attach_change_coverage=False,
                )
            except (ReviewInputError, ContextLoadError, ReviewFormatError) as exc:
                actual_failure = True
                if isinstance(exc, ChunkPreflightError):
                    coverage = apply_chunk_outcomes(
                        coverage,
                        paths=chunk.paths,
                        hunk_indexes=chunk.hunk_indexes,
                        outcome="unsupported",
                        reason="chunk-preflight-failed",
                        limits=request.limits,
                    )
                elif call_limit_reached():
                    coverage = apply_chunk_outcomes(
                        coverage,
                        paths=chunk.paths,
                        hunk_indexes=chunk.hunk_indexes,
                        outcome="budget-exhausted",
                        reason="provider-call-budget",
                        limits=request.limits,
                    )
                    for item in plan.reviewable_chunks:
                        if item.index > chunk.index:
                            coverage = apply_chunk_outcomes(
                                coverage,
                                paths=item.paths,
                                hunk_indexes=item.hunk_indexes,
                                outcome="budget-exhausted",
                                reason="provider-call-budget",
                                limits=request.limits,
                            )
                    break
                else:
                    coverage = apply_chunk_outcomes(
                        coverage,
                        paths=chunk.paths,
                        hunk_indexes=chunk.hunk_indexes,
                        outcome="partially-reviewed",
                        reason="chunk-failed",
                        limits=request.limits,
                    )
                continue
            if chunk_run.error is not None or chunk_run.result is None:
                actual_failure = True
                chunk_outcome = (
                    "budget-exhausted" if call_limit_reached() else "partially-reviewed"
                )
                chunk_reason = (
                    "provider-call-budget" if call_limit_reached() else "chunk-failed"
                )
                coverage = apply_chunk_outcomes(
                    coverage,
                    paths=chunk.paths,
                    hunk_indexes=chunk.hunk_indexes,
                    outcome=chunk_outcome,
                    reason=chunk_reason,
                    limits=request.limits,
                )
                if call_limit_reached():
                    for item in plan.reviewable_chunks:
                        if item.index > chunk.index:
                            coverage = apply_chunk_outcomes(
                                coverage,
                                paths=item.paths,
                                hunk_indexes=item.hunk_indexes,
                                outcome="budget-exhausted",
                                reason="provider-call-budget",
                                limits=request.limits,
                            )
                    break
                continue
            chunk_result = chunk_run.result
            if chunk_result.coverage is not None and any(
                entry.reason == "no-review-stage"
                for entry in chunk_result.coverage.files
            ):
                actual_failure = True
                # A filtered or summary-only pipeline validates no review work.
                # Never turn its optimistic plan into cross-file evidence.
                coverage = apply_chunk_outcomes(
                    coverage,
                    paths=chunk.paths,
                    hunk_indexes=chunk.hunk_indexes,
                    outcome="unsupported",
                    reason="no-review-stage",
                    limits=request.limits,
                )
                continue
            chunks_completed += 1
            chunk_summary = chunk_result.summary
            if len(plan.reviewable_chunks) > 1:
                chunk_label = _chunk_scope_label(
                    chunk,
                    total_chunks=len(plan.reviewable_chunks),
                    analysis=plan.analysis,
                )
                chunk_summary = (
                    _format_scoped_summary(chunk_summary, label=chunk_label) or ""
                )
            accumulated_summary = (
                f"{accumulated_summary}\n\n{chunk_summary}"
                if accumulated_summary and chunk_summary
                else accumulated_summary or chunk_summary
            )
            accumulated_comments.extend(chunk_result.comments)
            accumulated_proposals.extend(chunk_result.learning_proposals)
            last_model = chunk_result.model
            if chunk_result.review_status != "complete":
                actual_failure = True
                if chunk_result.review_status == "incomplete":
                    chunk_outcome = "budget-exhausted"
                    chunk_reason = "incomplete-enumeration"
                else:
                    chunk_outcome = "partially-reviewed"
                    chunk_reason = "cross-file-relationship"
                coverage = apply_chunk_outcomes(
                    coverage,
                    paths=chunk.paths,
                    hunk_indexes=chunk.hunk_indexes,
                    outcome=chunk_outcome,
                    reason=chunk_reason,
                    limits=request.limits,
                )
                if chunk_result.review_status == "incomplete":
                    coverage = CoverageManifest(
                        files=coverage.files,
                        hunks=coverage.hunks,
                        enumeration_complete=False,
                        enumerated_paths=coverage.enumerated_paths,
                        limits=coverage.limits,
                    )
            elif chunk_result.coverage is not None:
                coverage = merge_chunk_coverage(
                    coverage,
                    chunk_result.coverage,
                    paths=chunk.paths,
                    hunk_indexes=chunk.hunk_indexes,
                    limits=request.limits,
                )
            if call_limit_reached():
                clean_limit_stop = any(
                    item.index > chunk.index for item in plan.reviewable_chunks
                )
                for item in plan.reviewable_chunks:
                    if item.index > chunk.index:
                        coverage = apply_chunk_outcomes(
                            coverage,
                            paths=item.paths,
                            hunk_indexes=item.hunk_indexes,
                            outcome="budget-exhausted",
                            reason="provider-call-budget",
                            limits=request.limits,
                        )
                break
        planned_chunks = len(plan.reviewable_chunks)
        has_prior_progress = (
            prior_reviewed_files > 0
            or prior_reviewed_hunks > 0
            or (
                prior_partial is not None
                and prior_partial.review_status == "partial"
                and prior_partial.coverage is not None
                and prior_partial.coverage.enumeration_complete
            )
        )
        no_progress_detected = False
        if chunks_completed == 0 and not has_prior_progress:
            review_status = "incomplete"
        elif chunks_completed < planned_chunks or not coverage.fully_reviewed:
            review_status = "partial"
            if has_prior_progress:
                now_reviewed_files = sum(
                    1 for entry in coverage.files if entry.outcome == "reviewed"
                )
                now_reviewed_hunks = sum(
                    1 for entry in coverage.hunks if entry.outcome == "reviewed"
                )
                if (
                    now_reviewed_files <= prior_reviewed_files
                    and now_reviewed_hunks <= prior_reviewed_hunks
                ):
                    no_progress_detected = True
                    no_progress_note = (
                        "No progress on remaining unreviewed coverage; next action: "
                        "@reviewsensei accept-coverage-uncertainty --reason <reason> "
                        "or @reviewsensei pause."
                    )
                    accumulated_summary = (
                        f"{accumulated_summary}\n\n{no_progress_note}"
                        if accumulated_summary
                        else no_progress_note
                    )
        else:
            review_status = "complete"
        try:
            result = ReviewResult(
                summary=accumulated_summary
                or "Review incomplete: no chunk produced a validated result.",
                comments=tuple(accumulated_comments),
                provider=provider.name,
                model=last_model,
                learning_proposals=tuple(accumulated_proposals),
                limits=request.limits,
                review_status=review_status,
                source_context_coverage=self._source_context_coverage(request),
            )
        except ReviewInputError as exc:
            if "exceeds the configured" in str(exc):
                return self._finish_run(
                    tracker=tracker,
                    status="budget_exhausted",
                    stage_summary=stage_summary,
                    diagnostic="output_budget",
                    repository=request.repository,
                    pull_request_number=request.pull_request_number,
                )
            error = ReviewFormatError(
                "provider output exceeds the configured result limits"
            )
            error.__cause__ = exc
            return self._finish_run(
                tracker=tracker,
                status="provider_failed",
                stage_summary=stage_summary,
                diagnostic="invalid_provider_output",
                error=error,
                repository=request.repository,
                pull_request_number=request.pull_request_number,
            )
        from .human_file_review import coverage_only_binary

        if (
            planned_chunks
            and chunks_completed == planned_chunks
            and coverage_only_binary(coverage)
        ):
            result = replace(result, coverage=coverage, coverage_only_partial=True)
        result = self._attach_coverage(result, coverage)
        status, diagnostic = self._run_outcome_for_result(result)
        if no_progress_detected:
            diagnostic = "no-progress"
        return self._finish_run(
            tracker=tracker,
            status=status,
            stage_summary=stage_summary,
            diagnostic=diagnostic,
            result=result,
            repository=request.repository,
            pull_request_number=request.pull_request_number,
            bounded_stop=(
                result.review_status == "partial"
                and clean_limit_stop
                and not actual_failure
                and chunks_completed > 0
                and not no_progress_detected
                and coverage.enumeration_complete
            ),
        )

    def review(
        self,
        request: ReviewRequest,
        *,
        incremental: IncrementalReviewPlan | None = None,
        current_key: ReviewContextCacheKey | None = None,
        trusted_base_sha: str | None = None,
        trusted_head_sha: str | None = None,
        profile: str = "default",
        budget: ResourceBudget | None = None,
        prior_partial: ReviewResult | None = None,
        expected_policy_digest: str | None = None,
        expected_configuration_digest: str | None = None,
        expected_evidence_digest: str | None = None,
        monotonic: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> ReviewResult:
        """Return a validated review result or raise on failure.

        Raises ``ReviewInputError`` when resource budgets are exhausted.
        Other failures surface as ``ReviewFormatError`` or ``ProviderError``.
        """

        run = self.run(
            request,
            incremental=incremental,
            current_key=current_key,
            trusted_base_sha=trusted_base_sha,
            trusted_head_sha=trusted_head_sha,
            profile=profile,
            budget=budget,
            prior_partial=prior_partial,
            expected_policy_digest=expected_policy_digest,
            expected_configuration_digest=expected_configuration_digest,
            expected_evidence_digest=expected_evidence_digest,
            monotonic=monotonic,
            sleeper=sleeper,
        )
        if run.error is not None:
            raise run.error
        if run.result is None:
            if run.outcome.status == "budget_exhausted":
                raise ReviewInputError("resource budget exhausted")
            raise ReviewFormatError("provider request failed")
        return run.result

    def run(self, request: ReviewRequest, **kwargs: Any) -> ReviewRun:
        wall_clock_ms = kwargs.pop("wall_clock_ms", None)
        outer_deadline_ms = kwargs.pop("outer_deadline_ms", None)
        decision_kwargs = {
            key: kwargs.pop(key)
            for key in (
                "evidence_session",
                "evidence_fetcher",
                "candidate_namespace",
                "finding_classification",
                "unresolved_carried_blockers",
            )
            if key in kwargs
        }
        verified_snapshot_sha = kwargs.pop(
            "decision_head_sha", kwargs.get("trusted_head_sha") or request.head_sha
        )
        collect_shadow = kwargs.pop("collect_shadow_snapshot", False)
        admit_primary = kwargs.pop("decision_admit_primary", None)
        task_id = (
            f"{request.repository}#{request.pull_request_number}:{request.head_sha}"
        )
        tracker = kwargs.get("tracker")
        if tracker is None:
            tracker = ResourceBudgetTracker(
                kwargs.get("budget") or self.budget,
                monotonic=kwargs.get("monotonic") or time.monotonic,
                sleeper=kwargs.get("sleeper") or time.sleep,
            )
            kwargs["tracker"] = tracker
        unqualified_before = tracker.unqualified_review_outputs
        prior_partial = kwargs.get("prior_partial")

        def unqualified_completion() -> bool:
            return tracker.unqualified_review_outputs > unqualified_before or (
                isinstance(prior_partial, ReviewResult)
                and prior_partial.provider_completion == "unqualified"
            )

        with sanitization_scope(task_id=task_id, surface="primary_review") as session:

            def finish(run: ReviewRun) -> ReviewRun:
                run = replace(
                    run,
                    sanitization_provenance=session.snapshot_provenance(),
                    _reconciliation_coverage=None,
                )
                review = run.result
                if review is None or not unqualified_completion():
                    return run
                # Native Decision uses validated discovery coverage. A final
                # review additionally needs evidence that generation stopped.
                return replace(
                    run,
                    result=_withhold_provider_completion(review),
                    outcome=replace(
                        run.outcome,
                        status="action_required",
                        diagnostic=(
                            run.outcome.diagnostic or "qualification_unverified"
                        ),
                        provider_completion="unqualified",
                    ),
                )

            if not self.decision_configuration.enabled:
                return finish(self._run_analysis(request, **kwargs))
            from .review_decision import run_decisions

            run = self._run_analysis(request, **kwargs)
            if run.result is None:
                return finish(run)
            assert self.decision_provider is not None
            snapshot_request = replace(
                request,
                base_sha=kwargs.get("trusted_base_sha") or request.base_sha,
                head_sha=kwargs.get("trusted_head_sha") or request.head_sha,
            )
            analysis_complete = (
                run.outcome.status == "reviewed"
                and run.result.review_status == "complete"
            )
            # A trusted host may run its existing deterministic admission over this
            # exact primary inventory. Do not turn reordered/selected/carried
            # comments into original candidates, or infer class from model labels.
            primary = run.result
            shadow_primary = None
            if collect_shadow and self.decision_configuration.verdict_mode == "shadow":
                shadow_primary = (
                    _withhold_provider_completion(primary)
                    if unqualified_completion()
                    else primary
                )
            if self.decision_configuration.verdict_mode == "enforce":
                snapshot_request = replace(
                    snapshot_request, head_sha=verified_snapshot_sha
                )
                if admit_primary is not None:
                    classified = admit_primary(primary)
                    if same_admitted_primary(primary, classified):
                        primary = classified
                        decision_kwargs["finding_classification"] = (
                            "validated-inputs-v1"
                        )
                    else:
                        decision_kwargs.pop("finding_classification", None)
            unqualified_before_verification = tracker.unqualified_review_outputs
            result = run_decisions(
                snapshot_request,
                primary,
                provider=self.decision_provider,
                review_provider=self.verification_provider
                or kwargs.get("provider_override")
                or self.provider,
                settings=self.decision_configuration,
                tracker=tracker,
                incremental=kwargs.get("incremental"),
                total_output_limit=self.work_budgets.max_total_output_bytes,
                analysis_complete=analysis_complete,
                wall_clock_ms=wall_clock_ms,
                outer_deadline_ms=outer_deadline_ms,
                **decision_kwargs,
            )
            coverage = run._reconciliation_coverage
            if (
                tracker.unqualified_review_outputs > unqualified_before_verification
                and coverage is not None
                and coverage.previous_findings
            ):
                result = replace(
                    result,
                    finding_lifecycles=_reconcile_lifecycles(
                        run.result.comments, coverage, review_complete=False
                    ),
                    publication_selection=None,
                )
            status, diagnostic = self._run_outcome_for_result(result)
            decision_status = (
                result.decision_pass["status"]
                if result.decision_pass is not None
                else "incomplete"
            )
            return finish(
                replace(
                    run,
                    result=result,
                    shadow_primary=shadow_primary,
                    bounded_stop_execution=None,
                    analysis_complete=analysis_complete,
                    outcome=replace(
                        run.outcome,
                        status=status,
                        diagnostic=diagnostic,
                        provider_calls=tracker.provider_calls,
                        prompt_bytes=tracker.prompt_bytes,
                        response_bytes=tracker.response_bytes,
                        elapsed_ms=tracker.elapsed_ms(),
                        stage_summary={
                            **run.outcome.stage_summary,
                            "decision": str(decision_status),
                        },
                    ),
                )
            )

    def _run_analysis(
        self,
        request: ReviewRequest,
        *,
        incremental: IncrementalReviewPlan | None = None,
        current_key: ReviewContextCacheKey | None = None,
        trusted_base_sha: str | None = None,
        trusted_head_sha: str | None = None,
        profile: str = "default",
        budget: ResourceBudget | None = None,
        tracker: ResourceBudgetTracker | None = None,
        provider_override: ReviewProvider | None = None,
        attach_change_coverage: bool = True,
        work_recovery: WorkRecoveryStore | None = None,
        allow_work_expansion: bool = True,
        compact_summary: bool = False,
        prior_partial: ReviewResult | None = None,
        expected_policy_digest: str | None = None,
        expected_configuration_digest: str | None = None,
        expected_evidence_digest: str | None = None,
        monotonic: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> ReviewRun:
        """Execute one review and always return a structured ``RunOutcome``.

        When supplied, ``current_key`` must be the canonical key for this
        request, active provider, stage configuration, and profile.  The CLI
        deliberately keeps trusted snapshot SHAs off the live inference
        request; when both are absent, ``trusted_base_sha`` and
        ``trusted_head_sha`` independently bind the supplied checkpoint key
        while all request/configuration fields are still compared.  It is a
        caller-visible identity seam used by incremental coverage, so reject a
        mismatched key before change orchestration or any provider/cache work.
        """

        if self.work_policy_digest is not None:
            if (
                request.work_policy_digest is not None
                and request.work_policy_digest != self.work_policy_digest
            ):
                raise ReviewInputError("review request work policy identity is invalid")
            request = replace(request, work_policy_digest=self.work_policy_digest)
        elif request.work_policy_digest is not None:
            raise ReviewInputError("review work policy requires the unified mechanism")
        if (
            self.work_budgets.mode != "unified"
            and work_recovery is not None
            and work_recovery.enabled
        ):
            raise ReviewInputError(
                "work receipt recovery requires the unified mechanism"
            )
        active_provider = provider_override or self.provider
        key_request = request
        if current_key is None and (
            trusted_base_sha is not None or trusted_head_sha is not None
        ):
            if (
                trusted_base_sha is None
                or trusted_head_sha is None
                or (
                    request.base_sha is not None
                    and request.base_sha != trusted_base_sha
                )
                or (
                    request.head_sha is not None
                    and request.head_sha != trusted_head_sha
                )
            ):
                raise ReviewInputError(
                    "review work requires a consistent trusted snapshot"
                )
            key_request = replace(
                request, base_sha=trusted_base_sha, head_sha=trusted_head_sha
            )
        if (
            current_key is not None
            and request.base_sha is None
            and request.head_sha is None
        ):
            # F2 intentionally leaves trusted base/head SHAs off the provider
            # request. Complete a private identity-only copy for validation,
            # but require the independent trusted context from the caller so a
            # key cannot authenticate its own snapshot identity.
            if trusted_base_sha is None or trusted_head_sha is None:
                raise ReviewInputError(
                    "current_key requires trusted base and head SHAs for an unbound request"
                )
            if (
                current_key.base_sha != trusted_base_sha
                or current_key.head_sha != trusted_head_sha
            ):
                raise ReviewInputError(
                    "current_key does not match the trusted snapshot identity"
                )
            key_request = replace(
                request,
                base_sha=trusted_base_sha,
                head_sha=trusted_head_sha,
            )
        elif current_key is not None and (
            trusted_base_sha is not None or trusted_head_sha is not None
        ):
            if (
                trusted_base_sha is None
                or trusted_head_sha is None
                or current_key.base_sha != trusted_base_sha
                or current_key.head_sha != trusted_head_sha
            ):
                raise ReviewInputError(
                    "current_key does not match the trusted snapshot identity"
                )
        canonical_key = self.context_cache_key(
            key_request, profile=profile, provider_override=active_provider
        )
        if current_key is not None and current_key != canonical_key:
            raise ReviewInputError(
                "current_key does not match the review request or configuration"
            )
        if current_key is None:
            current_key = canonical_key
        if tracker is None:
            effective_budget = budget if budget is not None else self.budget
            tracker = ResourceBudgetTracker(
                effective_budget,
                monotonic=monotonic or time.monotonic,
                sleeper=sleeper or time.sleep,
            )
        effective_budget = tracker.budget
        unqualified_before = tracker.unqualified_review_outputs
        if self.work_budgets.mode == "unified" or self.decision_configuration.enabled:
            tracker.request_window_bytes = tracker.input_window(
                self.request_window_bytes(
                    request, effective_budget, provider_override=active_provider
                )
            )
        continuation_scope_digest = self._continuation_scope_digest(
            key_request,
            provider=active_provider,
            profile=profile,
            budget=effective_budget,
            incremental=incremental,
        )
        accumulated_summary: str = ""
        accumulated_comments: list[ReviewComment] = []
        accumulated_proposals: list[LearningProposal] = []
        last_provider: str = active_provider.name
        last_model: str | None = request.model
        skipped_stages = 0
        executed_comment_stage = False
        self._provider_calls = 0 if tracker is None else tracker.provider_calls
        stage_summary: dict[str, str] = {}

        if prior_partial is not None:
            if (
                prior_partial.provider
                and prior_partial.provider != active_provider.name
            ):
                raise ReviewInputError(
                    "prior partial review provider does not match current provider"
                )
            if (
                request.model is not None
                and prior_partial.model is not None
                and prior_partial.model != request.model
            ):
                raise ReviewInputError(
                    "prior partial review model does not match current model"
                )
            prior_work_policy = (
                prior_partial.work_policy_digest
                or getattr(prior_partial, "_work_policy_digest", None)
                or _RESULT_WORK_POLICY_DIGESTS.get(prior_partial.content_digest())
            )
            if (
                prior_work_policy is not None
                and prior_work_policy != self.work_policy_digest
            ):
                raise ReviewInputError(
                    "prior partial review policy does not match current work policy"
                )
            if prior_partial.transaction is not None:
                expected_base = trusted_base_sha or key_request.base_sha
                expected_head = trusted_head_sha or key_request.head_sha
                if (
                    expected_base is not None
                    and prior_partial.transaction.base_sha != expected_base
                ):
                    raise ReviewInputError(
                        "prior partial review snapshot does not match current base or head"
                    )
                if (
                    expected_head is not None
                    and prior_partial.transaction.head_sha != expected_head
                ):
                    raise ReviewInputError(
                        "prior partial review snapshot does not match current base or head"
                    )
                if (
                    expected_policy_digest is not None
                    and prior_partial.transaction.policy_digest
                    != expected_policy_digest
                ):
                    raise ReviewInputError(
                        "prior partial review policy does not match current convergence policy"
                    )
                if (
                    expected_configuration_digest is not None
                    and prior_partial.transaction.configuration_digest
                    != expected_configuration_digest
                ):
                    raise ReviewInputError(
                        "prior partial review configuration does not match current configuration"
                    )
                if (
                    expected_evidence_digest is not None
                    and prior_partial.transaction.evidence_digest
                    != expected_evidence_digest
                ):
                    raise ReviewInputError(
                        "prior partial review evidence does not match current evidence policy"
                    )
            if prior_partial.continuation_scope_digest != continuation_scope_digest:
                raise ReviewInputError(
                    "prior partial review continuation scope is missing or does not match current request"
                )

        if self.work_budgets.mode == "unified":
            from .discovery_work import discover

            run = discover(
                self,
                request,
                snapshot_request=key_request,
                tracker=tracker,
                incremental=incremental,
                current_key=current_key,
                profile=profile,
                provider=active_provider,
                recovery=work_recovery,
                allow_expansion=allow_work_expansion,
                prior_partial=prior_partial,
                compact_summary=compact_summary,
            )
            return self._bind_continuation_scope(run, continuation_scope_digest)

        try:
            change_plan = plan_change(
                request.diff,
                limits=request.limits,
                work_budget=request.work_budget,
                orchestrate=request.orchestrate_large_changes,
                prior_partial=prior_partial,
            )
        except ReviewInputError as exc:
            if (
                "prior partial review" in str(exc)
                or not request.orchestrate_large_changes
            ):
                raise
            raise ChunkPreflightError("diff failed bounded preflight") from exc
        if request.orchestrate_large_changes:
            run = self._review_chunks_run(
                request,
                change_plan,
                provider=active_provider,
                tracker=tracker,
                stage_summary=stage_summary,
                incremental=incremental,
                current_key=current_key,
                trusted_base_sha=trusted_base_sha,
                trusted_head_sha=trusted_head_sha,
                profile=profile,
                prior_partial=prior_partial,
            )
            return self._bind_continuation_scope(run, continuation_scope_digest)
        analysis = change_plan.analysis
        configured_category_ids = {category.id for category in self.review_categories}
        if request.active_category_ids is not None and not set(
            request.active_category_ids
        ).issubset(configured_category_ids):
            raise ReviewInputError(
                "active review category ids must be declared by a configured stage"
            )
        coverage = self._coverage_decision(
            key_request,
            incremental=incremental,
            current_key=current_key,
            profile=profile,
        )

        if coverage.skip_provider:
            # No provider call is made, so none is charged to the budget: the
            # budget counts real provider invocations, and a skipped incremental
            # pass must not consume a call a later pass may need.  The summary
            # below is engine-authored rather than provider output, and the pass
            # carries no findings, so approval still depends entirely on the
            # finalizer's unresolved-blocking-root check.
            try:
                result = self._finalize_result(
                    request,
                    summary="Incremental review: no changed paths since the last accepted review.",
                    comments=(),
                    proposals=(),
                    provider=last_provider,
                    model=last_model,
                    review_status=self._status_with_coverage(
                        "complete", change_plan.coverage
                    ),
                    coverage=coverage,
                )
            except ReviewInputError as exc:
                error = ReviewFormatError(
                    "provider output exceeds the configured result limits"
                )
                error.__cause__ = exc
                return self._finish_run(
                    tracker=tracker,
                    status="provider_failed",
                    stage_summary=stage_summary,
                    diagnostic="invalid_provider_output",
                    error=error,
                    repository=request.repository,
                    pull_request_number=request.pull_request_number,
                )
            result = self._attach_coverage(result, change_plan.coverage)
            run = self._finish_run(
                tracker=tracker,
                status=self._run_outcome_for_result(result)[0],
                stage_summary=stage_summary,
                result=result,
                reconciliation_coverage=coverage,
                repository=request.repository,
                pull_request_number=request.pull_request_number,
            )
            return self._bind_continuation_scope(run, continuation_scope_digest)

        prompt_limit = min(
            request.limits.max_prompt_bytes, effective_budget.max_prompt_bytes
        )
        # A known response replaces its reservation with actual bytes, so
        # later stages and retries can use the remaining output allowance.
        # Do not shrink a legal first response to reserve hypothetical retries.
        response_limit = min(
            request.limits.max_provider_response_bytes,
            effective_budget.max_output_bytes,
        )

        for stage in self.stages:
            active_categories = (
                tuple(
                    category
                    for category in stage.categories
                    if category.id in request.active_category_ids
                )
                if request.active_category_ids is not None
                else stage.categories
            )
            # A stage whose configured lenses do not apply to the changed paths
            # has no useful provider work, without making an otherwise valid
            # review partial.  When an applicable stage's lenses are suppressed
            # by the caller, keep the run partial.  Stages without categories
            # continue to run (for example an overall summary stage).
            if stage.categories and not active_categories:
                if stage_applies_to_paths(stage, analysis.changed_paths):
                    skipped_stages += 1
                stage_summary[stage.name] = "skipped"
                continue
            executed_comment_stage = (
                executed_comment_stage or "comments" in stage.outputs
            )
            prompt = self._format_prompt(
                stage,
                request,
                active_categories=active_categories,
                coverage_mode=coverage.mode,
                reviewed_paths=coverage.reviewed_paths,
                related_paths=coverage.related_paths,
                max_prompt_bytes=prompt_limit,
                analysis=analysis,
            )
            current_prompt = prompt
            stage_text: str | None = None
            stage_comments: tuple[ReviewComment, ...] = ()
            stage_proposals: tuple[LearningProposal, ...] = ()
            response_provider = last_provider
            response_model = last_model
            stage_provider = self._provider_for_stage(stage, default=active_provider)
            stage_completed = False
            operational = provider_stage_limits(stage_provider)
            allow_retry = getattr(stage_provider, "allow_automatic_retry", True)
            correction_limit = (
                tracker.budget.primary_output_retry_limit if allow_retry else 0
            )
            if operational.max_retries is not None:
                correction_limit = min(correction_limit, operational.max_retries)
            for attempt in range(correction_limit + 1):
                calls_before_attempt = tracker.provider_calls
                retryable_format_error: ReviewFormatError | None = None
                response: Any = None
                while True:
                    diagnostic = tracker.admit_call(current_prompt)
                    if diagnostic:
                        return self._finish_run(
                            tracker=tracker,
                            status="budget_exhausted",
                            stage_summary=stage_summary,
                            diagnostic=diagnostic,
                            repository=request.repository,
                            pull_request_number=request.pull_request_number,
                        )
                    available_output = min(
                        response_limit,
                        self.work_budgets.max_total_output_bytes
                        - tracker.response_bytes
                        - tracker.response_bytes_reserved,
                    )
                    if available_output <= 0:
                        return self._finish_run(
                            tracker=tracker,
                            status="budget_exhausted",
                            stage_summary=stage_summary,
                            diagnostic="output_budget",
                            repository=request.repository,
                            pull_request_number=request.pull_request_number,
                        )
                    try:
                        provider_request = self._provider_request(
                            current_prompt,
                            request=request,
                            max_prompt_bytes=prompt_limit,
                            max_response_bytes=available_output,
                        )
                        provider_request = bind_primary_model(
                            stage_provider, provider_request
                        )
                    except ReviewInputError as exc:
                        size = utf8_size(current_prompt, label="review prompt")
                        if size > prompt_limit:
                            if prompt_limit == effective_budget.max_prompt_bytes:
                                return self._finish_run(
                                    tracker=tracker,
                                    status="budget_exhausted",
                                    stage_summary=stage_summary,
                                    diagnostic="prompt_budget",
                                    repository=request.repository,
                                    pull_request_number=request.pull_request_number,
                                )
                            return self._finish_run(
                                tracker=tracker,
                                status="provider_failed",
                                stage_summary=stage_summary,
                                diagnostic="invalid_provider_output",
                                error=ReviewInputError(
                                    "review prompt exceeds the configured limit"
                                ),
                                repository=request.repository,
                                pull_request_number=request.pull_request_number,
                            )
                        raise ReviewInputError(
                            "review prompt exceeds the configured limit"
                        ) from exc
                    # Prompt construction and validation consume the same original
                    # allowance as retries, stages and large-change chunks.
                    remaining = tracker.remaining_seconds()
                    if remaining <= 0:
                        return self._finish_run(
                            tracker=tracker,
                            status="budget_exhausted",
                            stage_summary=stage_summary,
                            diagnostic="deadline_exceeded",
                            repository=request.repository,
                            pull_request_number=request.pull_request_number,
                        )
                    provider_request = replace(
                        provider_request, timeout_seconds=remaining
                    )
                    try:
                        response = dispatch_primary(
                            stage_provider,
                            provider_request,
                            tracker,
                            max_total_output_bytes=self.work_budgets.max_total_output_bytes,
                            legacy_callback=True,
                            # Transport retries repeat the same correction.
                            structural_retry=attempt > 0
                            and tracker.provider_calls == calls_before_attempt,
                            transport_retry=tracker.provider_calls
                            > calls_before_attempt,
                        )
                    except RequestHeld as exc:
                        return self._finish_run(
                            tracker=tracker,
                            status="budget_exhausted",
                            stage_summary=stage_summary,
                            diagnostic=exc.diagnostic,
                            repository=request.repository,
                            pull_request_number=request.pull_request_number,
                        )
                    except ReviewFormatError as exc:
                        self._provider_calls = tracker.provider_calls
                        if tracker.elapsed_ms() >= tracker.budget.timeout_ms:
                            return self._finish_run(
                                tracker=tracker,
                                status="budget_exhausted",
                                stage_summary=stage_summary,
                                diagnostic="deadline_exceeded",
                                repository=request.repository,
                                pull_request_number=request.pull_request_number,
                            )
                        retryable_format_error = exc
                        break
                    except ReviewInputError as exc:
                        self._provider_calls = tracker.provider_calls
                        if tracker.elapsed_ms() >= tracker.budget.timeout_ms:
                            return self._finish_run(
                                tracker=tracker,
                                status="budget_exhausted",
                                stage_summary=stage_summary,
                                diagnostic="deadline_exceeded",
                                repository=request.repository,
                                pull_request_number=request.pull_request_number,
                            )
                        error = ReviewFormatError("provider response failed")
                        error.__cause__ = exc
                        if str(exc) in _RETRYABLE_PROVIDER_OUTPUT_INPUT_MESSAGES:
                            retryable_format_error = error
                            break
                        return self._finish_run(
                            tracker=tracker,
                            status="provider_failed",
                            stage_summary=stage_summary,
                            diagnostic="invalid_provider_output",
                            error=error,
                            repository=request.repository,
                            pull_request_number=request.pull_request_number,
                        )
                    except ProviderError as exc:
                        # Every dispatched attempt consumes a call slot, including
                        # transient failures. Retry attempts have their own
                        # counter and cannot replace the provider-call charge.
                        self._provider_calls = tracker.provider_calls
                        if tracker.remaining_seconds() <= 0:
                            return self._finish_run(
                                tracker=tracker,
                                status="budget_exhausted",
                                stage_summary=stage_summary,
                                diagnostic="deadline_exceeded",
                                error=exc,
                                repository=request.repository,
                                pull_request_number=request.pull_request_number,
                            )
                        if exc.transient and allow_retry:
                            retry_diagnostic = tracker.admit_stage(
                                operational, retry=True
                            ) or tracker.admit_transport_retry(exc.retry_after_seconds)
                            if retry_diagnostic is None:
                                tracker.sleep_transport_retry(exc.retry_after_seconds)
                                continue
                            return self._finish_run(
                                tracker=tracker,
                                status="budget_exhausted",
                                stage_summary=stage_summary,
                                diagnostic=retry_diagnostic,
                                error=exc,
                                repository=request.repository,
                                pull_request_number=request.pull_request_number,
                            )
                        return self._finish_run(
                            tracker=tracker,
                            status="provider_failed",
                            stage_summary=stage_summary,
                            diagnostic="provider_failed",
                            error=exc,
                            repository=request.repository,
                            pull_request_number=request.pull_request_number,
                        )
                    except ReviewSenseiError as exc:
                        self._provider_calls = tracker.provider_calls
                        return self._finish_run(
                            tracker=tracker,
                            status="provider_failed",
                            stage_summary=stage_summary,
                            diagnostic="provider_failed",
                            error=exc,
                            repository=request.repository,
                            pull_request_number=request.pull_request_number,
                        )
                    except Exception as exc:
                        # Provider adapters should sanitize their own failures.
                        # Keep this fallback static so a third-party adapter
                        # cannot echo a prompt, response body, or credential.
                        self._provider_calls = tracker.provider_calls
                        error = ReviewFormatError("provider request failed")
                        error.__cause__ = exc
                        return self._finish_run(
                            tracker=tracker,
                            status="provider_failed",
                            stage_summary=stage_summary,
                            diagnostic="provider_failed",
                            error=error,
                            repository=request.repository,
                            pull_request_number=request.pull_request_number,
                        )
                    else:
                        self._provider_calls = tracker.provider_calls
                        if tracker.elapsed_ms() >= tracker.budget.timeout_ms:
                            return self._finish_run(
                                tracker=tracker,
                                status="budget_exhausted",
                                stage_summary=stage_summary,
                                diagnostic="deadline_exceeded",
                                repository=request.repository,
                                pull_request_number=request.pull_request_number,
                            )
                        break
                if retryable_format_error is None:
                    if not hasattr(response, "text") or not isinstance(
                        response.text, str
                    ):
                        retryable_format_error = ReviewFormatError(
                            "provider response did not contain review text"
                        )
                    else:
                        try:
                            validate_bounded_text(
                                response.text,
                                response_limit,
                                label="provider response",
                                allow_empty=False,
                            )
                        except ReviewInputError as exc:
                            if str(exc) in _RETRYABLE_PROVIDER_OUTPUT_INPUT_MESSAGES:
                                retryable_format_error = ReviewFormatError(
                                    "provider response failed"
                                )
                                retryable_format_error.__cause__ = exc
                            else:
                                size = utf8_size(
                                    response.text, label="provider response"
                                )
                                if (
                                    size > response_limit
                                    and response_limit
                                    == effective_budget.max_output_bytes
                                ):
                                    return self._finish_run(
                                        tracker=tracker,
                                        status="budget_exhausted",
                                        stage_summary=stage_summary,
                                        diagnostic="output_budget",
                                        repository=request.repository,
                                        pull_request_number=request.pull_request_number,
                                    )
                                error = ReviewFormatError(
                                    "provider response exceeds the configured limit"
                                )
                                error.__cause__ = exc
                                return self._finish_run(
                                    tracker=tracker,
                                    status="provider_failed",
                                    stage_summary=stage_summary,
                                    diagnostic="invalid_provider_output",
                                    error=error,
                                    repository=request.repository,
                                    pull_request_number=request.pull_request_number,
                                )
                if retryable_format_error is None:
                    try:
                        stage_output = self._validated_stage_output(
                            response.text,
                            stage=stage,
                            analysis=analysis,
                            active_categories=active_categories,
                            propose_learnings=request.propose_learnings,
                        )
                        stage_text = stage_output.summary
                        stage_comments = stage_output.comments
                        stage_proposals = stage_output.proposals
                    except ReviewFormatError as exc:
                        retryable_format_error = exc
                if retryable_format_error is not None:
                    if (
                        attempt >= correction_limit
                        or tracker.structural_retries >= correction_limit
                    ):
                        stage_summary[stage.name] = "failed"
                        return self._finish_run(
                            tracker=tracker,
                            status="provider_failed",
                            stage_summary=stage_summary,
                            diagnostic="invalid_provider_output",
                            error=retryable_format_error,
                            repository=request.repository,
                            pull_request_number=request.pull_request_number,
                        )
                    current_prompt = f"{prompt}\n\n{_PROVIDER_OUTPUT_CORRECTION}"
                    continue
                response_provider = response.provider
                if response.model:
                    response_model = response.model
                tracker.record_review_output(stage_provider)
                stage_completed = True
                break

            if not stage_completed:
                stage_summary[stage.name] = "failed"
                return self._finish_run(
                    tracker=tracker,
                    status="provider_failed",
                    stage_summary=stage_summary,
                    diagnostic="stage_failed",
                    error=ReviewFormatError("provider output could not be validated"),
                    repository=request.repository,
                    pull_request_number=request.pull_request_number,
                )

            candidate_summary = accumulated_summary
            if stage_text is not None:
                candidate_summary = (
                    f"{candidate_summary}\n\n{stage_text}"
                    if candidate_summary
                    else stage_text
                )
            candidate_comments = [*accumulated_comments, *stage_comments]
            candidate_proposals = [*accumulated_proposals, *stage_proposals]

            # Validate the aggregate after every stage.  This both enforces the
            # publisher contract for direct construction and prevents another
            # provider call once a bounded output is already full.  Reassigning
            # comments from the checkpoint carries stable first-wins
            # deduplication into the next stage.
            try:
                # A retained file-level finding is still a carried finding, so
                # comment placement never makes a pass partial; only a stage
                # that never ran does.  Status is what the checkpoint,
                # publication, and approval boundaries gate on, and those gates
                # are about coverage of the reviewed paths.
                checkpoint_status = (
                    "partial"
                    if skipped_stages
                    else "summary-only"
                    if not executed_comment_stage
                    else "complete"
                )
                checkpoint = ReviewResult(
                    summary=candidate_summary or "Review complete.",
                    comments=tuple(candidate_comments),
                    provider=response_provider,
                    model=response_model or request.model,
                    learning_proposals=tuple(candidate_proposals),
                    limits=request.limits,
                    review_status=checkpoint_status,
                    source_context_coverage=self._source_context_coverage(request),
                )
            except ReviewInputError as exc:
                error = ReviewFormatError(
                    "provider output exceeds the configured result limits"
                )
                error.__cause__ = exc
                return self._finish_run(
                    tracker=tracker,
                    status="provider_failed",
                    stage_summary=stage_summary,
                    diagnostic="invalid_provider_output",
                    error=error,
                    repository=request.repository,
                    pull_request_number=request.pull_request_number,
                )
            accumulated_summary = candidate_summary
            accumulated_comments = list(checkpoint.comments)
            accumulated_proposals = candidate_proposals
            last_provider = response_provider
            last_model = response_model
            stage_summary[stage.name] = "complete"

        if not executed_comment_stage:
            planned = change_plan.coverage
            change_plan = replace(
                change_plan,
                coverage=apply_chunk_outcomes(
                    planned,
                    paths=tuple(
                        entry.path
                        for entry in planned.files
                        if entry.outcome == "reviewed"
                    ),
                    hunk_indexes=tuple(
                        entry.index
                        for entry in planned.hunks
                        if entry.outcome == "reviewed"
                    ),
                    outcome="unsupported",
                    reason="no-review-stage",
                    limits=request.limits,
                ),
            )
        final_summary = accumulated_summary or (
            "Review complete."
            if executed_comment_stage
            else "No review stage executed."
        )
        review_status = (
            "partial"
            if skipped_stages
            else "summary-only"
            if not executed_comment_stage
            else "complete"
        )
        # Decide completeness before resolving prior findings or caching a
        # complete pass. Attaching coverage afterwards is too late.
        analysis_complete = review_status == "complete"
        review_status = self._status_with_coverage(review_status, change_plan.coverage)
        try:
            result = self._finalize_result(
                request,
                summary=final_summary,
                comments=tuple(accumulated_comments),
                proposals=tuple(accumulated_proposals),
                provider=last_provider,
                model=last_model or request.model,
                review_status=review_status,
                source_context_coverage=self._source_context_coverage(request),
                coverage=coverage,
                completion_unqualified=(
                    tracker.unqualified_review_outputs > unqualified_before
                ),
            )
        except ReviewInputError as exc:
            error = ReviewFormatError(
                "provider output exceeds the configured result limits"
            )
            error.__cause__ = exc
            return self._finish_run(
                tracker=tracker,
                status="provider_failed",
                stage_summary=stage_summary,
                diagnostic="invalid_provider_output",
                error=error,
                repository=request.repository,
                pull_request_number=request.pull_request_number,
            )
        if attach_change_coverage or not executed_comment_stage:
            from .human_file_review import coverage_only_binary

            if analysis_complete and coverage_only_binary(change_plan.coverage):
                result = replace(
                    result, coverage=change_plan.coverage, coverage_only_partial=True
                )
            result = self._attach_coverage(result, change_plan.coverage)
        status, diagnostic = self._run_outcome_for_result(result)
        run = self._finish_run(
            tracker=tracker,
            status=status,
            stage_summary=stage_summary,
            diagnostic=diagnostic,
            result=result,
            reconciliation_coverage=coverage,
            repository=request.repository,
            pull_request_number=request.pull_request_number,
        )
        return self._bind_continuation_scope(run, continuation_scope_digest)

    def _finish_run(
        self,
        *,
        tracker: ResourceBudgetTracker,
        status: str,
        stage_summary: dict[str, str],
        diagnostic: str | None = None,
        result: ReviewResult | None = None,
        error: BaseException | None = None,
        repository: str | None = None,
        pull_request_number: int | None = None,
        context_admission: Mapping[str, object] | None = None,
        bounded_stop: bool = False,
        pending_reasons: tuple[str, ...] = (),
        analysis_accounted: bool = False,
        reconciliation_coverage: _CoverageDecision | None = None,
    ) -> ReviewRun:
        if result is not None:
            record_review_created(boundary="service.review_run")
        return ReviewRun(
            RunOutcome(
                status,
                repository=repository,
                pull_request_number=pull_request_number,
                stage_summary=stage_summary,
                provider_calls=tracker.provider_calls,
                retry_attempts=tracker.transport_retries,
                structural_retries=tracker.structural_retries,
                prompt_bytes=tracker.prompt_bytes,
                response_bytes=tracker.response_bytes,
                elapsed_ms=tracker.elapsed_ms(),
                diagnostic=sanitize_diagnostic(diagnostic),
            ),
            result=result,
            error=error,
            context_admission=context_admission,
            bounded_stop_execution=tracker.execution_identity if bounded_stop else None,
            pending_reasons=pending_reasons,
            analysis_accounted=analysis_accounted,
            _reconciliation_coverage=reconciliation_coverage,
        )

    def _coverage_decision(
        self,
        request: ReviewRequest,
        *,
        incremental: IncrementalReviewPlan | None,
        current_key: ReviewContextCacheKey | None,
        profile: str,
    ) -> _CoverageDecision:
        """Resolve the coverage mode and the prior findings that stay in scope.

        Coverage reuse requires a compatible current execution identity. A model
        change, legacy key or unknown model cannot reuse analysis, but same-scope
        findings remain obligations for a full bounded pass. Old coverage and
        claimed resolutions never establish current evidence. Unverifiable
        repository/PR/base identity and same-head replay remain ineligible.
        """

        def same_prior_scope() -> bool:
            if incremental is None:
                return False
            previous = incremental.previous_key
            return (
                request.repository == previous.repository
                and request.pull_request_number == previous.pull_request
                and request.base_sha == previous.base_sha
                and request.head_sha is not None
                and request.head_sha != previous.head_sha
            )

        mode = "full"
        skip_provider = False
        reviewed_paths: tuple[str, ...] | None = None
        related_paths: tuple[str, ...] = ()
        previous_findings: tuple[FindingLifecycle, ...] = ()
        generation = 0
        evidence_confirmed: tuple[str, ...] = ()
        if incremental is not None and current_key is not None:
            generation = incremental.generation
            previous_findings = incremental.previous_findings
            evidence_confirmed = incremental.evidence_confirmed_concerns
            related_paths = incremental.related_paths
            if incremental.previous_key.head_sha == current_key.head_sha:
                # A previous key for the same head would stack reconciliation on
                # top of itself on retry or replay; treat it as an unverifiable
                # prior and run a clean bounded review instead.
                mode = "fallback-full"
                previous_findings = ()
            elif not cache_key_is_compatible(current_key, incremental.previous_key):
                mode = "fallback-full"
                previous_findings = (
                    incremental.previous_findings if same_prior_scope() else ()
                )
                evidence_confirmed = ()
            elif incremental.reviewed_paths is None:
                # Incremental coverage is defined by the caller's changed-path
                # list.  Without one there is no reviewed scope to reason about,
                # so this is a full bounded review rather than an incremental
                # pass that silently treats every prior path as reviewed.
                mode = "fallback-full"
            elif not incremental.context_complete:
                mode = "fallback-full"
            else:
                mode = "incremental"
                reviewed_paths = incremental.reviewed_paths
                skip_provider = incremental.reviewed_paths == ()
        elif incremental is not None:
            # Unknown execution identity withholds all reuse. Independently
            # bound snapshot scope can still retain unresolved obligations.
            mode = "fallback-full"
            generation = incremental.generation
            previous_findings = (
                incremental.previous_findings if same_prior_scope() else ()
            )
            evidence_confirmed = ()
            related_paths = incremental.related_paths
        return _CoverageDecision(
            mode=mode,
            skip_provider=skip_provider,
            reviewed_paths=reviewed_paths or (),
            reviewed_paths_bound=reviewed_paths,
            related_paths=related_paths,
            previous_findings=previous_findings,
            generation=generation,
            evidence_confirmed=evidence_confirmed,
            current_key=current_key,
        )

    def _coverage_appendix(
        self,
        *,
        coverage_mode: str,
        reviewed_paths: tuple[str, ...],
        related_paths: tuple[str, ...],
    ) -> str:
        return _coverage_appendix_text(
            coverage_mode=coverage_mode,
            reviewed_paths=reviewed_paths,
            related_paths=related_paths,
        )

    def _finalize_result(
        self,
        request: ReviewRequest,
        *,
        summary: str,
        comments: tuple[ReviewComment, ...],
        proposals: tuple[LearningProposal, ...],
        provider: str,
        model: str | None,
        review_status: str,
        coverage: _CoverageDecision,
        source_context_coverage: object | None = None,
        completion_unqualified: bool = False,
    ) -> ReviewResult:
        review_complete = review_status == "complete" and not completion_unqualified
        result = ReviewResult(
            summary=summary,
            comments=comments,
            provider=provider,
            model=model,
            learning_proposals=proposals,
            limits=request.limits,
            review_status=review_status,
            source_context_coverage=source_context_coverage,
            coverage_mode=coverage.mode,
            finding_lifecycles=_reconcile_lifecycles(
                comments, coverage, review_complete=review_complete
            ),
        )
        # Only a validated complete pass may become the authoritative cache
        # record.  Eviction happens here rather than in ``_coverage_decision`` so
        # a partial pass cannot drop a compatible entry and then skip writing a
        # replacement, which would force the next incremental run to fall back
        # to full with no prior state.
        if (
            self.cache is not None
            and not self.decision_configuration.enabled
            and coverage.current_key is not None
            and review_complete
        ):
            self.cache.invalidate_incompatible(coverage.current_key)
            self.cache.put_if_newer(
                coverage.current_key,
                (coverage.generation, coverage.mode, len(result.finding_lifecycles)),
                generation=coverage.generation,
            )
        return _remember_result_work_policy(
            result,
            self.work_policy_digest
            if self.work_budgets.mode == "unified" or self._uses_stage_limits
            else None,
        )

    def admit_legacy_batch(
        self, request: ReviewRequest, *, window: int
    ) -> tuple[ReviewRequest, int]:
        """Select documents and measure the largest legacy stage POST without inference.

        A size above the window signals that the caller must split or hold
        the batch. Mandatory document overflow raises PromptContextOverflow.
        """
        analysis = analyze_diff(request.diff, limits=request.limits)

        def admit_stage(
            selected: ReviewRequest,
            stage: Stage,
            categories: tuple[ReviewCategory, ...],
            *,
            allow_removal: bool,
        ) -> tuple[ReviewRequest, int]:
            provider = self._provider_for_stage(stage)

            def size(prompt: str) -> int:
                raw = len(prompt.encode("utf-8"))
                if raw > window or not has_primary_wire_encoder(provider):
                    return raw
                rendered = self._provider_request(
                    prompt, request=selected, max_prompt_bytes=window
                )
                rendered = bind_primary_model(provider, rendered)
                fits, encoded = probe_primary_wire(provider, rendered, window=window)
                return len(encoded.body) if fits and encoded is not None else window + 1

            # The legacy path renders the stage directly, without the unified
            # scope or correction frame. Dispatch must retain this same selection.
            def render(candidate: ReviewRequest) -> str:
                return self._format_prompt(
                    stage,
                    candidate,
                    active_categories=categories,
                    max_prompt_bytes=window,
                    analysis=analysis,
                )

            if not allow_removal or not any(
                lens.documents for lens in selected.lens_contexts
            ):
                return selected, size(render(selected))
            admission = admit_prompt_context(
                selected,
                active_category_ids=tuple(category.id for category in categories),
                changed_paths=analysis.changed_paths,
                render=render,
                fits=lambda prompt: size(prompt) <= window,
                prompt_ceiling_bytes=window,
            )
            return admission.request, size(admission.prompt)

        original_contexts = request.lens_contexts
        active_stages: list[tuple[Stage, tuple[ReviewCategory, ...]]] = []
        measured = 0
        for stage in self.stages:
            categories = tuple(
                category
                for category in stage.categories
                if request.active_category_ids is None
                or category.id in request.active_category_ids
            )
            if stage.categories and not categories:
                continue
            active_stages.append((stage, categories))
            request, size = admit_stage(request, stage, categories, allow_removal=True)
            measured = max(measured, size)
        if len(active_stages) > 1 and request.lens_contexts != original_contexts:
            # Dropping a shared document can free room for a larger dependency
            # note in an earlier stage. Measure the exact final selection with
            # each stage's own encoder, without changing that selection again.
            measured = max(
                admit_stage(request, stage, categories, allow_removal=False)[1]
                for stage, categories in active_stages
            )
        return request, measured

    def measure_prompt_bytes(
        self,
        request: ReviewRequest,
        *,
        max_prompt_bytes: int | None = None,
    ) -> int:
        """Measure rendered review prompt UTF-8 byte size for ``request`` without calling a model."""

        return measure_review_prompt_bytes(
            request,
            stages=self.stages,
            max_prompt_bytes=max_prompt_bytes,
            render_stage_fn=self._format_prompt,
        )

    def _format_prompt(
        self,
        stage: Stage,
        request: ReviewRequest,
        *,
        active_categories: tuple[ReviewCategory, ...],
        coverage_mode: str = "full",
        reviewed_paths: tuple[str, ...] = (),
        related_paths: tuple[str, ...] = (),
        max_prompt_bytes: int | None = None,
        analysis: DiffAnalysis | None = None,
        compact_context: bool = False,
    ) -> str:
        return _render_stage_prompt(
            stage,
            request,
            active_categories=active_categories,
            coverage_mode=coverage_mode,
            reviewed_paths=reviewed_paths,
            related_paths=related_paths,
            max_prompt_bytes=max_prompt_bytes,
            analysis=analysis,
            coverage_appendix_fn=self._coverage_appendix,
            compact_context=compact_context,
        )

    @staticmethod
    def _provider_request(
        prompt: str,
        *,
        request: ReviewRequest,
        max_prompt_bytes: int | None = None,
        max_response_bytes: int | None = None,
    ) -> ProviderRequest:
        prompt_limit = (
            request.limits.max_prompt_bytes
            if max_prompt_bytes is None
            else min(max_prompt_bytes, request.limits.max_prompt_bytes)
        )
        response_limit = (
            request.limits.max_provider_response_bytes
            if max_response_bytes is None
            else min(max_response_bytes, request.limits.max_provider_response_bytes)
        )
        try:
            return ProviderRequest(
                prompt=prompt,
                model=request.model,
                json_mode=True,
                max_prompt_bytes=prompt_limit,
                max_response_bytes=response_limit,
                limits=request.limits,
            )
        except ReviewInputError as exc:
            raise ReviewInputError(
                "review prompt exceeds the configured limit"
            ) from exc

    def _validated_stage_output(
        self,
        text: str,
        *,
        stage: Stage,
        analysis: DiffAnalysis,
        active_categories: tuple[ReviewCategory, ...],
        propose_learnings: bool,
    ) -> _ValidatedStageOutput:
        payload = self._decode_json(text)
        stage_summary: str | None = None
        stage_comments: list[ReviewComment] = []
        stage_proposals: list[LearningProposal] = []

        if "summary" in stage.outputs:
            summary = payload.get("summary")
            if not isinstance(summary, str) or not summary.strip():
                msg = "provider response must contain a non-empty summary"
                if len(self.stages) > 1 or stage != DEFAULT_STAGES[0]:
                    msg = f"[{stage.name}] {msg}"
                raise ReviewFormatError(msg)
            stage_summary = summary.strip()

        if "comments" in stage.outputs:
            comments = payload.get("comments", [])
            if not isinstance(comments, list):
                msg = "provider response comments must be an array"
                if len(self.stages) > 1 or stage != DEFAULT_STAGES[0]:
                    msg = f"[{stage.name}] {msg}"
                raise ReviewFormatError(msg)
            for index, value in enumerate(comments):
                comment = self._validate_comment(
                    value,
                    index=index,
                    stage=stage,
                    allowed_category_ids={
                        category.id for category in active_categories
                    },
                )
                if self.enforce_locations and not _location_valid(comment, analysis):
                    retained = _retain_comment(comment, analysis)
                    if retained.side != comment.side or retained.line != comment.line:
                        _LOGGER.warning(
                            "review-sensei: retained comment %d as a file-level "
                            "finding because its inline target is not a validated "
                            "left or right diff line",
                            index,
                        )
                    else:
                        _LOGGER.warning(
                            "review-sensei: retained comment %d without an inline "
                            "location because its target is not in the reviewed snapshot",
                            index,
                        )
                    stage_comments.append(retained)
                    continue
                stage_comments.append(comment)

        if "learning_proposals" in stage.outputs:
            learning_values = payload.get("learning_proposals", [])
            if not isinstance(learning_values, list):
                msg = "provider response learning_proposals must be an array"
                if len(self.stages) > 1 or stage != DEFAULT_STAGES[0]:
                    msg = f"[{stage.name}] {msg}"
                raise ReviewFormatError(msg)
            if propose_learnings:
                for index, value in enumerate(learning_values):
                    try:
                        stage_proposals.append(LearningProposal.from_dict(value))
                    except (KeyError, ReviewInputError, TypeError) as exc:
                        msg = f"learning proposal {index} has an invalid shape"
                        if len(self.stages) > 1 or stage != DEFAULT_STAGES[0]:
                            msg = f"[{stage.name}] {msg}"
                        raise ReviewFormatError(msg) from exc

        return _ValidatedStageOutput(
            stage_summary,
            tuple(stage_comments),
            tuple(stage_proposals),
        )

    @staticmethod
    def _decode_json(text: str) -> dict[str, Any]:
        content = text.strip()
        if content.startswith("```"):
            lines = content.splitlines()
            lines = lines[1:] if lines and lines[0].startswith("```") else lines
            lines = lines[:-1] if lines and lines[-1].strip() == "```" else lines
            content = "\n".join(lines).strip()

        try:
            value = json.loads(content)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ReviewFormatError("provider response was not valid JSON") from exc
        if not isinstance(value, dict):
            raise ReviewFormatError("provider response must be a JSON object")
        return value

    def _validate_comment(
        self,
        value: object,
        *,
        index: int,
        stage: Stage,
        allowed_category_ids: set[str],
    ) -> ReviewComment:
        if not isinstance(value, dict):
            raise ReviewFormatError(f"comment {index} must be a JSON object")
        try:
            comment = ReviewComment(
                path=value["path"],
                line=value.get("line"),
                body=value["body"],
                side=value.get("side", "RIGHT"),
                severity=value.get("severity"),
                category=value.get("category"),
                fix_effort=value.get("fix_effort"),
                blocking=value.get("blocking"),
                symbol=value.get("symbol"),
                defect_kind=value.get("defect_kind"),
                evidence_id=value.get("evidence_id"),
            )
        except (KeyError, ReviewInputError, TypeError) as exc:
            raise ReviewFormatError(f"comment {index} has an invalid shape") from exc

        if (
            comment.category is not None
            and stage.categories
            and comment.category not in allowed_category_ids
        ):
            raise ReviewFormatError(
                f"[{stage.name}] comment {index} uses a category that is not declared by the stage"
            )

        return comment
