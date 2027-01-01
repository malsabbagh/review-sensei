"""One bounded provider execution mechanism for both review work modes.

Only validated batches enter the aggregate. Diagnostic records contain no
prompts, source patches, provider output, or exception messages.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Generic, Protocol, TypeVar

from .budgets import EffectiveWorkBudget
from .errors import (
    ProviderError,
    ProviderHTTPRejected,
    ReviewFormatError,
    ReviewInputError,
)
from .evidence import evidence_digest
from .models import ProviderRequest, ProviderResponse
from .outcomes import ResourceBudgetTracker
from .planning import ReviewWorkPlan, WorkBatch
from .provider_usage import admit_provider_usage, new_usage_route, observe_usage_route
from .providers.base import ReviewProvider
from .request_packing import (
    PACKING_POLICY,
    PlannedRequest,
    RequestHeld,
    complete_primary,
    pack_primary,
)
from .scope import ScopeDenialDetail, ScopeRequestDenied
from .stage_limits import provider_stage_limits
from .validation import validate_bounded_text

_LOGGER = logging.getLogger(__name__)

T = TypeVar("T")

if TYPE_CHECKING:
    from .work_recovery import WorkRecoveryStore


INVALID_PROVIDER_OUTPUT_STAGES: frozenset[str] = frozenset(
    {
        "provider_complete",
        "provider_response_type",
        "response_bounds",
        "output_validation",
        "finalize_result",
    }
)

# Only these denials preserve a scope obligation that a corrected request
# can satisfy. A schema error or exhausted wave is not a scope correction.
_CORRECTABLE_SCOPE_REASONS = {
    "scope request exceeds host-approved evidence": "scope_request_out_of_scope",
    "scope request head range exceeds host-approved evidence": "scope_request_head_range_out_of_scope",
    "scope request retry did not preserve obligations": "scope_request_obligations_not_preserved",
}

INVALID_PROVIDER_OUTPUT_REASONS: frozenset[str] = frozenset(
    {
        "provider_complete_format_error",
        "provider_complete_input_error",
        "provider_response_not_object",
        "response_not_string",
        "response_invalid_utf8",
        "response_empty",
        "response_oversized",
        "json_decode_fenced",
        "json_decode_error",
        "non_object_json",
        "unexpected_top_level_fields",
        "empty_summary",
        "comments_not_array",
        "learning_proposals_not_array",
        "comment_not_object",
        "comment_missing_required_field",
        "comment_file_has_line",
        "comment_invalid_side",
        "comment_invalid_line",
        "comment_invalid_path",
        "comment_empty_body",
        "comment_oversized_body",
        "comment_invalid_body",
        "comment_empty_optional_field",
        "comment_invalid_optional_field",
        "comment_undeclared_category",
        "comment_invalid_shape",
        "learning_proposal_invalid_shape",
        "scope_request_array_invalid",
        "scope_request_fields_invalid",
        *_CORRECTABLE_SCOPE_REASONS.values(),
        "scope_request_conflict",
        "scope_request_paths_conflict",
        "scope_request_invalid",
        "scope_expansion_exhausted",
        "targeted_finding_out_of_scope",
        "finalize_result_input_error",
        "unrecognized_validation_error",
    }
)

_COMMENT_OPTIONAL_STR_FIELDS = (
    "severity",
    "category",
    "fix_effort",
    "symbol",
    "defect_kind",
    "evidence_id",
)

_COMMENT_OPTIONAL_FIELDS = (
    *_COMMENT_OPTIONAL_STR_FIELDS,
    "blocking",
    "effective_blocking",
    "needs_human",
)

_EXACT_OUTPUT_VALIDATION_REASONS = {
    "provider response must be a JSON object": "non_object_json",
    "discovery output fields are invalid": "unexpected_top_level_fields",
    "provider response must contain a non-empty summary": "empty_summary",
    "provider response comments must be an array": "comments_not_array",
    "provider response learning_proposals must be an array": "learning_proposals_not_array",
    "scope request array is invalid": "scope_request_array_invalid",
    "scope request fields are invalid": "scope_request_fields_invalid",
    **_CORRECTABLE_SCOPE_REASONS,
    "scope request identities conflict": "scope_request_conflict",
    "scope request paths conflict": "scope_request_paths_conflict",
    "scope expansion wave exhausted": "scope_expansion_exhausted",
    "targeted finding exceeds its assigned paths": "targeted_finding_out_of_scope",
}


def _correction_class(reason: str) -> str:
    if reason in {
        "json_decode_error",
        "json_decode_fenced",
        "comment_file_has_line",
    }:
        # These failures share the format class. Dropping a FILE locator
        # does not change its path, finding, or any authenticated scope.
        return "format"
    if reason in _CORRECTABLE_SCOPE_REASONS.values():
        return "scope"
    return "other"


def _strip_stage_prefix(message: str) -> str:
    if message.startswith("["):
        end = message.find("] ")
        if end != -1:
            return message[end + 2 :]
    return message


def _classify_comment_reason(cause: BaseException | None) -> str:
    if isinstance(cause, KeyError):
        return "comment_missing_required_field"
    if not isinstance(cause, ReviewInputError):
        return "comment_invalid_shape"
    cause_msg = str(cause)
    if cause_msg == "file-level comments must omit line":
        return "comment_file_has_line"
    if cause_msg == "comment side must be LEFT, RIGHT, or FILE":
        return "comment_invalid_side"
    if cause_msg.startswith("comment line "):
        return "comment_invalid_line"
    if cause_msg.startswith("comment path "):
        return "comment_invalid_path"
    if cause_msg in {
        "comment body must be a non-empty string",
        "comment body must be non-empty",
    }:
        return "comment_empty_body"
    if cause_msg == "comment body exceeds the configured size limit":
        return "comment_oversized_body"
    if cause_msg.startswith("comment body "):
        return "comment_invalid_body"
    if any(
        cause_msg == f"comment {field} must be a non-empty string"
        for field in _COMMENT_OPTIONAL_STR_FIELDS
    ):
        return "comment_empty_optional_field"
    if any(
        cause_msg.startswith(f"comment {field} ") for field in _COMMENT_OPTIONAL_FIELDS
    ):
        return "comment_invalid_optional_field"
    return "comment_invalid_shape"


def _classify_output_validation_reason(
    exc: BaseException, *, fenced_response: bool
) -> str:
    if isinstance(exc, json.JSONDecodeError):
        return "json_decode_fenced" if fenced_response else "json_decode_error"
    if not isinstance(exc, (ReviewFormatError, ReviewInputError)):
        return "unrecognized_validation_error"
    msg = _strip_stage_prefix(str(exc))
    if msg == "provider response was not valid JSON":
        return "json_decode_fenced" if fenced_response else "json_decode_error"
    exact = _EXACT_OUTPUT_VALIDATION_REASONS.get(msg)
    if exact is not None:
        return exact
    if msg.startswith("comment ") and msg.endswith(" must be a JSON object"):
        return "comment_not_object"
    if msg.startswith("comment ") and msg.endswith(
        " uses a category that is not declared by the stage"
    ):
        return "comment_undeclared_category"
    if msg.startswith("comment ") and msg.endswith(" has an invalid shape"):
        return _classify_comment_reason(exc.__cause__)
    if msg.startswith("learning proposal ") and msg.endswith(" has an invalid shape"):
        return "learning_proposal_invalid_shape"
    if (
        msg == "scope request is invalid"
        or msg.startswith("scope reference ")
        or msg.startswith("scope reason ")
        or msg.startswith("scope required path ")
    ):
        return "scope_request_invalid"
    return "unrecognized_validation_error"


def classify_invalid_provider_output(
    exc: BaseException, *, stage: str, fenced_response: bool = False
) -> str:
    """Map an output-validation exception to a closed, sanitized reason code."""
    if stage == "provider_complete":
        if isinstance(exc, ReviewFormatError):
            return "provider_complete_format_error"
        if isinstance(exc, ReviewInputError):
            return "provider_complete_input_error"
        return "unrecognized_validation_error"
    if stage == "provider_response_type":
        return "provider_response_not_object"
    if stage == "finalize_result":
        if isinstance(exc, ReviewInputError):
            return "finalize_result_input_error"
        return "unrecognized_validation_error"
    if stage == "response_bounds":
        msg = str(exc)
        if msg.endswith(" must be a string"):
            return "response_not_string"
        if msg.endswith(" must be valid UTF-8"):
            return "response_invalid_utf8"
        if msg.endswith(" must be non-empty"):
            return "response_empty"
        if msg.endswith(" exceeds the configured size limit"):
            return "response_oversized"
        return "unrecognized_validation_error"
    if stage == "output_validation":
        return _classify_output_validation_reason(exc, fenced_response=fenced_response)
    return "unrecognized_validation_error"


def emit_invalid_provider_output_diagnostic(
    *,
    stage: str,
    reason: str,
    call: int,
    retrying: bool,
    repairable: bool,
    response_bytes: int | None,
    scope_denial: ScopeDenialDetail | None = None,
) -> None:
    """Emit one sanitized structured warning with only fixed-vocabulary codes."""
    safe_stage = (
        stage if stage in INVALID_PROVIDER_OUTPUT_STAGES else "output_validation"
    )
    safe_reason = (
        reason
        if reason in INVALID_PROVIDER_OUTPUT_REASONS
        else "unrecognized_validation_error"
    )
    payload = {
        "call": call,
        "reason": safe_reason,
        "repairable": bool(repairable),
        "response_bytes": response_bytes,
        "retrying": bool(retrying),
        "stage": safe_stage,
    }
    if isinstance(scope_denial, ScopeDenialDetail):
        payload["scope_denial"] = scope_denial
    _LOGGER.warning(
        "review-sensei: invalid_provider_output %s",
        json.dumps(payload, sort_keys=True, separators=(",", ":")),
    )


@dataclass(frozen=True)
class CheckpointMutation:
    """Narrow grant request metadata; root generation never changes admission.

    The trusted host must fence source/head/session authority and issue a fresh
    one-attempt grant for every activation. This descriptor is not a grant.
    Digests contain no raw prompt or provider response.
    """

    reason: str
    batch_id: str | None = None
    request_digest: str | None = None
    dispatch_digest: str | None = None
    root_generation: int | None = None

    def __post_init__(self) -> None:
        if type(self.reason) is not str or self.reason not in {
            "admission",
            "admission-dispatch",
            "dispatch",
            "accounting",
            "accepted",
            "pending",
            "replay",
            "finalize",
        }:
            raise ReviewInputError("checkpoint mutation reason is invalid")
        if self.reason == "admission-dispatch" and (
            self.request_digest is None or self.dispatch_digest is None
        ):
            raise ReviewInputError(
                "combined admission requires exact request and dispatch digests"
            )
        for value in (self.batch_id, self.request_digest, self.dispatch_digest):
            if value is not None and (
                not isinstance(value, str)
                or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)
            ):
                raise ReviewInputError("checkpoint mutation digest is invalid")
        if self.root_generation is not None and (
            isinstance(self.root_generation, bool)
            or not isinstance(self.root_generation, int)
            or not 0 <= self.root_generation <= 2**31 - 1
        ):
            raise ReviewInputError("checkpoint mutation generation is invalid")


def provider_work_identity(provider: ReviewProvider) -> str:
    """Bind adapter/routing settings, deliberately excluding credentials."""
    policy = getattr(provider, "routing_policy", None)
    fields = (
        policy.identity_fields()
        if policy is not None and callable(getattr(policy, "identity_fields", None))
        else None
    )
    identity = {
        "adapter": type(provider).__module__ + "." + type(provider).__qualname__,
        "name": provider.name,
        "model": provider.model,
        "base_url": getattr(provider, "base_url", None),
        "timeout_seconds": getattr(provider, "timeout_seconds", None),
        "max_output_tokens": getattr(provider, "max_output_tokens", None),
        "allow_model_override": getattr(provider, "allow_model_override", True),
        "routing_policy": fields,
    }
    operational = provider_stage_limits(provider)
    if (
        operational.sources
        or operational.metered
        or operational.max_output_tokens is not None
        or operational.context_output_reserve_tokens is not None
    ):
        identity["stage_limits"] = operational.identity()
    if (effort := getattr(provider, "reasoning_effort", None)) is not None:
        identity["reasoning_effort"] = effort
    if (transport := getattr(provider, "transport_identity", None)) is not None:
        identity["transport"] = transport
    contract = getattr(provider, "completion_contract", None)
    if contract is not None:
        identity["completion_contract"] = contract
        identity["endpoint"] = getattr(provider, "endpoint", None)
    completion = getattr(provider, "provider_completion", None)
    if completion == "unqualified":
        identity["provider_completion"] = completion
    return evidence_digest(identity)


@dataclass(frozen=True)
class CallResult(Generic[T]):
    value: T | None = None
    response: ProviderResponse | None = None
    diagnostic: str | None = None


@dataclass(frozen=True)
class CompletedBatch(Generic[T]):
    batch: WorkBatch
    value: T
    request_digest: str


@dataclass(frozen=True)
class WorkExecution(Generic[T]):
    plan: ReviewWorkPlan
    completed: tuple[CompletedBatch[T], ...]
    pending: tuple[tuple[str, str], ...]
    tracker_identity: str
    attempted_ids: tuple[str, ...] = ()
    unknown_response_bytes: int = 0
    inflight_response_bytes: int = 0
    attempt_accounting_complete: bool = False

    def __post_init__(self) -> None:
        if (
            not isinstance(self.plan, ReviewWorkPlan)
            or type(self.attempt_accounting_complete) is not bool
            or not isinstance(self.completed, tuple)
            or not isinstance(self.pending, tuple)
        ):
            raise ReviewInputError("work execution aggregate is invalid")
        assigned: list[str] = []
        for item in self.completed:
            if (
                not isinstance(item, CompletedBatch)
                or item.batch not in self.plan.batches
            ):
                raise ReviewInputError("work execution completed batch is invalid")
            assigned.extend(item.batch.requirement_ids)
        assigned.extend(identity for identity, _ in self.pending)
        if len(set(assigned)) != len(assigned) or set(assigned) != {
            item.identity for item in self.plan.requirements
        }:
            raise ReviewInputError(
                "work execution must retain every requirement exactly once"
            )
        if (
            not isinstance(self.attempted_ids, tuple)
            or len(set(self.attempted_ids)) != len(self.attempted_ids)
            or not set(self.attempted_ids) <= set(assigned)
        ):
            raise ReviewInputError("work execution attempted identities are invalid")
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 0
            for value in (
                self.unknown_response_bytes,
                self.inflight_response_bytes,
            )
        ):
            raise ReviewInputError("work execution output reservation is invalid")

    @property
    def clean_bounded_outcome(self) -> bool:
        """Known no-dispatch call limits only; failed/unknown liability dominates.

        These inputs already survive authenticated work-recovery codecs. A last
        failed dispatch relabeled as call-limit retains its attempted identity.
        Deadline diagnostics are deliberately insufficient for this exemption.
        """
        return (
            self.attempt_accounting_complete and self.response_bytes_reserved == 0
        ) and all(
            reason in {"provider_call_limit", "provider-call-budget"}
            and identity not in self.attempted_ids
            for identity, reason in self.pending
        )

    @property
    def pending_ids(self) -> tuple[str, ...]:
        return tuple(identity for identity, _ in self.pending)

    @property
    def response_bytes_reserved(self) -> int:
        return self.unknown_response_bytes + self.inflight_response_bytes


class WorkCheckpointStore(Protocol):
    """Host-authenticated durable receipts; every write must fence stale writers.

    load restores the original charged tracker and absolute deadline. Missing
    latest authority, authentication failure and incompatible receipts raise;
    only proven absence returns None. save must finish before dispatch/exit.
    A trusted host may explicitly enable coalesce_admission_dispatch=True only
    when its activation durably retains complete original admission and the
    charged unknown outcome together. This optional capability defaults off;
    it changes neither witnesses, grants, deadlines nor original allowances.
    """

    def load(
        self,
        plan: ReviewWorkPlan,
        tracker: ResourceBudgetTracker,
        budgets: EffectiveWorkBudget,
        decode: Callable[[object, WorkBatch], T],
        request_digests: Mapping[str, str | None],
    ) -> WorkExecution[T] | None: ...

    def save(
        self,
        execution: WorkExecution[T],
        tracker: ResourceBudgetTracker,
        encode: Callable[[T], object],
        request_digests: Mapping[str, str | None],
        *,
        mutation: CheckpointMutation | None = None,
    ) -> None: ...


@dataclass
class OutputAccounting:
    """Known tracker bytes and conservative unknown output remain distinct."""

    unknown_response_bytes: int = 0
    inflight_response_bytes: int = 0

    def uncertain(self) -> None:
        self.unknown_response_bytes += self.inflight_response_bytes
        self.inflight_response_bytes = 0


# Never include tracker-/adapter-supplied prose in operational diagnostics.
_TARGETED_REPAIR_STOPS = frozenset(
    {
        "validation_not_repairable",
        "correction_class_used",
        "incompatible_correction_class",
        "structural_retry_limit",
        "provider_call_limit",
        "deadline_exceeded",
        "prompt_budget",
        "output_budget",
        "provider_identity_changed",
        "provider_failed",
        "transport_retry_exhausted",
        "invalid_provider_output",
    }
)


def execute_call(
    request: ProviderRequest,
    *,
    provider: ReviewProvider,
    validate: Callable[[ProviderResponse], T],
    tracker: ResourceBudgetTracker,
    budgets: EffectiveWorkBudget,
    correction: str = "",
    correction_context: Callable[[], str | None] | None = None,
    repairable_validation: Callable[[Exception], bool] | None = None,
    allow_mixed_scope_json_repair: bool = False,
    primary_output_retries: bool = False,
    before_dispatch: Callable[[str], None] | None = None,
    after_accounting: Callable[[], None] | None = None,
    output_accounting: OutputAccounting | None = None,
    defer_response_accounting: bool = False,
    planned_request: PlannedRequest | None = None,
) -> CallResult[T]:
    """Count every dispatch, bound correction and transport retries, fail closed."""
    tracker.budget.validate_against_limits(request.limits)
    if (
        budgets.resource_budget is not None
        and tracker.budget != budgets.resource_budget
    ):
        raise ReviewInputError(
            "work execution resource envelope changed after planning"
        )
    original = request
    stage_limits = provider_stage_limits(provider)
    is_retry = False
    output_accounting = output_accounting or OutputAccounting()
    # On continuation a dispatch without a known outcome retains its full cap.
    output_accounting.uncertain()
    tracker.response_bytes_reserved = max(
        tracker.response_bytes_reserved, output_accounting.unknown_response_bytes
    )
    evidence_ids = planned_request.evidence_ids if planned_request is not None else ()
    # One logical primary response can use the remaining structural allowance.
    # Transport backoff and reassessment corrections keep their original limits.
    correction_pending = False
    retry_limit = (
        tracker.budget.primary_output_retry_limit
        if primary_output_retries
        else tracker.budget.max_retry_attempts
    )
    allow_retry = getattr(provider, "allow_automatic_retry", True)
    if not allow_retry:
        retry_limit = 0
    validation_reasons: list[str] = []
    scope_denials: list[ScopeDenialDetail | None] = []

    def stopped(diagnostic: str, *, stopped_by: str | None = None) -> CallResult[T]:
        if allow_mixed_scope_json_repair and validation_reasons:
            # Validation stops can refine the public diagnostic. Admission
            # failures (including expiry) use that diagnostic as their cause.
            cause = diagnostic if stopped_by is None else stopped_by
            _LOGGER.warning(
                "review-sensei: targeted_repair_stopped %s",
                json.dumps(
                    {
                        "validation_reasons": validation_reasons,
                        **(
                            {"scope_denials": scope_denials}
                            if any(scope_denials)
                            else {}
                        ),
                        "stopped_by": cause
                        if cause in _TARGETED_REPAIR_STOPS
                        else "unknown_stop",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
            )
        return CallResult(diagnostic=diagnostic)

    def require_binding() -> None:
        if budgets.capabilities is not None:
            selected_model = (
                request.model
                if getattr(provider, "allow_model_override", True)
                else None
            ) or provider.model
            budgets.capabilities.require_provider(provider, model=selected_model)

    def check_attempt_budget(
        plan: PlannedRequest, window: int
    ) -> tuple[str | None, int]:
        """Probe under the dispatch lock, before backoff and again before charging."""
        if reason := tracker.admit_call(request.prompt) or tracker.admit_stage(
            stage_limits, retry=is_retry
        ):
            return reason, 0
        if plan.input_bytes > window or not budgets.fits_prompt(
            request.prompt, output_tokens=request.max_output_tokens
        ):
            return "prompt_budget", 0
        output_limit = min(
            request.max_response_bytes,
            budgets.batch_output_bytes,
            budgets.max_total_output_bytes
            - tracker.response_bytes
            - tracker.response_bytes_reserved,
        )
        if output_limit < request.minimum_response_bytes:
            return "output_budget", 0
        return None, output_limit

    while True:
        require_binding()
        native_ceiling = budgets.effective_prompt_ceiling_bytes(
            output_tokens=request.max_output_tokens
        )
        window = tracker.input_window(native_ceiling)
        try:
            plan = planned_request or pack_primary(
                provider, request, window=window, evidence_ids=evidence_ids
            )
        except RequestHeld as exc:
            return stopped(exc.diagnostic or "request_encoding_unavailable")
        planned_request = None
        with tracker.dispatch_lock:
            diagnostic, output_limit = check_attempt_budget(plan, window)
            if diagnostic:
                return stopped(diagnostic)
            timeout = tracker.remaining_seconds()
            if request.timeout_seconds is not None:
                timeout = min(timeout, request.timeout_seconds)
            if timeout <= 0:
                return stopped("deadline_exceeded")
            bounded = replace(
                request, max_response_bytes=output_limit, timeout_seconds=timeout
            )
            tracker.record_packed_request(
                plan.source_bytes, plan.input_bytes if plan.wire is not None else None
            )
            tracker.charge_stage(stage_limits, retry=is_retry)
            usage_route = new_usage_route(
                provider,
                plan.wire.model
                if plan.wire is not None
                else (
                    request.model
                    if getattr(provider, "allow_model_override", True)
                    else None
                )
                or getattr(provider, "model", None),
                retry="structural"
                if correction_pending
                else "transport"
                if is_retry
                else "initial",
            )
            if usage_route is not None:
                admit_provider_usage(usage_route)
            if correction_pending:
                tracker.structural_retries += 1
                correction_pending = False
            output_accounting.inflight_response_bytes = output_limit
            tracker.response_bytes_reserved += output_limit
        if before_dispatch is not None:
            before_dispatch(
                evidence_digest(
                    {
                        "domain": "reviewsensei:work-dispatch:v1",
                        "provider_identity": provider_work_identity(provider),
                        "budget": budgets.digest,
                        "prompt": bounded.prompt,
                        "model": bounded.model,
                        "json_mode": bounded.json_mode,
                        "output_tokens": bounded.max_output_tokens,
                        "max_prompt_bytes": bounded.max_prompt_bytes,
                        "max_response_bytes": bounded.max_response_bytes,
                        "minimum_response_bytes": bounded.minimum_response_bytes,
                        "timeout_seconds": bounded.timeout_seconds,
                        "provider_call": tracker.provider_calls,
                        **(
                            {
                                "packing_policy": PACKING_POLICY,
                                "wire_sha256": plan.wire.digest,
                                "wire_bytes": plan.input_bytes,
                                "route_sha256": plan.wire.route_digest,
                                "window_bytes": plan.window,
                                "evidence_ids": plan.evidence_ids,
                            }
                            if plan.wire is not None
                            else {}
                        ),
                    }
                )
            )
        # A durable host callback runs after admission. Fence the actual
        # dispatch again, retaining its charge and reservation on conflict.
        try:
            require_binding()
        except ReviewInputError:
            output_accounting.uncertain()
            if after_accounting is not None:
                after_accounting()
            return stopped("provider_identity_changed")
        # Saving a durable dispatch witness can itself consume the remaining
        # time. Recheck immediately before transport without resetting charge
        # or reservation; a saved dispatch remains conservative on recovery.
        remaining = tracker.remaining_seconds()
        if remaining <= 0:
            output_accounting.uncertain()
            if after_accounting is not None:
                after_accounting()
            return stopped("deadline_exceeded")
        bounded = replace(bounded, timeout_seconds=min(timeout, remaining))
        try:
            with observe_usage_route(usage_route):
                response = complete_primary(
                    provider,
                    bounded,
                    plan,
                    tracker.remaining_seconds,
                    clock=tracker.monotonic,
                )
        except RequestHeld as exc:
            output_accounting.uncertain()
            if after_accounting is not None:
                after_accounting()
            return stopped(exc.diagnostic or "request_encoding_unavailable")
        except ProviderError as exc:
            # Match dispatch_primary: an HTTP status rejected before the body
            # was opened has no model output. The attempt and input stay charged.
            if plan.wire is not None and isinstance(exc, ProviderHTTPRejected):
                with tracker.dispatch_lock:
                    tracker.response_bytes_reserved -= output_limit
                    output_accounting.inflight_response_bytes = 0
            else:
                output_accounting.uncertain()
            if after_accounting is not None:
                after_accounting()
            if tracker.remaining_seconds() <= 0:
                return stopped("deadline_exceeded")
            if not exc.transient or not allow_retry:
                return stopped("provider_failed")
            is_retry = True
            reason = tracker.admit_transport_retry(exc.retry_after_seconds)
            if reason:
                return stopped(reason)
            # A failed attempt may have spent the last call or byte allowance.
            retry_stop = None
            with tracker.dispatch_lock:
                reason, _ = check_attempt_budget(plan, window)
                terminal_diagnostic = reason
                if reason == "output_budget":
                    # This is a local retry decision. Do not infer a provider
                    # finish reason or expose the exception, request or body.
                    retry_stop = {
                        "stopped_by": "output_budget",
                        "call": tracker.provider_calls,
                        "output_bytes": tracker.response_bytes,
                        "output_reserved": tracker.response_bytes_reserved,
                    }
                    # A reservation can block a retry while the observed
                    # output still leaves room for the minimum response.
                    if (
                        tracker.response_bytes_reserved > 0
                        and tracker.response_bytes + request.minimum_response_bytes
                        <= budgets.max_total_output_bytes
                    ):
                        terminal_diagnostic = "provider_failed"
            if retry_stop is not None:
                _LOGGER.warning(
                    "review-sensei: transport_retry_stopped %s",
                    json.dumps(retry_stop, sort_keys=True, separators=(",", ":")),
                )
            if terminal_diagnostic:
                return stopped(terminal_diagnostic, stopped_by=reason)
            tracker.sleep_transport_retry(exc.retry_after_seconds)
            if after_accounting is not None:
                after_accounting()
            continue
        except (ReviewFormatError, ReviewInputError) as exc:
            output_accounting.uncertain()
            emit_invalid_provider_output_diagnostic(
                stage="provider_complete",
                reason=classify_invalid_provider_output(exc, stage="provider_complete"),
                call=tracker.provider_calls,
                retrying=False,
                repairable=False,
                response_bytes=None,
            )
            return stopped("invalid_provider_output")
        except Exception:
            output_accounting.uncertain()
            return stopped("provider_failed")
        if not isinstance(response, ProviderResponse):
            output_accounting.uncertain()
            emit_invalid_provider_output_diagnostic(
                stage="provider_response_type",
                reason="provider_response_not_object",
                call=tracker.provider_calls,
                retrying=False,
                repairable=False,
                response_bytes=None,
            )
            return stopped("invalid_provider_output")
        tracker.record_response(response.text)
        output_accounting.inflight_response_bytes = 0
        tracker.response_bytes_reserved -= output_limit
        if after_accounting is not None and not defer_response_accounting:
            after_accounting()
        if (
            tracker.response_bytes + tracker.response_bytes_reserved
            > budgets.max_total_output_bytes
        ):
            return stopped("output_budget")
        if tracker.elapsed_ms() >= tracker.budget.timeout_ms:
            return stopped("deadline_exceeded")
        validation_stage = "response_bounds"
        try:
            validate_bounded_text(
                response.text,
                output_limit,
                label="provider response",
                allow_empty=False,
            )
            validation_stage = "output_validation"
            value = validate(response)
        except (ReviewFormatError, ReviewInputError, ValueError, TypeError) as exc:
            repairable = bool(correction) and (
                repairable_validation is None or bool(repairable_validation(exc))
            )
            fenced = isinstance(
                response.text, str
            ) and response.text.lstrip().startswith("```")
            reason = classify_invalid_provider_output(
                exc, stage=validation_stage, fenced_response=fenced
            )
            mixed_pair = (
                allow_mixed_scope_json_repair
                and len(validation_reasons) == 1
                and {
                    _correction_class(validation_reasons[0]),
                    _correction_class(reason),
                }
                == {"scope", "format"}
            )
            # Primary reviews may repeat a correction class. All work
            # shares the structural retry limit of its tracker.
            stop_reason: str | None
            if not repairable:
                stop_reason = "validation_not_repairable"
            elif validation_reasons and not primary_output_retries and not mixed_pair:
                stop_reason = (
                    "correction_class_used"
                    if _correction_class(reason)
                    in map(_correction_class, validation_reasons)
                    else "incompatible_correction_class"
                )
            elif tracker.structural_retries >= retry_limit or (
                stage_limits.max_retries is not None
                and tracker.stage_usage.get(stage_limits.scope, (0, 0))[1]
                >= stage_limits.max_retries
            ):
                stop_reason = "structural_retry_limit"
            else:
                stop_reason = None
            correction_prompt = original.prompt + "\n\n" + correction
            correction_unfit = False
            if stop_reason is None:
                context = correction_context() if correction_context is not None else ""
                if context:
                    correction_prompt += "\n\n" + context
                # Reserve the exact corrected request before announcing a retry.
                # A failed probe is neither a provider call nor a spent retry.
                try:
                    if (
                        context is None
                        or len(correction_prompt.encode("utf-8"))
                        > original.max_prompt_bytes
                        or not budgets.fits_prompt(
                            correction_prompt, output_tokens=original.max_output_tokens
                        )
                    ):
                        raise RequestHeld("prompt_budget")
                    planned_request = pack_primary(
                        provider,
                        replace(original, prompt=correction_prompt),
                        window=window,
                        evidence_ids=evidence_ids,
                        require_wire=budgets.primary_wire_admission,
                    )
                except RequestHeld:
                    stop_reason = "prompt_budget"
                    correction_unfit = True
            retry_eligible = stop_reason is None
            validation_reasons.append(reason)
            # Scope details are log-only. The base reason drives repair classification.
            scope_denial = None
            if (
                reason == "scope_request_out_of_scope"
                and isinstance(exc, ScopeRequestDenied)
                and isinstance(exc.detail, ScopeDenialDetail)
            ):
                scope_denial = exc.detail
            scope_denials.append(scope_denial)
            response_bytes = (
                len(response.text.encode("utf-8", errors="replace"))
                if isinstance(response.text, str)
                else None
            )
            emit_invalid_provider_output_diagnostic(
                stage=validation_stage,
                reason=reason,
                call=tracker.provider_calls,
                retrying=retry_eligible,
                repairable=repairable,
                response_bytes=response_bytes,
                scope_denial=scope_denial,
            )
            if not retry_eligible:
                return stopped(
                    "prompt_budget" if correction_unfit else "invalid_provider_output",
                    stopped_by=stop_reason,
                )
            # Eligible is not yet dispatched: the loop reapplies the original
            # call, time, prompt and response gates before sending anything.
            if primary_output_retries:
                # Count only the first admitted dispatch of the correction.
                correction_pending = True
            else:
                tracker.structural_retries += 1
                if after_accounting is not None:
                    after_accounting()
            is_retry = True
            request = replace(original, prompt=correction_prompt)
            continue
        if tracker.elapsed_ms() >= tracker.budget.timeout_ms:
            return stopped("deadline_exceeded")
        return CallResult(value=value, response=response)


def execute_plan(
    plan: ReviewWorkPlan,
    *,
    provider: ReviewProvider,
    render: Callable[[WorkBatch], ProviderRequest],
    validate: Callable[[ProviderResponse, WorkBatch], T],
    tracker: ResourceBudgetTracker,
    budgets: EffectiveWorkBudget,
    correction: str = "",
    accept: Callable[[CompletedBatch[T]], bool] | None = None,
    prior: WorkExecution[T] | None = None,
    revalidate_cached: Callable[[T, WorkBatch], bool] | None = None,
    correction_context: Callable[[WorkBatch], str | None] | None = None,
    repairable_validation: Callable[[Exception], bool] | None = None,
    allow_mixed_scope_json_repair: bool = False,
    primary_output_retries: bool = False,
    recovery: WorkRecoveryStore | None = None,
    encode_recovery: Callable[[T], object] | None = None,
    decode_recovery: Callable[[object, WorkBatch], T] | None = None,
    checkpoint: WorkCheckpointStore | None = None,
) -> WorkExecution[T]:
    tracker.budget.validate_against_limits()
    if plan.budget_digest != budgets.digest or (
        budgets.resource_budget is not None
        and tracker.budget != budgets.resource_budget
    ):
        raise ReviewInputError("work execution budgets do not match the admitted plan")
    cached: dict[str, CompletedBatch[T]] = {}
    terminal_pending: dict[str, str] = {}
    requests: dict[str, tuple[ProviderRequest, PlannedRequest]] = {}
    request_digests: dict[str, str | None] = {}
    checkpoint_loaded = False
    admission_checked = False
    recovery_admission_checked = False
    admitted_digests: Mapping[str, str | None] | None = None
    if checkpoint is not None and recovery is not None and recovery.enabled:
        raise ReviewInputError(
            "durable execution cannot use diagnostic recovery authority"
        )
    load_admission = getattr(checkpoint, "load_admission", None)
    if callable(load_admission):
        if (
            encode_recovery is None
            or decode_recovery is None
            or revalidate_cached is None
        ):
            raise ReviewInputError(
                "durable execution requires codecs and semantic validation"
            )
        admission = load_admission(plan, tracker, budgets, decode_recovery)
        admission_checked = True
        if admission is not None:
            prior, admitted_digests = admission
            checkpoint_loaded = True
            terminal_pending = {
                identity: reason
                for identity, reason in prior.pending
                if reason != "queued"
            }
    elif checkpoint is None and recovery is not None and recovery.enabled:
        load_recovery_admission = getattr(recovery, "load_admission", None)
        if callable(load_recovery_admission):
            if (
                encode_recovery is None
                or decode_recovery is None
                or revalidate_cached is None
            ):
                raise ReviewInputError(
                    "work recovery requires normalized codecs and fresh semantic validation"
                )
            admission = load_recovery_admission(plan, tracker, budgets, decode_recovery)
            recovery_admission_checked = True
            if admission is not None:
                prior, admitted_digests = admission
                terminal_pending = {
                    identity: reason
                    for identity, reason in prior.pending
                    if reason != "interrupted"
                }
    for batch in plan.batches:
        try:
            request = render(batch)
            window = budgets.effective_prompt_ceiling_bytes(
                output_tokens=request.max_output_tokens
            )
            window = tracker.input_window(window)
            packed = pack_primary(
                provider,
                request,
                window=window,
                evidence_ids=tuple(record.evidence_id for record in batch.records),
            )
        except ReviewInputError:
            if tracker.elapsed_ms() >= tracker.budget.timeout_ms:
                raise ReviewInputError(
                    "work deadline exceeded before request binding; no dispatch authorized"
                ) from None
            request_digests[batch.batch_id] = None
            continue
        requests[batch.batch_id] = (request, packed)
        request_digests[batch.batch_id] = evidence_digest(
            {
                "domain": "reviewsensei:work-request:v1",
                "prompt": request.prompt,
                "provider": provider.name,
                "provider_model": provider.model,
                "provider_identity": provider_work_identity(provider),
                "model": request.model,
                "json_mode": request.json_mode,
                "output_tokens": request.max_output_tokens,
                "max_prompt_bytes": request.max_prompt_bytes,
                "max_response_bytes": request.max_response_bytes,
                "minimum_response_bytes": request.minimum_response_bytes,
                "budget": budgets.digest,
                **(
                    {
                        "packing_policy": PACKING_POLICY,
                        "wire_sha256": packed.wire.digest,
                        "wire_bytes": packed.input_bytes,
                        "route_sha256": packed.wire.route_digest,
                        "window_bytes": packed.window,
                        "evidence_ids": packed.evidence_ids,
                    }
                    if packed.wire is not None
                    else {}
                ),
            }
        )
    if admitted_digests is not None and dict(admitted_digests) != request_digests:
        raise ReviewInputError(
            "work recovery request binding changed after admission"
            if recovery_admission_checked
            else "durable receipt request binding changed after admission"
        )
    if recovery is not None and recovery.enabled:
        if (
            encode_recovery is None
            or decode_recovery is None
            or revalidate_cached is None
        ):
            raise ReviewInputError(
                "work recovery requires normalized codecs and fresh semantic validation"
            )
        recovered = (
            None
            if recovery_admission_checked
            else recovery.load(plan, tracker, budgets, decode_recovery, request_digests)
        )
        if recovered is not None:
            prior = recovered
            # Only dispatches interrupted before a durable outcome may resume.
            # Restarting the same authenticated plan cannot create another
            # semantic or transport retry for an already rejected batch.
            terminal_pending = {
                identity: reason
                for identity, reason in recovered.pending
                if reason != "interrupted"
            }
    if checkpoint is not None:
        if (
            encode_recovery is None
            or decode_recovery is None
            or revalidate_cached is None
        ):
            raise ReviewInputError(
                "durable execution requires codecs and semantic validation"
            )
        recovered = (
            None
            if admission_checked
            else checkpoint.load(
                plan, tracker, budgets, decode_recovery, request_digests
            )
        )
        if recovered is not None:
            checkpoint_loaded = True
            prior = recovered
            # An unknown remote outcome must not be dispatched again. Queued
            # work can still run with the original remaining allowance.
            terminal_pending = {
                identity: reason
                for identity, reason in recovered.pending
                if reason != "queued"
            }
    if prior is not None:
        if (
            revalidate_cached is None
            or prior.tracker_identity != tracker.execution_identity
            or prior.plan.mode != plan.mode
            or prior.plan.bundle.snapshot != plan.bundle.snapshot
            or prior.plan.authority_digest != plan.authority_digest
            or prior.plan.budget_digest != plan.budget_digest
        ):
            raise ReviewInputError(
                "work continuation requires the original authority, snapshot, and resource budget"
            )
        if checkpoint_loaded or recovery_admission_checked or recovery is not None:
            tracker.retain_unattributed_spend()
        cached = {item.batch.batch_id: item for item in prior.completed}
        # A durable receipt snapshots the aggregate liability at dispatch. The
        # same live tracker may already include that charge or later losses.
        tracker.response_bytes_reserved = max(
            tracker.response_bytes_reserved, prior.response_bytes_reserved
        )
    completed: list[CompletedBatch[T]] = []
    pending = list(plan.unprocessed)
    attempted_ids = list(prior.attempted_ids) if prior is not None else []
    accounting = OutputAccounting(
        unknown_response_bytes=tracker.response_bytes_reserved
    )
    last_saved: tuple[WorkExecution[T], tuple[int, ...]] | None = None
    admission_pending = checkpoint is not None and not checkpoint_loaded
    coalesce_admission = getattr(checkpoint, "coalesce_admission_dispatch", False)
    if type(coalesce_admission) is not bool:
        raise ReviewInputError("checkpoint admission coalescing capability is invalid")

    def save_state(
        next_index: int,
        *,
        dispatched: bool = False,
        reason: str = "pending",
        batch: WorkBatch | None = None,
        dispatch_digest: str | None = None,
    ) -> None:
        nonlocal last_saved, admission_pending
        if encode_recovery is not None and (
            recovery is not None or checkpoint is not None
        ):
            retained_completed = list(completed)
            retained_ids: set[str] = set()
            if checkpoint is not None:
                for batch in plan.batches[next_index:]:
                    previous = cached.get(batch.batch_id)
                    if previous is not None:
                        if (
                            previous.batch != batch
                            or previous.request_digest
                            != request_digests[batch.batch_id]
                            or revalidate_cached is None
                            or not revalidate_cached(previous.value, batch)
                        ):
                            raise ReviewInputError(
                                "durable accepted receipt failed revalidation"
                            )
                        retained_completed.append(previous)
                        retained_ids.update(batch.requirement_ids)
            retained_pending = pending + [
                (
                    identity,
                    "dispatch-outcome-unknown"
                    if dispatched and offset == next_index
                    else (
                        "interrupted"
                        if checkpoint is None
                        else terminal_pending.get(identity, "queued")
                    ),
                )
                for offset, batch in enumerate(plan.batches[next_index:], next_index)
                for identity in batch.requirement_ids
                if identity not in retained_ids
            ]
            store = checkpoint if checkpoint is not None else recovery
            assert store is not None
            execution = WorkExecution(
                plan,
                tuple(retained_completed),
                tuple(sorted(retained_pending)),
                tracker.execution_identity,
                tuple(attempted_ids),
                accounting.unknown_response_bytes,
                accounting.inflight_response_bytes,
                prior is None or prior.attempt_accounting_complete,
            )
            counters = tuple(
                getattr(tracker, name)
                for name in (
                    "provider_calls",
                    "transport_retries",
                    "structural_retries",
                    "prompt_bytes",
                    "response_bytes",
                )
            )
            counters += (tracker.charged_input_bytes,)
            signature = (execution, counters)
            # The last per-batch receipt already accounts for all obligations.
            # Repeating its activation cannot add durability or replenish time.
            if (
                checkpoint is not None
                and reason == "finalize"
                and last_saved == signature
            ):
                return
            if checkpoint is not None:
                if admission_pending:
                    # First charge contains the exact complete original
                    # admission as well as the conservative dispatch liability.
                    # Non-dispatch terminal states still admit with zero calls.
                    reason = "admission-dispatch" if dispatched else "admission"
                checkpoint.save(
                    execution,
                    tracker,
                    encode_recovery,
                    request_digests,
                    mutation=CheckpointMutation(
                        reason,
                        batch.batch_id if batch is not None else None,
                        request_digests.get(batch.batch_id)
                        if batch is not None
                        else None,
                        dispatch_digest,
                    ),
                )
                admission_pending = False
            else:
                store.save(execution, tracker, encode_recovery, request_digests)
            last_saved = signature

    # Default zero-call admission persists before side effects. The explicit
    # coalescing capability instead persists complete admission with the first
    # charge/reservation before inference. A terminal no-dispatch path still
    # persists admission, and no provider side effect precedes either save.
    if admission_pending and not coalesce_admission:
        save_state(0, reason="admission")

    for index, batch in enumerate(plan.batches):
        terminal_reasons = [
            terminal_pending[identity]
            for identity in batch.requirement_ids
            if identity in terminal_pending
        ]
        if terminal_reasons:
            pending.extend(
                (identity, terminal_pending.get(identity, terminal_reasons[0]))
                for identity in batch.requirement_ids
            )
            save_state(index + 1, batch=batch)
            continue
        planned_request = requests.get(batch.batch_id)
        if planned_request is None:
            pending.extend(
                (identity, "prompt_budget") for identity in batch.requirement_ids
            )
            save_state(index + 1, batch=batch)
            continue
        request, packed = planned_request
        request_digest = request_digests[batch.batch_id]
        assert request_digest is not None
        previous = cached.get(batch.batch_id)
        if (
            previous is not None
            and previous.batch == batch
            and previous.request_digest == request_digest
            and revalidate_cached is not None
            and revalidate_cached(previous.value, batch)
        ):
            if accept is None or accept(previous):
                completed.append(previous)
                save_state(index + 1, reason="replay", batch=batch)
                continue
            pending.extend(
                (identity, "output_budget")
                for remaining in plan.batches[index:]
                for identity in remaining.requirement_ids
            )
            break

        current_dispatch: str | None = None

        def before_dispatch(dispatch_digest: str) -> None:
            nonlocal current_dispatch
            current_dispatch = dispatch_digest
            for identity in batch.requirement_ids:
                if identity not in attempted_ids:
                    attempted_ids.append(identity)
            save_state(
                index,
                dispatched=True,
                reason="dispatch",
                batch=batch,
                dispatch_digest=dispatch_digest,
            )

        result = execute_call(
            request,
            provider=provider,
            validate=lambda response: validate(response, batch),
            tracker=tracker,
            budgets=budgets,
            correction=correction,
            correction_context=(
                (lambda: correction_context(batch))
                if correction_context is not None
                else None
            ),
            repairable_validation=repairable_validation,
            allow_mixed_scope_json_repair=allow_mixed_scope_json_repair,
            primary_output_retries=primary_output_retries,
            before_dispatch=before_dispatch,
            after_accounting=(
                (
                    lambda: save_state(
                        index,
                        dispatched=True,
                        reason="accounting",
                        batch=batch,
                        dispatch_digest=current_dispatch,
                    )
                )
                if checkpoint is not None
                else None
            ),
            output_accounting=accounting,
            defer_response_accounting=checkpoint is not None,
            planned_request=packed,
        )
        if result.value is None or result.diagnostic is not None:
            pending.extend(
                (identity, result.diagnostic or "invalid_provider_output")
                for identity in batch.requirement_ids
            )
        else:
            item = CompletedBatch(batch, result.value, request_digest)
            if accept is not None and not accept(item):
                pending.extend(
                    (identity, "output_budget")
                    for remaining in plan.batches[index:]
                    for identity in remaining.requirement_ids
                )
                break
            completed.append(item)
        save_state(
            index + 1,
            reason="accepted"
            if result.value is not None and result.diagnostic is None
            else "pending",
            batch=batch,
            dispatch_digest=current_dispatch,
        )
    save_state(len(plan.batches), reason="finalize")
    return WorkExecution(
        plan,
        tuple(completed),
        tuple(sorted(pending)),
        tracker.execution_identity,
        tuple(attempted_ids),
        accounting.unknown_response_bytes,
        accounting.inflight_response_bytes,
        prior is None or prior.attempt_accounting_complete,
    )
