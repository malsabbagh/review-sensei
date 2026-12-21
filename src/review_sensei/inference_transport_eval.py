"""Narrow ``InferenceTransport`` seam evaluation for Review #683.

This module is an evaluation harness ONLY — it is NOT extracted into a shared
package and does NOT replace ``ReviewProvider``, batching, provider policy,
findings, PR writer fencing, coordinator logic, or ledger recovery inside
ReviewSensei.

Invariants:
- Single attempt per ``invoke_once`` call (zero automatic retries, zero silent
  fallbacks, zero new authority).
- Unknown token or cost usage is preserved verbatim as ``None`` (JSON ``null``);
  missing counters are never derived or fabricated.
- Actual reported model identity (``actual_model``) is preserved independently
  of ``requested_model``.
- ``delivery_authorized`` is always ``False``, ``publication`` is always
  ``None``, and ``fabricated_passes`` is always ``0``.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from .errors import ReviewInputError
from .models import ProviderRequest
from .providers.base import ReviewProvider
from .request_packing import complete_primary, pack_primary

EVAL_SCHEMA = "review-sensei.inference-transport-eval/0.1"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_ALLOWED_STATUSES = frozenset({"completed", "failed", "interrupted"})
_ALLOWED_USAGE_SOURCES = frozenset({"provider-reported", "unknown"})
_ALLOWED_EFFECT_CERTAINTIES = frozenset({"none", "confirmed", "unknown"})
_ALLOWED_INTERRUPTION_STAGES = frozenset(
    {"before_send", "in_flight", "after_response_before_return"}
)
REVIEW_INTERNAL_RESPONSIBILITIES = (
    "batching",
    "provider_policy",
    "findings",
    "pr_writer_fencing",
    "coordinator",
    "ledger_recovery",
)


class TransportEvalError(ReviewInputError):
    """Fixed diagnostic failure for narrow ``InferenceTransport`` contract checks."""


def _text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_nonneg_int(value: object) -> bool:
    return type(value) is int and value >= 0


def _is_nonneg_finite_float(value: object) -> bool:
    return (
        type(value) in (int, float)
        and math.isfinite(float(value))  # type: ignore[arg-type]
        and float(value) >= 0.0  # type: ignore[arg-type]
    )


@dataclass(frozen=True)
class TransportUsage:
    """Usage counters where unknown values remain ``None`` (never estimated)."""

    source: str = "unknown"
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    cost_usd: float | None = None

    def __post_init__(self) -> None:
        if self.source not in _ALLOWED_USAGE_SOURCES:
            raise TransportEvalError("usage-source-invalid")
        for field_name in ("prompt_tokens", "completion_tokens", "total_tokens"):
            value = getattr(self, field_name)
            if value is not None and not _is_nonneg_int(value):
                raise TransportEvalError(f"usage-{field_name}-invalid")
        if self.cost_usd is not None and not _is_nonneg_finite_float(self.cost_usd):
            raise TransportEvalError("usage-cost-invalid")

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cost_usd": self.cost_usd,
        }


@dataclass(frozen=True)
class TransportRequest:
    """Single-call passive inference request."""

    request_id: str
    prompt: str
    requested_model: str | None = None
    json_mode: bool = True
    max_output_tokens: int | None = None
    timeout_seconds: float | None = None

    def __post_init__(self) -> None:
        if (
            type(self.request_id) is not str
            or not self.request_id
            or self.request_id != self.request_id.strip()
            or len(self.request_id) > 128
        ):
            raise TransportEvalError("request-id-invalid")
        if type(self.prompt) is not str or not self.prompt.strip():
            raise TransportEvalError("request-prompt-invalid")
        if self.requested_model is not None and (
            type(self.requested_model) is not str or not self.requested_model.strip()
        ):
            raise TransportEvalError("request-model-invalid")
        if type(self.json_mode) is not bool:
            raise TransportEvalError("request-json-mode-invalid")
        if self.max_output_tokens is not None and (
            type(self.max_output_tokens) is not int or self.max_output_tokens < 1
        ):
            raise TransportEvalError("request-max-output-tokens-invalid")
        if self.timeout_seconds is not None and (
            type(self.timeout_seconds) not in (int, float)
            or not math.isfinite(float(self.timeout_seconds))
            or float(self.timeout_seconds) <= 0.0
        ):
            raise TransportEvalError("request-timeout-invalid")

    @property
    def prompt_sha256(self) -> str:
        return _text_sha256(self.prompt)


@dataclass(frozen=True)
class TransportResponse:
    """Single-call passive inference response preserving actual identity and unknowns."""

    request_id: str
    status: str
    provider: str
    text: str | None = None
    requested_model: str | None = None
    actual_model: str | None = None
    observed_upstream: str | None = None
    response_sha256: str | None = None
    usage: TransportUsage = TransportUsage()
    error_code: str | None = None
    interruption_stage: str | None = None
    effect_certainty: str = "confirmed"
    attempts: int = 1
    fallback_used: bool = False
    delivery_authorized: bool = False
    publication: None = None
    fabricated_passes: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": EVAL_SCHEMA,
            "request_id": self.request_id,
            "status": self.status,
            "provider": self.provider,
            "text": self.text,
            "requested_model": self.requested_model,
            "actual_model": self.actual_model,
            "observed_upstream": self.observed_upstream,
            "response_sha256": self.response_sha256,
            "usage": self.usage.to_dict(),
            "error_code": self.error_code,
            "interruption_stage": self.interruption_stage,
            "effect_certainty": self.effect_certainty,
            "attempts": self.attempts,
            "fallback_used": self.fallback_used,
            "delivery_authorized": self.delivery_authorized,
            "publication": self.publication,
            "fabricated_passes": self.fabricated_passes,
        }


@runtime_checkable
class InferenceTransport(Protocol):
    """Candidate narrow single-call passive transport boundary (evaluation only)."""

    name: str

    def send(self, request: TransportRequest) -> TransportResponse:
        """Perform at most one inference request without retrying or falling back."""


def validate_transport_response(
    response: object,
    *,
    request: TransportRequest,
) -> TransportResponse:
    """Enforce closed passive-transport invariants on one response."""
    if not isinstance(response, TransportResponse):
        raise TransportEvalError("response-type-invalid")
    if response.request_id != request.request_id:
        raise TransportEvalError("response-request-id-mismatch")
    if response.requested_model != request.requested_model:
        raise TransportEvalError("response-requested-model-mismatch")
    if response.status not in _ALLOWED_STATUSES:
        raise TransportEvalError("response-status-invalid")
    if type(response.provider) is not str or not response.provider.strip():
        raise TransportEvalError("response-provider-invalid")
    if response.actual_model is not None and (
        type(response.actual_model) is not str or not response.actual_model.strip()
    ):
        raise TransportEvalError("response-actual-model-invalid")
    if response.observed_upstream is not None and (
        type(response.observed_upstream) is not str
        or not response.observed_upstream.strip()
    ):
        raise TransportEvalError("response-upstream-invalid")
    if not isinstance(response.usage, TransportUsage):
        raise TransportEvalError("response-usage-invalid")
    if response.effect_certainty not in _ALLOWED_EFFECT_CERTAINTIES:
        raise TransportEvalError("response-effect-certainty-invalid")
    if response.fallback_used is not False:
        raise TransportEvalError("response-fallback-forbidden")
    if response.delivery_authorized is not False:
        raise TransportEvalError("response-authority-forbidden")
    if response.publication is not None:
        raise TransportEvalError("response-publication-forbidden")
    if type(response.fabricated_passes) is not int or response.fabricated_passes != 0:
        raise TransportEvalError("response-fabricated-passes-forbidden")
    if type(response.attempts) is not int or response.attempts not in (0, 1):
        raise TransportEvalError("response-retry-forbidden")

    if response.status == "completed":
        if (
            response.attempts != 1
            or type(response.text) is not str
            or not response.text
            or response.error_code is not None
            or response.interruption_stage is not None
            or response.effect_certainty != "confirmed"
            or type(response.response_sha256) is not str
            or _SHA256_RE.fullmatch(response.response_sha256) is None
            or response.response_sha256 != _text_sha256(response.text)
        ):
            raise TransportEvalError("response-completed-invalid")
        return response

    if response.text is not None or response.response_sha256 is not None:
        raise TransportEvalError("response-noncompleted-body-forbidden")
    if (
        type(response.error_code) is not str
        or _SAFE_CODE_RE.fullmatch(response.error_code) is None
    ):
        raise TransportEvalError("response-error-code-invalid")

    if response.status == "interrupted":
        if response.interruption_stage not in _ALLOWED_INTERRUPTION_STAGES:
            raise TransportEvalError("response-interruption-stage-invalid")
        if response.interruption_stage == "before_send":
            if response.attempts != 0 or response.effect_certainty != "none":
                raise TransportEvalError("response-before-send-invalid")
        else:
            if response.attempts != 1 or response.effect_certainty != "unknown":
                raise TransportEvalError("response-inflight-effect-invalid")
        return response

    # status == "failed"
    if response.interruption_stage is not None:
        raise TransportEvalError("response-failed-stage-forbidden")
    if response.attempts not in (0, 1):
        raise TransportEvalError("response-retry-forbidden")
    if response.attempts == 0 and response.effect_certainty != "none":
        raise TransportEvalError("response-failed-effect-invalid")
    return response


def invoke_once(
    transport: InferenceTransport,
    request: TransportRequest,
) -> TransportResponse:
    """Invoke ``transport.send`` at most once with zero retry, fallback, or new authority.

    Unexpected ``Exception`` subclasses (including ``TimeoutError`` and
    ``ConnectionError``) are conservatively captured as ``interrupted`` with
    ``interruption_stage="in_flight"``, ``effect_certainty="unknown"``, unknown
    usage (all ``None``), and a fixed diagnostic code without leaking exception
    messages or paths. Fail-closed mapping never claims ``effect_certainty="none"``
    unless the transport explicitly returns ``interruption_stage="before_send"``.
    """
    try:
        raw_response = transport.send(request)
    # Only Exception is converted: BaseException (KeyboardInterrupt, SystemExit,
    # asyncio.CancelledError) must propagate unmodified.
    except TimeoutError:
        return TransportResponse(
            request_id=request.request_id,
            status="interrupted",
            provider=transport.name,
            requested_model=request.requested_model,
            actual_model=None,
            usage=TransportUsage(),
            error_code="transport-timeout",
            interruption_stage="in_flight",
            effect_certainty="unknown",
            attempts=1,
            fallback_used=False,
        )
    except ConnectionError:
        return TransportResponse(
            request_id=request.request_id,
            status="interrupted",
            provider=transport.name,
            requested_model=request.requested_model,
            actual_model=None,
            usage=TransportUsage(),
            error_code="transport-connection-interrupted",
            interruption_stage="in_flight",
            effect_certainty="unknown",
            attempts=1,
            fallback_used=False,
        )
    except Exception:
        return TransportResponse(
            request_id=request.request_id,
            status="interrupted",
            provider=transport.name,
            requested_model=request.requested_model,
            actual_model=None,
            usage=TransportUsage(),
            error_code="transport-error",
            interruption_stage="in_flight",
            effect_certainty="unknown",
            attempts=1,
            fallback_used=False,
        )
    return validate_transport_response(raw_response, request=request)


class ReviewProviderTransportAdapter:
    """Adapt an existing ``ReviewProvider`` to the narrow ``InferenceTransport`` seam.

    Dispatches exclusively through ``request_packing.pack_primary`` and
    ``request_packing.complete_primary`` so Review retains sole ownership of
    provider dispatch, admission, and single-use admission tokens
    (``request_packing.dispatch`` claims each ``PlannedRequest`` exactly once
    and performs no retries). Keeps batching, policy, findings, writer fencing,
    coordinator, and ledger recovery outside the transport boundary. Never
    invents token counts or cost USD.

    Note: ``attempts=1`` records one invocation through ``complete_primary``
    and cannot observe internal retries inside an opaque third-party provider.
    ``effect_certainty="confirmed"`` here means the adapter observed a returned
    ``ProviderResponse``; it does not claim independent provider-side
    completion verification.
    """

    def __init__(self, provider: ReviewProvider) -> None:
        self._provider = provider
        self.name = provider.name

    def send(self, request: TransportRequest) -> TransportResponse:
        provider_req = ProviderRequest(
            prompt=request.prompt,
            model=request.requested_model,
            json_mode=request.json_mode,
            max_output_tokens=request.max_output_tokens,
            timeout_seconds=request.timeout_seconds,
        )
        plan = pack_primary(self._provider, provider_req)
        remaining = (
            float(request.timeout_seconds)
            if request.timeout_seconds is not None
            else 60.0
        )
        result = complete_primary(
            self._provider,
            provider_req,
            plan,
            lambda: remaining,
        )
        actual_model = (
            result.observed_model if result.observed_model is not None else result.model
        )
        if result.token_usage is not None:
            usage = TransportUsage(
                source="provider-reported",
                prompt_tokens=result.token_usage.prompt_tokens,
                completion_tokens=result.token_usage.completion_tokens,
                total_tokens=result.token_usage.total_tokens,
                cost_usd=None,
            )
        else:
            usage = TransportUsage(source="unknown")
        return TransportResponse(
            request_id=request.request_id,
            status="completed",
            provider=result.provider,
            text=result.text,
            requested_model=request.requested_model,
            actual_model=actual_model,
            observed_upstream=result.observed_upstream,
            response_sha256=_text_sha256(result.text),
            usage=usage,
            effect_certainty="confirmed",
            attempts=1,
            fallback_used=False,
        )


def build_evaluation_fixtures() -> dict[str, list[dict[str, object]]]:
    """Return shared positive, negative, and interruption fixture descriptors."""
    return {
        "positive": [
            {
                "id": "pos-completed-unknown-usage",
                "description": "Completed response with unknown tokens and cost preserved as null.",
                "requested_model": "model-alias-v1",
                "actual_model": "model-alias-v1",
                "usage_expected": {
                    "source": "unknown",
                    "prompt_tokens": None,
                    "completion_tokens": None,
                    "total_tokens": None,
                    "cost_usd": None,
                },
            },
            {
                "id": "pos-completed-observed-model-differs",
                "description": "Actual reported model identity is preserved separately from requested alias.",
                "requested_model": "preferred-model",
                "actual_model": "observed-snapshot-20261220",
                "usage_expected": {
                    "source": "provider-reported",
                    "prompt_tokens": 120,
                    "completion_tokens": 45,
                    "total_tokens": None,
                    "cost_usd": None,
                },
            },
        ],
        "negative": [
            {
                "id": "neg-automatic-retry-rejected",
                "description": "Transport claiming attempts > 1 must be rejected.",
                "expected_error": "response-retry-forbidden",
            },
            {
                "id": "neg-silent-fallback-rejected",
                "description": "Transport setting fallback_used=True must be rejected.",
                "expected_error": "response-fallback-forbidden",
            },
            {
                "id": "neg-new-authority-rejected",
                "description": "Transport setting delivery_authorized=True or publication must be rejected.",
                "expected_error": "response-authority-forbidden",
            },
            {
                "id": "neg-digest-mismatch-rejected",
                "description": "Completed response with wrong response_sha256 must be rejected.",
                "expected_error": "response-completed-invalid",
            },
        ],
        "interruption": [
            {
                "id": "int-before-send",
                "description": "Pre-send interruption reports attempts=0 and effect_certainty=none.",
                "interruption_stage": "before_send",
                "effect_certainty": "none",
            },
            {
                "id": "int-in-flight-timeout",
                "description": "Timeout interruption reports attempts=1 and effect_certainty=unknown.",
                "interruption_stage": "in_flight",
                "effect_certainty": "unknown",
            },
            {
                "id": "int-after-response-before-return",
                "description": "Post-response interruption reports attempts=1 and effect_certainty=unknown.",
                "interruption_stage": "after_response_before_return",
                "effect_certainty": "unknown",
            },
        ],
    }


def evaluate_extraction_gate(
    consumer_reports: Mapping[str, Mapping[str, bool]],
    *,
    required_categories: Sequence[str] = ("positive", "negative", "interruption"),
) -> dict[str, object]:
    """Evaluate whether two independent consumers justify extracting a shared package.

    Extraction is deferred unless at least two independent consumers pass all
    shared ``positive``, ``negative``, and ``interruption`` fixtures.
    """
    qualified = sorted(
        consumer
        for consumer, results in consumer_reports.items()
        if all(results.get(cat) is True for cat in required_categories)
    )
    equivalent = len(qualified) >= 2
    return {
        "schema": EVAL_SCHEMA,
        "qualified_consumers": qualified,
        "required_categories": list(required_categories),
        "two_consumer_equivalence_proven": equivalent,
        "decision": "ready_for_extraction" if equivalent else "defer_extraction",
        "extracted": False,
        "retained_inside_review": list(REVIEW_INTERNAL_RESPONSIBILITIES),
        "delivery_authorized": False,
        "publication": None,
        "fabricated_passes": 0,
    }
