"""Versioned admission of provider requests before model I/O."""

from __future__ import annotations

from _thread import LockType
from collections.abc import Callable, Iterable, Iterator
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import wraps
from hashlib import sha256
from threading import Lock
from time import monotonic
from typing import TYPE_CHECKING, TypeVar

from .errors import (
    ProviderError,
    ProviderHTTPRejected,
    ReviewFormatError,
    ReviewInputError,
)
from .validation import utf8_size

if TYPE_CHECKING:
    from .decision_execution import DecisionExecution
    from .models import ProviderRequest, ProviderResponse
    from .outcomes import ResourceBudgetTracker
    from .providers.base import ReviewProvider
    from .review_decision_contract import (
        ReviewDecisionProvider,
        ReviewDecisionRequest,
        ReviewDecisionResponse,
    )

PRIMARY_WIRE_ADMISSION_POLICY = "primary-wire-admission-v1"
PACKING_POLICY = "serialized-review-request-v1"
T = TypeVar("T")
ReviewAdapter = TypeVar("ReviewAdapter", bound="ReviewProvider")
DecisionAdapter = TypeVar("DecisionAdapter", bound="ReviewDecisionProvider")


Unit = TypeVar("Unit")
Admission = TypeVar("Admission")
Hold = TypeVar("Hold")


def plan_atomic_batches(
    units: Iterable[Unit],
    admit: Callable[[tuple[Unit, ...]], tuple[Admission | None, Hold | None]],
    *,
    standalone_required: bool = False,
    live_budget: bool = True,
) -> Iterator[tuple[tuple[Unit, ...], Admission | None, Hold | None]]:
    """Greedily pack independent units, never splitting a unit's required proof.

    The stage probes a complete group, including its own authority checks and
    rendering. Keep the successful admission (including the exact POST for live
    executions). An unfit singleton is held without splitting its neighbors.
    Live consumers may debit shared budgets at a successful yield: re-admit the
    next singleton after that debit, never reuse its speculative reservation.
    """
    pending: tuple[Unit, ...] = ()
    accepted: Admission | None = None
    for unit in units:
        single: Admission | None = None
        if standalone_required:
            single, reason = admit((unit,))
            if single is None:
                assert reason is not None
                yield (unit,), None, reason
                continue
        if pending:
            proposed, _ = admit((*pending, unit))
            if proposed is not None:
                pending = (*pending, unit)
                accepted = proposed
                continue
        if single is None:
            single, reason = admit((unit,))
            if single is None:
                assert reason is not None
                yield (unit,), None, reason
                continue
        if pending:
            assert accepted is not None
            yield pending, accepted, None
            pending, accepted = (), None
            if live_budget:
                single, reason = admit((unit,))
                if single is None:
                    assert reason is not None
                    yield (unit,), None, reason
                    continue
        pending, accepted = (unit,), single
    if pending:
        assert accepted is not None
        yield pending, accepted, None


_Completion = TypeVar("_Completion", bound=Callable[..., object])


def primary_wire_adapter(complete: _Completion) -> _Completion:
    """Declare that this concrete completion route consumes its bound byte body."""
    setattr(complete, "_uses_primary_wire_admission", True)
    return complete


def has_primary_wire_encoder(provider: ReviewProvider) -> bool:
    """An extension can measure bodies without adopting the dispatch contract."""
    return getattr(
        provider.complete, "_uses_primary_wire_admission", False
    ) is True and callable(getattr(type(provider), "encode_request", None))


def probe_primary_wire(
    provider: ReviewProvider, request: ProviderRequest, *, window: int
) -> tuple[bool, EncodedRequest | None]:
    """Size the complete provider POST, not a prompt-length approximation."""
    if not has_primary_wire_encoder(provider):
        return False, None
    encoded: EncodedRequest | None = None

    def render() -> EncodedRequest | None:
        nonlocal encoded
        encoded = encode_primary(provider, request)
        return encoded

    try:
        pack(
            render,
            source_bytes=utf8_size(request.prompt, label="review prompt"),
            window=route_input_ceiling(provider, min(window, request.max_prompt_bytes)),
            require_wire=True,
        )
    except RequestHeld as exc:
        return False, encoded if exc.diagnostic == "prompt_budget" else None
    return True, encoded


class RequestHeld(ReviewInputError):
    """A bounded reason for a request that failed admission."""

    def __init__(self, diagnostic: str) -> None:
        super().__init__(
            "review request held (" + diagnostic + ")", diagnostic=diagnostic
        )


@dataclass(frozen=True)
class EncodedRequest:
    """Exact POST route and bytes, independent of headers and credentials."""

    provider: str
    model: str | None
    endpoint: str = field(repr=False)
    body: bytes = field(repr=False)
    output_tokens: int | None = None
    decision_execution_boundary: bool = False

    @property
    def digest(self) -> str:
        return sha256(self.body).hexdigest()

    @property
    def route_digest(self) -> str:
        route = "\0".join((self.provider, self.model or "", self.endpoint))
        return sha256(route.encode("utf-8")).hexdigest()


@dataclass
class _DispatchUse:
    claimed: bool = False
    lock: LockType = field(default_factory=Lock)


@dataclass(frozen=True)
class PlannedRequest:
    """In-memory admission proof. Durable callers retain digests, never the body."""

    wire: EncodedRequest | None
    source_bytes: int
    window: int
    evidence_ids: tuple[str, ...] = ()
    _use: _DispatchUse = field(default_factory=_DispatchUse, compare=False, repr=False)

    @property
    def input_bytes(self) -> int:
        return len(self.wire.body) if self.wire is not None else self.source_bytes


def pack(
    render: Callable[[], EncodedRequest | None],
    *,
    source_bytes: int,
    window: int,
    evidence_ids: tuple[str, ...] = (),
    require_wire: bool = False,
    preserve_provider_error: bool = False,
) -> PlannedRequest:
    """Measure one indivisible group with the bound adapter's encoder."""
    try:
        wire = render()
    except ProviderError:
        if preserve_provider_error:
            raise
        raise RequestHeld("request_encoding_unavailable") from None
    except (ReviewInputError, ValueError, TypeError, AttributeError):
        raise RequestHeld("request_encoding_unavailable") from None
    if wire is None:
        if require_wire:
            raise RequestHeld("request_encoding_unavailable")
    elif not isinstance(wire, EncodedRequest) or type(wire.body) is not bytes:
        raise RequestHeld("request_encoding_unavailable")
    plan = PlannedRequest(wire, source_bytes, window, evidence_ids)
    if plan.input_bytes > window:
        raise RequestHeld("prompt_budget")
    return plan


def route_input_ceiling(provider: object, application_ceiling: int) -> int:
    """Intersect a trusted adapter input limit with the application ceiling."""
    ceiling = getattr(provider, "max_wire_input_bytes", None)
    if ceiling is None:
        return application_ceiling
    if type(ceiling) is not int or ceiling < 1:
        raise RequestHeld("request_encoding_unavailable")
    return min(application_ceiling, ceiling)


def encode_primary(
    provider: ReviewProvider, request: ProviderRequest
) -> EncodedRequest | None:
    encoder = getattr(provider, "encode_request", None)
    return encoder(request) if callable(encoder) else None


def pack_primary(
    provider: ReviewProvider,
    request: ProviderRequest,
    *,
    window: int | None = None,
    evidence_ids: tuple[str, ...] = (),
    require_wire: bool = False,
    preserve_provider_error: bool = False,
) -> PlannedRequest:
    return pack(
        lambda: encode_primary(provider, request),
        source_bytes=utf8_size(request.prompt, label="review prompt"),
        window=route_input_ceiling(
            provider,
            min(window, request.max_prompt_bytes)
            if window is not None
            else request.max_prompt_bytes,
        ),
        evidence_ids=evidence_ids,
        require_wire=require_wire,
        preserve_provider_error=preserve_provider_error,
    )


@dataclass
class _Attempt:
    plan: PlannedRequest
    remaining_seconds: Callable[[], float]
    consumed: bool = False
    lock: LockType = field(default_factory=Lock)


_attempt: ContextVar[_Attempt | None] = ContextVar(
    "review_request_attempt", default=None
)


def consume_transport(actual: EncodedRequest, timeout: float) -> tuple[bytes, float]:
    """Check the body at the final adapter boundary and forward the admitted bytes."""
    attempt = _attempt.get()
    if attempt is None:
        raise RequestHeld("request_admission_missing")
    with attempt.lock:
        if attempt.consumed or actual != attempt.plan.wire:
            raise RequestHeld("request_admission_mismatch")
        remaining = attempt.remaining_seconds()
        if remaining <= 0:
            raise RequestHeld("deadline_exceeded")
        attempt.consumed = True
        assert attempt.plan.wire is not None
        return attempt.plan.wire.body, min(timeout, remaining)


def check_decision_body(payload: str) -> None:
    """Keep decision accounting tied to the exact payload reserved for the attempt."""
    attempt = _attempt.get()
    if attempt is None:
        return
    with attempt.lock:
        if (
            attempt.consumed
            or attempt.plan.wire is None
            or payload.encode("utf-8") != attempt.plan.wire.body
        ):
            raise RequestHeld("request_admission_mismatch")
        if attempt.plan.wire.decision_execution_boundary:
            attempt.consumed = True


def dispatch(
    plan: PlannedRequest,
    remaining_seconds: Callable[[], float],
    send: Callable[[float], T],
) -> T:
    """Arm one transport admission after the original caller's budget debit."""
    if plan.input_bytes > plan.window:
        raise RequestHeld("prompt_budget")
    remaining = remaining_seconds()
    if remaining <= 0:
        raise RequestHeld("deadline_exceeded")
    if _attempt.get() is not None:
        raise RequestHeld("request_admission_mismatch")
    with plan._use.lock:
        if plan._use.claimed:
            raise RequestHeld("request_admission_mismatch")
        plan._use.claimed = True
    if plan.wire is None:
        return send(remaining)
    attempt = _Attempt(plan, remaining_seconds)
    token = _attempt.set(attempt)
    try:
        result = send(remaining)
        if not attempt.consumed:
            raise RequestHeld("request_admission_mismatch")
        return result
    finally:
        _attempt.reset(token)


def complete_primary(
    provider: ReviewProvider,
    request: ProviderRequest,
    plan: PlannedRequest,
    remaining_seconds: Callable[[], float],
) -> ProviderResponse:
    if plan.input_bytes > route_input_ceiling(provider, plan.window):
        raise RequestHeld("prompt_budget")
    return dispatch(
        plan,
        remaining_seconds,
        lambda remaining: provider.complete(
            replace(
                request,
                timeout_seconds=min(remaining, request.timeout_seconds or remaining),
            )
        ),
    )


def primary_adapter(
    complete: Callable[[ReviewAdapter, ProviderRequest], ProviderResponse],
) -> Callable[[ReviewAdapter, ProviderRequest], ProviderResponse]:
    """Create a bounded single-attempt admission for direct adapter callers."""

    @wraps(complete)
    def guarded(provider: ReviewAdapter, request: ProviderRequest) -> ProviderResponse:
        if _attempt.get() is not None:
            return complete(provider, request)
        # Direct callers retain the adapter error contract; orchestration uses
        # the shared, sanitized hold diagnosis.
        plan = pack_primary(
            provider, request, require_wire=True, preserve_provider_error=True
        )
        # Direct adapter callers supply their own request timeout. The network
        # adapter still validates and intersects its configured transport cap.
        deadline = monotonic() + (request.timeout_seconds or 3600)
        return dispatch(
            plan, lambda: deadline - monotonic(), lambda _: complete(provider, request)
        )

    return primary_wire_adapter(guarded)


def dispatch_primary(
    provider: ReviewProvider,
    request: ProviderRequest,
    tracker: ResourceBudgetTracker,
    *,
    max_total_input_bytes: int | None = None,
    max_total_output_bytes: int | None = None,
    require_wire: bool = False,
    plan: PlannedRequest | None = None,
    legacy_callback: bool = False,
    structural_retry: bool = False,
) -> ProviderResponse:
    """Meter a completed inline response or conservatively retain unknown usage."""
    window = tracker.input_window(request.max_prompt_bytes)
    plan = plan or pack_primary(
        provider,
        request,
        window=window,
        require_wire=require_wire,
    )
    if require_wire and plan.wire is None:
        raise RequestHeld("request_encoding_unavailable")
    if plan.input_bytes > route_input_ceiling(provider, window):
        raise RequestHeld("prompt_budget")
    if plan.source_bytes != utf8_size(request.prompt, label="review prompt"):
        raise RequestHeld("request_admission_mismatch")
    with tracker.dispatch_lock:
        reason = tracker.admit_call(request.prompt)
        if reason is not None:
            raise RequestHeld(reason)
        if (
            max_total_input_bytes is not None
            and tracker.charged_input_bytes + plan.input_bytes > max_total_input_bytes
        ):
            raise RequestHeld("prompt_budget")
        if max_total_output_bytes is not None and (
            tracker.response_bytes
            + tracker.response_bytes_reserved
            + request.max_response_bytes
            > max_total_output_bytes
        ):
            raise RequestHeld("output_budget")
        if tracker.remaining_seconds() <= 0:
            raise RequestHeld("deadline_exceeded")
        tracker.record_packed_request(
            plan.source_bytes, plan.input_bytes if plan.wire is not None else None
        )
        if structural_retry:
            tracker.structural_retries += 1
        tracker.response_bytes_reserved += request.max_response_bytes
    try:
        response = complete_primary(provider, request, plan, tracker.remaining_seconds)
    except RequestHeld:
        raise
    except (ProviderError, ReviewFormatError, ReviewInputError) as exc:
        # The built-in HTTP adapters turn rejected HTTP status responses into
        # ProviderError without reading or decoding their error body. A network
        # failure, timeout, truncated body or unclassified wire failure does
        # not supply this evidence, so its whole reservation remains held.
        rejected_http = plan.wire is not None and isinstance(exc, ProviderHTTPRejected)
        # Legacy embedded callbacks supply response text or a terminal typed
        # exception, not a durable wire receipt. Preserve that original local
        # correction/retry contract, never refund a chained transport error.
        callback_no_text = (
            legacy_callback and plan.wire is None and exc.__cause__ is None
        )
        if rejected_http or callback_no_text:
            with tracker.dispatch_lock:
                tracker.response_bytes_reserved -= request.max_response_bytes
        raise
    text = getattr(response, "text", None)
    with tracker.dispatch_lock:
        tracker.response_bytes_reserved -= request.max_response_bytes
        if isinstance(text, str):
            try:
                tracker.record_response(text)
            except ReviewInputError:
                # Preserve direct structural correction for invalid text, but
                # do not turn a returned malformed string into a zero charge.
                tracker.response_bytes += len(text.encode("utf-8", "surrogatepass"))
                raise
    return response


def encode_decision(
    provider: ReviewDecisionProvider, request: ReviewDecisionRequest
) -> EncodedRequest | None:
    encoder = getattr(provider, "encode_request", None)
    if callable(encoder):
        return encoder(request)
    serialize = getattr(provider, "serialize_request", None)
    if callable(serialize):
        return EncodedRequest(
            provider.name,
            provider.model,
            getattr(provider, "endpoint", ""),
            serialize(request).encode("utf-8"),
            decision_execution_boundary=True,
        )
    return None


def pack_decision(
    provider: ReviewDecisionProvider,
    request: ReviewDecisionRequest,
    *,
    window: int,
    require_wire: bool = False,
    evidence_ids: tuple[str, ...] = (),
) -> PlannedRequest:
    return pack(
        lambda: encode_decision(provider, request),
        source_bytes=utf8_size(request.state, label="decision state"),
        window=route_input_ceiling(provider, window),
        evidence_ids=evidence_ids,
        require_wire=require_wire,
    )


def dispatch_decision(
    provider: ReviewDecisionProvider,
    request: ReviewDecisionRequest,
    work: DecisionExecution,
    *,
    plan: PlannedRequest | None = None,
    require_wire: bool = False,
) -> ReviewDecisionResponse:
    """The adapter's DecisionExecution boundary owns the debit."""
    from .decision_diagnostics import DecisionReason, DecisionUnavailable

    window = work.remaining_input_bytes()
    try:
        if work.remaining_seconds() <= 0:
            raise RequestHeld("deadline_exceeded")
        plan = plan or pack_decision(
            provider, request, window=window, require_wire=require_wire
        )
        if require_wire and plan.wire is None:
            raise RequestHeld("request_encoding_unavailable")
        if plan.input_bytes > route_input_ceiling(provider, min(window, plan.window)):
            raise RequestHeld("prompt_budget")
        return dispatch(
            plan, work.remaining_seconds, lambda _: provider.evaluate(request, work)
        )
    except RequestHeld as exc:
        reason = {
            "deadline_exceeded": DecisionReason.DEADLINE,
            "prompt_budget": DecisionReason.BUDGET,
        }.get(exc.diagnostic or "", DecisionReason.UNKNOWN)
        raise DecisionUnavailable(reason, "decision request held") from None


def decision_adapter(
    evaluate: Callable[
        [DecisionAdapter, ReviewDecisionRequest, DecisionExecution],
        ReviewDecisionResponse,
    ],
) -> Callable[
    [DecisionAdapter, ReviewDecisionRequest, DecisionExecution], ReviewDecisionResponse
]:
    """Use the caller's DecisionExecution even when the adapter is called directly."""

    @wraps(evaluate)
    def guarded(
        provider: DecisionAdapter,
        request: ReviewDecisionRequest,
        execution: DecisionExecution,
    ) -> ReviewDecisionResponse:
        if _attempt.get() is not None:
            return evaluate(provider, request, execution)
        # Preserve the direct adapter's input-validation contract.
        if (request.provider, request.model) != (provider.name, provider.model):
            raise ReviewInputError("decision adapter identity conflicts")
        return dispatch_decision(provider, request, execution)

    return guarded


def verify_primary(
    provider: ReviewProvider,
    request: ProviderRequest,
    work: DecisionExecution,
    *,
    plan: PlannedRequest | None = None,
) -> str:
    """Run verification with one LLM debit and the original Decision work limits."""
    plan = plan or pack_primary(provider, request, window=work.tracker.input_window())
    payload = (
        plan.wire.body.decode("utf-8") if plan.wire is not None else request.prompt
    )
    return work.execute_primary(
        payload,
        lambda timeout, maximum: (
            complete_primary(
                provider,
                replace(
                    request,
                    timeout_seconds=timeout,
                    max_response_bytes=min(request.max_response_bytes, maximum),
                ),
                plan,
                work.remaining_seconds,
            ).text
        ),
    )
