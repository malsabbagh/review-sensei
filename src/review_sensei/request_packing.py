"""Versioned admission of provider requests before model I/O."""

from __future__ import annotations

from _thread import LockType
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, replace
from functools import wraps
from hashlib import sha256
from threading import Lock
from time import monotonic
from types import MethodType
from typing import TYPE_CHECKING, TypeGuard, TypeVar
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .errors import (
    ProviderError,
    ProviderHTTPRejected,
    ReviewFormatError,
    ReviewInputError,
)
from .outbound_privacy import (
    Path,
    model_packet,
    privacy_run,
    project_model_body,
    require_model_response_clean,
    require_outbound_clean,
)
from .provider_usage import (
    UsageCapture,
    admit_provider_usage,
    mark_opaque_dispatch,
    new_usage_route,
    normalize_usage,
    observe_usage_route,
    report_primary_response,
    report_provider_usage,
    require_provider_send_authorized,
)
from .stage_limits import provider_stage_limits
from .validation import utf8_size, validate_bounded_text

if TYPE_CHECKING:
    from .decision_execution import DecisionExecution
    from .models import ProviderRequest, ProviderResponse
    from .outbound_privacy import _PrivacyRun
    from .outcomes import ResourceBudgetTracker
    from .providers.base import ReviewProvider
    from .review_decision_contract import (
        ReviewDecisionProvider,
        ReviewDecisionRequest,
        ReviewDecisionResponse,
    )
    from .transport_intent import AdaptedDispatch, DispatchGrantFence

from .request_gateway import (
    DEFAULT_REQUEST_GATEWAY,
    ChannelLimits,
)
from .sanitization import (
    SanitizationUnavailableError,
    sanitize_decision_request,
    sanitize_primary_request,
)

PRIMARY_WIRE_ADMISSION_POLICY = "primary-wire-admission-v1"
_REAL_MONOTONIC = monotonic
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


def observes_provider_transport(adapter: _Completion) -> _Completion:
    """Declare that this implementation witnesses its own provider transport."""
    setattr(adapter, "observes_provider_transport", True)
    return adapter


def bind_primary_model(
    provider: ReviewProvider, request: ProviderRequest
) -> ProviderRequest:
    """Apply a frozen stage model before sizing and dispatch."""
    if (
        getattr(provider, "allow_model_override", True)
        or request.model == provider.model
    ):
        return request
    return replace(request, model=provider.model)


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
        plan = pack(
            render,
            source_bytes=utf8_size(request.prompt, label="review prompt"),
            window=route_input_ceiling(provider, min(window, request.max_prompt_bytes)),
            require_wire=True,
        )
    except RequestHeld as exc:
        return False, encoded if exc.diagnostic == "prompt_budget" else None
    return True, plan.wire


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
    privacy_paths: tuple[Path, ...] | None = None
    privacy_json_strings: tuple[Path, ...] = ()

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

    def claim(self) -> None:
        with self.lock:
            if self.claimed:
                raise RequestHeld("request_admission_mismatch")
            self.claimed = True

    @contextmanager
    def reserve_for_journal(self) -> Iterator[None]:
        self.claim()
        try:
            yield
        except BaseException:
            # No transport can run inside the durable claim. Return the plan
            # to the caller if the claim raises, preserving journal holds.
            with self.lock:
                self.claimed = False
            raise


@dataclass(frozen=True)
class _PrivacyAdmission:
    scope_identity: object = field(repr=False)
    original_sha256: str
    projected_sha256: str


@dataclass(frozen=True)
class PlannedRequest:
    """In-memory admission proof. Durable callers retain digests, never the body."""

    wire: EncodedRequest | None
    source_bytes: int
    window: int
    evidence_ids: tuple[str, ...] = ()
    _privacy: _PrivacyAdmission | None = field(default=None, compare=False, repr=False)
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
    """Admit the native wire body, then independently bound any projection.

    Both representations must fit the route window. Budget accounting uses
    the admitted outbound bytes.
    """
    try:
        wire = render()
    except SanitizationUnavailableError:
        if preserve_provider_error:
            raise
        raise RequestHeld("sanitization_unavailable") from None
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
    if wire is not None and len(wire.body) > window:
        raise RequestHeld("prompt_budget")
    privacy = None
    if (run := privacy_run()) is not None:
        if (
            wire is None
            or wire.privacy_paths is None
            or wire.decision_execution_boundary
        ):
            raise RequestHeld("sanitization_unavailable")
        try:
            body = project_model_body(
                run,
                provider=wire.provider,
                model=wire.model,
                endpoint=wire.endpoint,
                body=wire.body,
                editable=wire.privacy_paths,
                embedded=wire.privacy_json_strings,
            )
        except SanitizationUnavailableError:
            if preserve_provider_error:
                raise
            raise RequestHeld("sanitization_unavailable") from None
        original_sha256 = wire.digest
        wire = replace(wire, body=body)
        privacy = _PrivacyAdmission(run.identity, original_sha256, wire.digest)
    plan = PlannedRequest(wire, source_bytes, window, evidence_ids, _privacy=privacy)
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


def _encode_primary_sanitized(
    provider: ReviewProvider, request: ProviderRequest
) -> EncodedRequest | None:
    encoder = getattr(provider, "encode_request", None)
    return encoder(request) if callable(encoder) else None


def encode_primary(
    provider: ReviewProvider, request: ProviderRequest
) -> EncodedRequest | None:
    _require_privacy_http_provider(provider, "complete")
    sanitized, _ = sanitize_primary_request(request)
    return _encode_primary_sanitized(provider, sanitized)


def _pack_primary_sanitized(
    provider: ReviewProvider,
    request: ProviderRequest,
    *,
    window: int | None = None,
    evidence_ids: tuple[str, ...] = (),
    require_wire: bool = False,
    preserve_provider_error: bool = False,
    encode_native: Callable[[ProviderRequest], EncodedRequest] | None = None,
) -> PlannedRequest:
    _require_privacy_http_provider(provider, "complete")
    return pack(
        lambda: (
            _encode_primary_sanitized(provider, request)
            if encode_native is None
            else encode_native(request)
        ),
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


def pack_primary(
    provider: ReviewProvider,
    request: ProviderRequest,
    *,
    window: int | None = None,
    evidence_ids: tuple[str, ...] = (),
    require_wire: bool = False,
    preserve_provider_error: bool = False,
) -> PlannedRequest:
    try:
        sanitized, _ = sanitize_primary_request(request)
    except SanitizationUnavailableError:
        if preserve_provider_error:
            raise
        raise RequestHeld("sanitization_unavailable") from None
    return _pack_primary_sanitized(
        provider,
        sanitized,
        window=window,
        evidence_ids=evidence_ids,
        require_wire=require_wire,
        preserve_provider_error=preserve_provider_error,
    )


@dataclass
class _Attempt:
    plan: PlannedRequest
    remaining_seconds: Callable[[], float]
    dispatch_fence: DispatchGrantFence | None = None
    clock: Callable[[], float] | None = None
    consumed: bool = False
    http_verified: bool = False
    lock: LockType = field(default_factory=Lock)


_attempt: ContextVar[_Attempt | None] = ContextVar(
    "review_request_attempt", default=None
)


def consume_transport(actual: EncodedRequest, timeout: float) -> tuple[bytes, float]:
    """Check the source body and forward only the admitted projection."""
    attempt = _attempt.get()
    if attempt is None:
        raise RequestHeld("request_admission_missing")
    with attempt.lock:
        plan = attempt.plan
        wire = plan.wire
        if attempt.consumed or wire is None:
            raise RequestHeld("request_admission_mismatch")
        privacy = plan._privacy
        comparison = actual
        if privacy is not None:
            if actual.digest != privacy.original_sha256:
                raise RequestHeld("request_admission_mismatch")
            comparison = replace(actual, body=wire.body)
        if comparison != wire:
            raise RequestHeld("request_admission_mismatch")
        remaining = attempt.remaining_seconds()
        if remaining <= 0:
            raise RequestHeld("deadline_exceeded")
        attempt.consumed = True
        return wire.body, min(timeout, remaining)


@dataclass(frozen=True, repr=False)
class _VerifiedHTTP:
    request: Request
    endpoint: str
    state: tuple[object, ...]
    timeout: float
    deadline: float
    privacy: _PrivacyRun | None
    attempt: _Attempt | None
    clock: Callable[[], float]

    @property
    def has_dispatch_fence(self) -> bool:
        return self.attempt is not None and self.attempt.dispatch_fence is not None

    def direct_rejection(self, status: int, *, opened: bool) -> bool:
        """Classify direct provider errors independently of durable accounting."""
        if opened:
            return False
        if status == 503:
            # The standalone direct adapters have a metered 503 retry contract.
            # A journaled submission needs positive evidence before settlement.
            return self.attempt is None or self.attempt.dispatch_fence is None
        return 400 <= status < 500


def _is_durable_http_rejection(
    provider: ReviewProvider, wire: EncodedRequest, error: ProviderHTTPRejected
) -> bool:
    """Require a native rate-limit refusal before settling a sent claim at zero."""
    # Native adapters retain the HTTP failure as a cause or suppressed context.
    http_error = error.__cause__ or error.__context__
    if not isinstance(http_error, HTTPError) or http_error.code != 429:
        return False
    from .providers.gemini import GeminiProvider
    from .providers.openai_compatible import (
        OpenAICompatibleProvider,
        supports_first_party_chat_endpoint,
    )

    if type(provider) is OpenAICompatibleProvider:
        return supports_first_party_chat_endpoint(wire.endpoint)
    # Gemini fixes its API destination. A configurable Ollama endpoint,
    # including loopback, can forward requests to an upstream service.
    return type(provider) is GeminiProvider


def _http_request_state(request: Request) -> tuple[object, ...]:
    return (
        request.full_url,
        request.type,
        request.host,
        request.selector,
        request.get_method(),
        getattr(request, "_tunnel_host", None),
        request.origin_req_host,
        request.unverifiable,
        type(request.data),
        request.data,
        tuple(request.headers.items()),
        tuple(request.unredirected_hdrs.items()),
    )


def _require_http_integrity(outbound: _VerifiedHTTP) -> None:
    try:
        changed = _http_request_state(outbound.request) != outbound.state
    except (AttributeError, TypeError, ValueError):
        changed = True
    if changed:
        raise RequestHeld("request_admission_mismatch")


def verify_http_outbound(request: Request, timeout: float) -> _VerifiedHTTP:
    """Screen the assembled POST under the deadline used at final send."""
    run, attempt = privacy_run(), _attempt.get()
    clock = (
        attempt.clock
        if attempt is not None and attempt.clock is not None
        else monotonic
    )
    deadline = clock() + timeout
    outbound = _VerifiedHTTP(
        request,
        request.full_url,
        _http_request_state(request),
        timeout,
        deadline,
        run,
        attempt,
        clock,
    )
    if run is None:
        if attempt is not None and attempt.plan._privacy is not None:
            raise RequestHeld("sanitization_unavailable")
        return outbound
    if attempt is None or not attempt.consumed or attempt.http_verified:
        raise RequestHeld("request_admission_mismatch")
    plan = attempt.plan
    wire, proof = plan.wire, plan._privacy
    if (
        wire is None
        or proof is None
        or proof.scope_identity is not run.identity
        or wire.digest != proof.projected_sha256
        or len(wire.body) > plan.window
        or request.data != wire.body
        or type(request.data) is not bytes
        or request.full_url != wire.endpoint
        or request.get_method() != "POST"
    ):
        raise RequestHeld("request_admission_mismatch")
    expected = Request(wire.endpoint)
    route = (expected.type, expected.host, expected.selector)
    if (request.type, request.host, request.selector) != route or getattr(
        request, "_tunnel_host", None
    ) is not None:
        raise RequestHeld("request_admission_mismatch")
    headers = request.header_items()
    # Authentication remains in the product's native credential path. All
    # other caller-visible headers must be recognized and screened.
    auth_header = "x-goog-api-key" if wire.provider == "gemini" else "authorization"
    metadata = {
        key.lower(): value for key, value in headers if key.lower() != auth_header
    }
    if (
        request.unredirected_hdrs
        or metadata.keys() - {"content-type", "referer", "x-openrouter-title"}
        or metadata.get("content-type") != "application/json"
    ):
        raise RequestHeld("sanitization_unavailable")
    try:
        packet = model_packet(
            wire.provider,
            wire.model,
            wire.endpoint,
            wire.body,
            wire.privacy_json_strings,
        )
        packet["headers"] = metadata
        run.check(packet)
    except (SanitizationUnavailableError, ValueError, TypeError, KeyError, IndexError):
        raise RequestHeld("sanitization_unavailable") from None
    if privacy_run() is not run or not run.active:
        raise RequestHeld("sanitization_unavailable")
    _require_http_integrity(outbound)
    bound_send_timeout(min(timeout, deadline - clock()))
    return outbound


def bound_send_timeout(timeout: float) -> float:
    """Intersect the remaining transport timeout with the review deadline."""
    if (attempt := _attempt.get()) is not None:
        timeout = min(timeout, attempt.remaining_seconds())
    if timeout <= 0:
        raise RequestHeld("deadline_exceeded")
    return timeout


def _remaining_outbound_timeout(outbound: _VerifiedHTTP) -> float:
    return min(outbound.timeout, outbound.deadline - outbound.clock())


def authorize_http_send(outbound: _VerifiedHTTP) -> float:
    """Check live grants, revalidate the POST, and return its remaining timeout."""
    run, attempt = outbound.privacy, outbound.attempt
    fence = attempt.dispatch_fence if attempt is not None else None
    if fence is not None:
        bound_send_timeout(_remaining_outbound_timeout(outbound))
        fence._require_current()
    if run is None:
        if not require_provider_send_authorized():
            if fence is not None:
                raise RequestHeld("request_admission_mismatch")
            if attempt is None:
                return outbound.timeout
            return bound_send_timeout(_remaining_outbound_timeout(outbound))
        _require_http_integrity(outbound)
        remaining = bound_send_timeout(_remaining_outbound_timeout(outbound))
        if fence is not None:
            fence._require_current()
        return remaining

    if attempt is None:
        raise RequestHeld("request_admission_mismatch")
    try:
        run.check_destination(
            outbound.endpoint, dispatch_grant=fence.grant if fence else None
        )
    except SanitizationUnavailableError:
        raise RequestHeld("sanitization_unavailable") from None
    if privacy_run() is not run or not run.active:
        raise RequestHeld("sanitization_unavailable")
    _require_http_integrity(outbound)
    if _attempt.get() is not attempt:
        raise RequestHeld("request_admission_mismatch")
    with attempt.lock:
        if attempt.http_verified:
            raise RequestHeld("request_admission_mismatch")
        remaining = bound_send_timeout(_remaining_outbound_timeout(outbound))
        if fence is not None:
            fence._require_current()
        if privacy_run() is not run or not run.active:
            raise RequestHeld("sanitization_unavailable")
        attempt.http_verified = True
    return remaining


def check_decision_body(payload: str) -> str:
    """Keep decision accounting tied to the projected bytes for this attempt."""
    attempt = _attempt.get()
    if attempt is None:
        return payload
    with attempt.lock:
        wire = attempt.plan.wire
        proof = attempt.plan._privacy
        actual = payload.encode("utf-8")
        if (
            attempt.consumed
            or wire is None
            or (
                actual != wire.body
                and (
                    proof is None or sha256(actual).hexdigest() != proof.original_sha256
                )
            )
        ):
            raise RequestHeld("request_admission_mismatch")
        if wire.decision_execution_boundary:
            attempt.consumed = True
        return wire.body.decode("utf-8")


def _require_privacy_http_provider(provider: object, operation: str) -> None:
    if privacy_run() is not None:
        _require_privacy_http_adapter(
            getattr(provider, operation, None), owner=provider
        )


def _primary_http_completions() -> tuple[tuple[type, object], ...]:
    # The adapters import the request packer, so resolve them at runtime.
    from .providers.gemini import GeminiProvider
    from .providers.ollama import OllamaProvider
    from .providers.openai_compatible import OpenAICompatibleProvider
    from .providers.openrouter import OpenRouterProvider

    return (
        (GeminiProvider, GeminiProvider.complete),
        (OllamaProvider, OllamaProvider.complete),
        (OpenAICompatibleProvider, OpenAICompatibleProvider.complete),
        (OpenRouterProvider, OpenRouterProvider.complete),
    )


def _is_bound_native_adapter(
    adapter: object,
    supported: tuple[tuple[type, object], ...],
    *,
    owner: object | None,
) -> TypeGuard[MethodType]:
    return (
        isinstance(adapter, MethodType)
        and (owner is None or adapter.__self__ is owner)
        and any(
            type(adapter.__self__) is provider_type and adapter.__func__ is method
            for provider_type, method in supported
        )
    )


def _require_adapted_primary_adapter(adapter: object, *, owner: object) -> None:
    from .providers.native_cli import NativeCLIProvider
    from .providers.ollama import OllamaProvider
    from .providers.openai_compatible import OpenAICompatibleProvider
    from .providers.openrouter import OpenRouterProvider

    supported = (
        *_primary_http_completions(),
        (NativeCLIProvider, NativeCLIProvider.complete),
    )
    if not _is_bound_native_adapter(adapter, supported, owner=owner):
        raise RequestHeld("transport_route_denied")
    provider = adapter.__self__
    if (
        isinstance(provider, (OllamaProvider, OpenAICompatibleProvider))
        and provider._opener is not urlopen
    ) or (
        isinstance(provider, OpenRouterProvider) and provider._test_opener is not None
    ):
        raise ReviewInputError(
            "transport_route_denied", diagnostic="transport_route_denied"
        )


def _decision_http_evaluators() -> tuple[tuple[type, object], ...]:
    from .providers.decision import (
        OllamaCloudDecisionProvider,
        OllamaDecisionProvider,
        OpenAIDecisionProvider,
        OpenRouterDecisionProvider,
    )
    from .providers.gemini_decision import GeminiDecisionProvider

    return (
        (GeminiDecisionProvider, GeminiDecisionProvider.evaluate),
        (OllamaCloudDecisionProvider, OllamaCloudDecisionProvider.evaluate),
        (OllamaDecisionProvider, OllamaDecisionProvider.evaluate),
        (OpenAIDecisionProvider, OpenAIDecisionProvider.evaluate),
        (OpenRouterDecisionProvider, OpenRouterDecisionProvider.evaluate),
    )


def _require_adapted_decision_adapter(adapter: object, *, owner: object) -> None:
    from .providers.decision import _DecisionHTTP

    if not _is_bound_native_adapter(adapter, _decision_http_evaluators(), owner=owner):
        raise RequestHeld("transport_route_denied")
    provider = adapter.__self__
    if isinstance(provider, _DecisionHTTP) and provider._opener is not None:
        raise ReviewInputError(
            "transport_route_denied", diagnostic="transport_route_denied"
        )


def _require_privacy_http_adapter(
    adapter: object, *, owner: object | None = None
) -> None:
    """Admit only native HTTP implementations with a final outbound check."""
    if privacy_run() is None:
        return

    # Resolve concrete implementations after provider construction, avoiding
    # their import-time dependency on the request packer.
    from .providers.decision import (
        OllamaCloudDecisionProvider,
        OllamaDecisionProvider,
        OpenAIDecisionProvider,
        OpenRouterDecisionProvider,
        _DecisionHTTP,
    )
    from .providers.gemini_decision import GeminiDecisionProvider
    from .providers.ollama import OllamaProvider
    from .providers.openai_compatible import OpenAICompatibleProvider
    from .providers.openrouter import OpenRouterProvider

    supported = (
        *_primary_http_completions(),
        (GeminiDecisionProvider, GeminiDecisionProvider.evaluate),
        (OllamaCloudDecisionProvider, OllamaCloudDecisionProvider.evaluate),
        (OllamaDecisionProvider, OllamaDecisionProvider.evaluate),
        (OpenAIDecisionProvider, OpenAIDecisionProvider.evaluate),
        (OpenRouterDecisionProvider, OpenRouterDecisionProvider.evaluate),
    )
    if not _is_bound_native_adapter(adapter, supported, owner=owner):
        raise RequestHeld("sanitization_unavailable")
    provider = adapter.__self__
    encoder = getattr(provider, "encode_request", None)
    if (
        not isinstance(encoder, MethodType)
        or encoder.__self__ is not provider
        or encoder.__func__ is not getattr(type(provider), "encode_request", None)
        or (
            isinstance(provider, (OllamaProvider, OpenAICompatibleProvider))
            and provider._opener is not urlopen
        )
        or (
            isinstance(provider, OpenRouterProvider)
            and provider._test_opener is not None
        )
        or (isinstance(provider, _DecisionHTTP) and provider._opener is not None)
    ):
        raise RequestHeld("sanitization_unavailable")


def _require_current_privacy_proof(plan: PlannedRequest) -> _PrivacyRun | None:
    run, proof = privacy_run(), plan._privacy
    if (run is not None and not run.active) or (
        proof.scope_identity if proof else None
    ) is not (run.identity if run else None):
        raise RequestHeld("sanitization_unavailable")
    return run


def dispatch(
    plan: PlannedRequest,
    remaining_seconds: Callable[[], float],
    send: Callable[[float], T],
    *,
    adapter: object = None,
    dispatch_fence: DispatchGrantFence | None = None,
) -> T:
    """Arm one unscoped transport admission after the caller's budget debit."""

    if privacy_run() is not None:
        raise RequestHeld("sanitization_unavailable")
    return _dispatch(
        plan, remaining_seconds, send, adapter=adapter, dispatch_fence=dispatch_fence
    )


def _dispatch(
    plan: PlannedRequest,
    remaining_seconds: Callable[[], float],
    send: Callable[[float], T],
    *,
    adapter: object,
    dispatch_fence: DispatchGrantFence | None = None,
    plan_reserved: bool = False,
    clock: Callable[[], float] | None = None,
) -> T:
    # Scoped callers build the sender here in the request packer around the native adapter.
    _require_privacy_http_adapter(adapter)
    if plan.input_bytes > plan.window:
        raise RequestHeld("prompt_budget")
    run = _require_current_privacy_proof(plan)
    remaining = remaining_seconds()
    if remaining <= 0:
        raise RequestHeld("deadline_exceeded")
    if _attempt.get() is not None:
        raise RequestHeld("request_admission_mismatch")
    if not plan_reserved:
        plan._use.claim()
    if plan.wire is None:
        return send(remaining)
    attempt_clock = (
        clock if (clock is not None and clock is not _REAL_MONOTONIC) else None
    )
    attempt = _Attempt(
        plan,
        remaining_seconds,
        dispatch_fence=dispatch_fence,
        clock=attempt_clock,
    )
    token = _attempt.set(attempt)
    try:
        result = send(remaining)
        if not attempt.consumed or (run is not None and not attempt.http_verified):
            raise RequestHeld("request_admission_mismatch")
        return result
    finally:
        _attempt.reset(token)


@dataclass(frozen=True)
class _PrimaryCompletion:
    response: ProviderResponse
    refusal: SanitizationUnavailableError | None = None

    def release(self) -> ProviderResponse:
        if self.refusal is not None:
            raise self.refusal
        return self.response


def _dispatch_primary_completion(
    provider: ReviewProvider,
    request: ProviderRequest,
    plan: PlannedRequest,
    remaining_seconds: Callable[[], float],
    *,
    dispatch_fence: DispatchGrantFence | None = None,
    bound_complete: Callable[[ProviderRequest], ProviderResponse] | None = None,
    plan_reserved: bool = False,
    clock: Callable[[], float] | None = None,
) -> _PrimaryCompletion:
    if plan.input_bytes > route_input_ceiling(provider, plan.window):
        raise RequestHeld("prompt_budget")
    complete = provider.complete if bound_complete is None else bound_complete

    def send(remaining: float) -> _PrimaryCompletion:
        bounded = replace(
            request,
            timeout_seconds=min(remaining, request.timeout_seconds or remaining),
        )
        # An adapted completion observes its own native transport.
        if dispatch_fence is None:
            mark_opaque_dispatch()
        try:
            response = complete(bounded)
        except RequestHeld:
            if dispatch_fence is None:
                mark_opaque_dispatch(preflight_refused=True)
            raise
        try:
            _screen_primary_response(response)
        except SanitizationUnavailableError as exc:
            if dispatch_fence is None:
                if plan.wire is None:
                    raise
                try:
                    validate_bounded_text(
                        response.text,
                        bounded.max_response_bytes,
                        label="provider response",
                        allow_empty=False,
                    )
                except ReviewInputError:
                    raise exc from None
            # The adapter returned a complete result. Finish admission checks
            # and allow bounded accounting before releasing the refusal.
            return _PrimaryCompletion(response, exc)
        report_primary_response(response)
        return _PrimaryCompletion(response)

    return _dispatch(
        plan,
        remaining_seconds,
        send,
        adapter=complete,
        dispatch_fence=dispatch_fence,
        plan_reserved=plan_reserved,
        clock=clock,
    )


def _complete_primary_sanitized(
    provider: ReviewProvider,
    request: ProviderRequest,
    plan: PlannedRequest,
    remaining_seconds: Callable[[], float],
    *,
    clock: Callable[[], float] | None = None,
) -> ProviderResponse:
    return _dispatch_primary_completion(
        provider, request, plan, remaining_seconds, clock=clock
    ).release()


def complete_primary(
    provider: ReviewProvider,
    request: ProviderRequest,
    plan: PlannedRequest,
    remaining_seconds: Callable[[], float],
    *,
    clock: Callable[[], float] | None = None,
) -> ProviderResponse:
    try:
        sanitized, _ = sanitize_primary_request(request)
    except SanitizationUnavailableError:
        raise RequestHeld("sanitization_unavailable") from None
    return _complete_primary_sanitized(
        provider, sanitized, plan, remaining_seconds, clock=clock
    )


def _screen_primary_response(response: ProviderResponse) -> ProviderResponse:
    if privacy_run() is not None:
        require_model_response_clean(response.text, surface="review_response")
        require_outbound_clean(
            {
                "provider": response.provider,
                "model": response.model,
                "revision": response.revision,
                "observed_model": response.observed_model,
                "observed_upstream": response.observed_upstream,
            },
            surface="review_response_metadata",
        )
    return response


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
        sanitized, _ = sanitize_primary_request(request)
        plan = _pack_primary_sanitized(
            provider, sanitized, require_wire=True, preserve_provider_error=True
        )
        # Direct adapter callers supply their own request timeout. The network
        # adapter still validates and intersects its configured transport cap.
        deadline = monotonic() + (sanitized.timeout_seconds or 3600)
        return _dispatch(
            plan,
            lambda: deadline - monotonic(),
            lambda _: _screen_primary_response(complete(provider, sanitized)),
            adapter=MethodType(guarded, provider),
        )

    return primary_wire_adapter(guarded)


def _primary_payload_digest(
    request: ProviderRequest,
    plan: PlannedRequest,
    *,
    provider: ReviewProvider | None = None,
    bind_original: bool = False,
) -> str:
    """Bind exact wire bytes or the full callback request, including its limits."""
    import json

    # Exact wire bytes already contain the effective model, effort and token
    # field. Bind the non-wire constraints and completion contract separately.
    limits = provider_stage_limits(provider)
    identity: dict[str, object] = (
        {"wire_sha256": plan.wire.digest}
        if plan.wire is not None
        else {"callback": asdict(request)}
    )
    # A privacy projection can map distinct originals to the same wire body.
    if bind_original and plan._privacy is not None:
        identity["original_wire_sha256"] = plan._privacy.original_sha256
    raw = json.dumps(
        {
            **identity,
            "stage": limits.identity(),
            "response_bytes": request.max_response_bytes,
            "minimum_response_bytes": request.minimum_response_bytes,
            "completion_policy": "completed-text-v2",
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return sha256(raw).hexdigest()


def primary_intent_digest(
    provider: ReviewProvider, request: ProviderRequest, plan: PlannedRequest
) -> str:
    """Return the native identity of an already packed primary request."""
    if plan.wire is None:
        raise RequestHeld("request_encoding_unavailable")
    sanitized, _ = sanitize_primary_request(request)
    return _primary_payload_digest(
        sanitized, plan, provider=provider, bind_original=True
    )


def _serialize_primary_response(
    response: ProviderResponse,
) -> tuple[dict[str, object], int]:
    from .models import ProviderResponse as _ProviderResponse

    if not isinstance(response, _ProviderResponse) or not isinstance(
        response.text, str
    ):
        raise ReviewInputError("provider response is not cacheable")
    text_bytes = utf8_size(response.text, label="provider response")
    usage_dict: dict[str, int | bool | None] | None = None
    if response.token_usage is not None:
        usage_dict = {
            "prompt_tokens": response.token_usage.prompt_tokens,
            "completion_tokens": response.token_usage.completion_tokens,
            "total_tokens": response.token_usage.total_tokens,
            "cached_prompt_tokens": response.token_usage.cached_prompt_tokens,
            "reasoning_tokens": response.token_usage.reasoning_tokens,
            "reasoning_in_completion": response.token_usage.reasoning_in_completion,
        }
    return (
        {
            "text": response.text,
            "provider": response.provider,
            "model": response.model,
            "revision": response.revision,
            "observed_model": response.observed_model,
            "observed_upstream": response.observed_upstream,
            "revision_source": response.revision_source,
            "finish_reason": response.finish_reason,
            "token_usage": usage_dict,
        },
        text_bytes,
    )


def _validate_cached_primary_response(
    payload: object,
    *,
    expected_provider: str,
    request: ProviderRequest,
) -> ProviderResponse:
    from .models import (
        ProviderResponse as _ProviderResponse,
    )
    from .models import (
        ProviderTokenUsage as _ProviderTokenUsage,
    )

    if not isinstance(payload, dict):
        raise ReviewInputError("cached provider response is invalid")
    if payload.get("provider") != expected_provider:
        raise ReviewInputError("cached provider response identity mismatch")
    text = payload.get("text")
    if not isinstance(text, str):
        raise ReviewInputError("cached provider response text is invalid")
    if utf8_size(text, label="provider response") > request.max_response_bytes:
        raise ReviewInputError("cached provider response exceeds ceiling")
    raw_usage = payload.get("token_usage")
    token_usage: _ProviderTokenUsage | None = None
    if raw_usage is not None:
        if not isinstance(raw_usage, dict):
            raise ReviewInputError("cached provider token usage is invalid")
        token_usage = _ProviderTokenUsage(
            prompt_tokens=raw_usage.get("prompt_tokens"),
            completion_tokens=raw_usage.get("completion_tokens"),
            total_tokens=raw_usage.get("total_tokens"),
            cached_prompt_tokens=raw_usage.get("cached_prompt_tokens"),
            reasoning_tokens=raw_usage.get("reasoning_tokens"),
            reasoning_in_completion=raw_usage.get("reasoning_in_completion"),
        )
    return _ProviderResponse(
        text=text,
        provider=expected_provider,
        model=payload.get("model"),
        limits=request.limits,
        revision=payload.get("revision"),
        observed_model=payload.get("observed_model"),
        observed_upstream=payload.get("observed_upstream"),
        revision_source=payload.get("revision_source"),
        finish_reason=payload.get("finish_reason"),
        token_usage=token_usage,
    )


def _serialize_decision_response(
    response: ReviewDecisionResponse,
    *,
    request: ReviewDecisionRequest,
) -> tuple[dict[str, object], int]:
    from .review_decision_contract import ReviewDecisionResponse as _DecisionResponse

    if not isinstance(response, _DecisionResponse):
        raise ReviewInputError("decision response is not cacheable")
    response.validate(request)
    payload: dict[str, object] = {
        "request_sha256": response.request_sha256,
        "provider": response.provider,
        "requested_model": response.requested_model,
        "actual_model": response.actual_model,
        "actual_provider": response.actual_provider,
        "input_tokens": response.input_tokens,
        "output_tokens": response.output_tokens,
        "answers": [
            {
                "name": ans.name,
                "choice": ans.choice,
                "probabilities": [[label, prob] for label, prob in ans.probabilities]
                if ans.probabilities is not None
                else None,
                "confidence": ans.confidence,
            }
            for ans in response.answers
        ],
    }
    import json

    size = len(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    )
    return payload, size


def _validate_cached_decision_response(
    payload: object,
    *,
    request: ReviewDecisionRequest,
) -> ReviewDecisionResponse:
    from .review_decision_contract import (
        ReviewDecisionAnswer as _DecisionAnswer,
    )
    from .review_decision_contract import (
        ReviewDecisionResponse as _DecisionResponse,
    )

    if not isinstance(payload, dict):
        raise ReviewInputError("cached decision response is invalid")
    raw_answers = payload.get("answers")
    if not isinstance(raw_answers, list):
        raise ReviewInputError("cached decision answers are invalid")
    answers: list[_DecisionAnswer] = []
    for item in raw_answers:
        if not isinstance(item, dict):
            raise ReviewInputError("cached decision answer is invalid")
        raw_probs = item.get("probabilities")
        probs: tuple[tuple[str, float], ...] | None = None
        if raw_probs is not None:
            if not isinstance(raw_probs, list) or any(
                not isinstance(pair, (list, tuple)) or len(pair) != 2
                for pair in raw_probs
            ):
                raise ReviewInputError("cached decision probabilities are invalid")
            probs = tuple((str(label), float(prob)) for label, prob in raw_probs)
        answers.append(
            _DecisionAnswer(
                name=str(item.get("name", "")),
                choice=str(item.get("choice", "")),
                probabilities=probs,
                confidence=item.get("confidence"),
            )
        )
    response = _DecisionResponse(
        request_sha256=str(payload.get("request_sha256", "")),
        provider=str(payload.get("provider", "")),
        requested_model=str(payload.get("requested_model", "")),
        actual_model=str(payload.get("actual_model", "")),
        actual_provider=payload.get("actual_provider"),
        input_tokens=payload.get("input_tokens"),
        output_tokens=payload.get("output_tokens"),
        answers=tuple(answers),
    )
    response.validate(request)
    return response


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
    transport_retry: bool = False,
    adapted: AdaptedDispatch | None = None,
) -> ProviderResponse:
    """Meter a completed inline response or conservatively retain unknown usage."""
    complete = provider.complete
    _require_privacy_http_adapter(complete, owner=provider)
    if adapted is not None:
        run = privacy_run()
        if run is not None and run.combined_send_is_current is None:
            raise RequestHeld("sanitization_unavailable")
        if (
            legacy_callback
            or plan is None
            or plan.wire is None
            or not getattr(complete, "observes_provider_transport", False)
            or (adapted.grant.attempt > 1) != (structural_retry or transport_retry)
        ):
            raise RequestHeld("transport_route_denied")
        _require_adapted_primary_adapter(complete, owner=provider)
        require_wire = True
    window = tracker.input_window(request.max_prompt_bytes)
    try:
        sanitized, _ = sanitize_primary_request(request)
    except SanitizationUnavailableError:
        raise RequestHeld("sanitization_unavailable") from None
    plan = plan or _pack_primary_sanitized(
        provider,
        sanitized,
        window=window,
        require_wire=require_wire,
    )
    if require_wire and plan.wire is None:
        raise RequestHeld("request_encoding_unavailable")
    _require_current_privacy_proof(plan)
    route_ceiling = route_input_ceiling(provider, window)
    if plan.input_bytes > route_ceiling:
        raise RequestHeld("prompt_budget")
    if plan.source_bytes != utf8_size(sanitized.prompt, label="review prompt"):
        raise RequestHeld("request_admission_mismatch")

    provider_name = (
        plan.wire.provider
        if plan.wire is not None
        else (getattr(provider, "name", None) or type(provider).__name__)
    )
    model_name = (
        plan.wire.model
        if plan.wire is not None
        else (sanitized.model or getattr(provider, "model", None) or "")
    )
    endpoint = (
        plan.wire.endpoint
        if plan.wire is not None
        else (getattr(provider, "endpoint", "") or "")
    )
    payload_sha = _primary_payload_digest(
        sanitized, plan, provider=provider, bind_original=adapted is not None
    )
    channel_limits = ChannelLimits(
        channel="primary_llm",
        max_input_bytes=max(1, route_ceiling),
        max_output_bytes=max(
            1, min(tracker.budget.max_output_bytes, sanitized.max_response_bytes)
        ),
        timeout_seconds=sanitized.timeout_seconds,
    )

    def _admit_and_send() -> ProviderResponse:
        # Host callbacks can reenter while the outer native send is still armed.
        if _attempt.get() is not None:
            raise RequestHeld("request_admission_mismatch")

        def remaining_for_claim() -> float:
            _require_current_privacy_proof(plan)
            return tracker.remaining_seconds()

        route_digest = (
            adapted._preflight(remaining_for_claim) if adapted is not None else None
        )
        encode_native = (
            adapted._bind_native_encoder(provider) if adapted is not None else None
        )
        if (
            adapted is not None
            and (run := _require_current_privacy_proof(plan)) is not None
        ):
            wire = plan.wire
            assert wire is not None
            # Sample the individual destination grant before taking native
            # locks. The final HTTP send still requires joint authorization.
            try:
                run.check_destination(wire.endpoint)
            except SanitizationUnavailableError:
                raise RequestHeld("sanitization_unavailable") from None
            adapted._require_local(remaining_for_claim)
        sender_token = None
        if adapted is not None:
            # Recovery must never release our claim while authorization or
            # dispatch can still resume. Keep this guard through settlement.
            sender_token = active_sender.enter_context(
                adapted.journal._dispatch_guard(grant=adapted.grant)
            )
        scoped = plan._privacy is not None
        with tracker.dispatch_lock:
            stage_limits = provider_stage_limits(provider)
            retry = structural_retry or transport_retry
            reason = tracker.admit_call(sanitized.prompt) or tracker.admit_stage(
                stage_limits, retry=retry
            )
            if reason is not None:
                raise RequestHeld(reason)
            if (
                max_total_input_bytes is not None
                and tracker.charged_input_bytes + plan.input_bytes
                > max_total_input_bytes
            ):
                raise RequestHeld("prompt_budget")
            if max_total_output_bytes is not None and (
                tracker.response_bytes
                + tracker.response_bytes_reserved
                + sanitized.max_response_bytes
                > max_total_output_bytes
            ):
                raise RequestHeld("output_budget")
            if tracker.remaining_seconds() <= 0:
                raise RequestHeld("deadline_exceeded")
            if adapted is not None:
                if (
                    tracker.response_bytes
                    + tracker.response_bytes_reserved
                    + sanitized.max_response_bytes
                    > tracker.budget.max_output_bytes
                ):
                    raise RequestHeld("output_budget")
                wire = plan.wire
                assert wire is not None
                assert route_digest is not None
                assert encode_native is not None
                with plan._use.reserve_for_journal():
                    adapted._claim(
                        wire,
                        route_digest=route_digest,
                        provider=provider,
                        native_request=sanitized,
                        encode_native=encode_native,
                        packet_digest=payload_sha,
                        response_bytes=sanitized.max_response_bytes,
                        stage=stage_limits.scope,
                        remaining_seconds=remaining_for_claim,
                        original_body_sha256=(
                            plan._privacy.original_sha256
                            if plan._privacy is not None
                            else None
                        ),
                    )
            tracker.record_packed_request(
                plan.source_bytes, plan.input_bytes if plan.wire is not None else None
            )
            tracker.charge_stage(stage_limits, retry=retry)
            if structural_retry:
                tracker.structural_retries += 1
            tracker.response_bytes_reserved += sanitized.max_response_bytes
            usage_route = new_usage_route(
                provider,
                model_name,
                retry="structural"
                if structural_retry
                else "transport"
                if transport_retry
                else "initial",
                stage=stage_limits.scope if adapted else None,
                local_capture=UsageCapture() if adapted is not None or scoped else None,
                before_send=(lambda: adapted.require_current(tracker.remaining_seconds))
                if adapted is not None
                else None,
            )
            if usage_route is not None:
                admit_provider_usage(usage_route)
        try:
            with observe_usage_route(usage_route):
                if adapted is not None:
                    adapted.require_current(tracker.remaining_seconds)
                completion = _dispatch_primary_completion(
                    provider,
                    sanitized,
                    plan,
                    tracker.remaining_seconds,
                    dispatch_fence=adapted.fence if adapted else None,
                    bound_complete=complete if adapted is not None else None,
                    plan_reserved=adapted is not None,
                    clock=tracker.monotonic,
                )
                if completion.refusal is not None:
                    if (
                        adapted is not None
                        and usage_route is None
                        or usage_route is not None
                        and usage_route.observation().state != "response_received"
                    ):
                        raise completion.refusal
                    # Preserve the withheld result's bounded counters without
                    # adding any response attribution to the usage record.
                    report_provider_usage(tokens=completion.response.token_usage)
        except (ProviderError, ReviewFormatError, ReviewInputError) as exc:
            observation = (
                usage_route.observation()
                if usage_route is not None
                and (adapted is not None or scoped and usage_route.observes_transport)
                else None
            )
            not_sent = observation is not None and observation.state == "not_dispatched"
            rejected_http = (
                plan.wire is not None
                and isinstance(exc, ProviderHTTPRejected)
                and (
                    adapted is None
                    or (
                        observation is not None
                        and observation.state == "response_received"
                        and _is_durable_http_rejection(provider, plan.wire, exc)
                    )
                )
            )
            if adapted is not None and observation is not None:
                # The usage observation can report headers before the body is
                # read. Only a definitive HTTP rejection can settle a sent
                # attempt in this exception path.
                if not_sent or rejected_http:
                    adapted.record(
                        observation,
                        output_bytes=0 if rejected_http else None,
                        _sender_token=sender_token,
                    )
            if isinstance(exc, RequestHeld):
                if not_sent:
                    with tracker.dispatch_lock:
                        tracker.response_bytes_reserved -= sanitized.max_response_bytes
                raise
            # Legacy embedded callbacks supply response text or a terminal typed
            # exception, not a durable wire receipt. Preserve that original local
            # correction/retry contract, never refund a chained transport error.
            callback_no_text = (
                legacy_callback and plan.wire is None and exc.__cause__ is None
            )
            if rejected_http or callback_no_text or not_sent:
                with tracker.dispatch_lock:
                    tracker.response_bytes_reserved -= sanitized.max_response_bytes
            if (
                adapted is not None
                and isinstance(exc, ProviderHTTPRejected)
                and not rejected_http
            ):
                raise ProviderError(str(exc)) from None
            raise
        text = getattr(completion.response, "text", None)
        if adapted is not None and usage_route is not None:
            actual_bytes = (
                utf8_size(text, label="provider response")
                if isinstance(text, str)
                else None
            )
            adapted.record(
                usage_route.observation(),
                output_bytes=actual_bytes,
                _sender_token=sender_token,
            )
        with tracker.dispatch_lock:
            tracker.response_bytes_reserved -= sanitized.max_response_bytes
            if isinstance(text, str):
                try:
                    tracker.record_response(text)
                except ReviewInputError:
                    # Preserve direct structural correction for invalid text, but
                    # do not turn a returned malformed string into a zero charge.
                    tracker.response_bytes += len(text.encode("utf-8", "surrogatepass"))
                    raise
        if completion.refusal is None and tracker.remaining_seconds() <= 0:
            raise RequestHeld("deadline_exceeded")
        return completion.release()

    with ExitStack() as active_sender:
        return DEFAULT_REQUEST_GATEWAY.execute(
            channel_limits=channel_limits,
            provider=str(provider_name),
            model=model_name,
            endpoint=str(endpoint),
            payload_sha256=payload_sha,
            input_bytes=plan.input_bytes,
            policy_version=PRIMARY_WIRE_ADMISSION_POLICY,
            admit_and_send=_admit_and_send,
            allow_cache=adapted is None
            and not legacy_callback
            and not structural_retry,
            validate_cached=lambda payload: _validate_cached_primary_response(
                payload, expected_provider=str(provider_name), request=sanitized
            ),
            serialize_for_cache=_serialize_primary_response,
        )


def _encode_decision_sanitized(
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


def encode_decision(
    provider: ReviewDecisionProvider, request: ReviewDecisionRequest
) -> EncodedRequest | None:
    _require_privacy_http_provider(provider, "evaluate")
    sanitized, _ = sanitize_decision_request(request)
    return _encode_decision_sanitized(provider, sanitized)


def _pack_decision_sanitized(
    provider: ReviewDecisionProvider,
    request: ReviewDecisionRequest,
    *,
    window: int,
    require_wire: bool = False,
    evidence_ids: tuple[str, ...] = (),
) -> PlannedRequest:
    _require_privacy_http_provider(provider, "evaluate")
    return pack(
        lambda: _encode_decision_sanitized(provider, request),
        source_bytes=utf8_size(request.state, label="decision state"),
        window=route_input_ceiling(provider, window),
        evidence_ids=evidence_ids,
        require_wire=require_wire,
    )


def pack_decision(
    provider: ReviewDecisionProvider,
    request: ReviewDecisionRequest,
    *,
    window: int,
    require_wire: bool = False,
    evidence_ids: tuple[str, ...] = (),
) -> PlannedRequest:
    try:
        sanitized, _ = sanitize_decision_request(request)
    except SanitizationUnavailableError:
        raise RequestHeld("sanitization_unavailable") from None
    return _pack_decision_sanitized(
        provider,
        sanitized,
        window=window,
        require_wire=require_wire,
        evidence_ids=evidence_ids,
    )


def _decision_payload_digest(
    request: ReviewDecisionRequest,
    plan: PlannedRequest,
    *,
    max_output_bytes: int,
    bind_original: bool = False,
) -> str:
    """Bind exact HTTP Decision wire bytes and response ceiling under a distinct domain."""
    import json

    identity: dict[str, object] = (
        {"wire_sha256": plan.wire.digest}
        if plan.wire is not None
        else {"request_sha256": request.digest()}
    )
    if bind_original and plan._privacy is not None:
        identity["original_wire_sha256"] = plan._privacy.original_sha256
    raw = json.dumps(
        {
            **identity,
            "provider": request.provider,
            "model": request.model,
            "request_sha256": request.digest(),
            "response_bytes": max_output_bytes,
            "decision_policy": "decision-v1",
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return sha256(raw).hexdigest()


def decision_intent_digest(
    provider: ReviewDecisionProvider,
    request: ReviewDecisionRequest,
    plan: PlannedRequest,
    *,
    max_output_bytes: int,
) -> str:
    """Return the native identity of an already packed HTTP Decision request."""
    _require_adapted_decision_adapter(
        getattr(provider, "evaluate", None), owner=provider
    )
    if plan.wire is None:
        raise RequestHeld("request_encoding_unavailable")
    if type(max_output_bytes) is not int or max_output_bytes < 1:
        raise RequestHeld("request_encoding_unavailable")
    sanitized, _ = sanitize_decision_request(request)
    return _decision_payload_digest(
        sanitized,
        plan,
        max_output_bytes=max_output_bytes,
        bind_original=True,
    )


def _screen_decision_response(
    response: ReviewDecisionResponse,
) -> ReviewDecisionResponse:
    if privacy_run() is not None:
        require_outbound_clean(
            {
                "provider": response.provider,
                "requested_model": response.requested_model,
                "actual_model": response.actual_model,
                "actual_provider": response.actual_provider,
                "answers": [
                    {"name": ans.name, "choice": ans.choice} for ans in response.answers
                ],
            },
            surface="decision_response_metadata",
        )
    return response


def dispatch_decision(
    provider: ReviewDecisionProvider,
    request: ReviewDecisionRequest,
    work: DecisionExecution,
    *,
    plan: PlannedRequest | None = None,
    require_wire: bool = False,
    allow_cache: bool = False,
    evidence_followup: bool = False,
    adapted: AdaptedDispatch | None = None,
) -> ReviewDecisionResponse:
    """Require one adapter debit by default. Only reuse-aware callers opt in."""
    from .decision_diagnostics import (
        DecisionAnswerError,
        DecisionReason,
        DecisionUnavailable,
    )
    from .outbound_privacy import OutboundPrivacyRefused

    evaluate = provider.evaluate
    if adapted is not None:
        _require_privacy_http_adapter(evaluate, owner=provider)
        run = privacy_run()
        if run is not None and run.combined_send_is_current is None:
            raise RequestHeld("sanitization_unavailable")
        if (
            plan is None
            or plan.wire is None
            or not getattr(evaluate, "observes_provider_transport", False)
        ):
            raise RequestHeld("transport_route_denied")
        _require_adapted_decision_adapter(evaluate, owner=provider)
        require_wire = True
        allow_cache = False

    window = work.remaining_input_bytes()
    try:
        if work.remaining_seconds() <= 0:
            raise RequestHeld("deadline_exceeded")
        if plan is not None:
            _require_privacy_http_provider(provider, "evaluate")
        try:
            sanitized, _ = sanitize_decision_request(request)
        except SanitizationUnavailableError:
            if adapted is not None:
                raise RequestHeld("sanitization_unavailable") from None
            raise DecisionUnavailable(
                DecisionReason.UNKNOWN, "decision sanitization unavailable"
            ) from None
        plan = plan or _pack_decision_sanitized(
            provider, sanitized, window=window, require_wire=require_wire
        )
        if require_wire and plan.wire is None:
            raise RequestHeld("request_encoding_unavailable")
        _require_current_privacy_proof(plan)
        route_ceiling = route_input_ceiling(provider, min(window, plan.window))
        if window <= 0 or plan.input_bytes > route_ceiling:
            raise RequestHeld("prompt_budget")
        if adapted is not None and plan.source_bytes != utf8_size(
            sanitized.state, label="decision state"
        ):
            raise RequestHeld("request_admission_mismatch")

        endpoint = (
            plan.wire.endpoint
            if plan.wire is not None
            else (getattr(provider, "endpoint", "") or "")
        )
        stage = "decision-followup" if evidence_followup else "decision"
        response_limit = work.remaining_response_bytes()
        if adapted is not None and response_limit <= 0:
            raise RequestHeld("output_budget")
        payload_sha = (
            _decision_payload_digest(
                sanitized,
                plan,
                max_output_bytes=response_limit,
                bind_original=True,
            )
            if adapted is not None
            else (plan.wire.digest if plan.wire is not None else sanitized.digest())
        )
        channel_limits = ChannelLimits(
            channel="decision_api",
            max_input_bytes=max(1, route_ceiling),
            max_output_bytes=max(1, work.settings.max_output_bytes),
            timeout_seconds=max(0.001, work.settings.timeout_ms / 1000.0),
        )

        def _admit_and_send() -> ReviewDecisionResponse:
            # A cache hit never enters here. Verify live adapter accounting
            # before the gateway can store the response, including for an
            # extension that has no wire encoder to enforce one admission.
            if adapted is not None and _attempt.get() is not None:
                raise RequestHeld("request_admission_mismatch")

            def remaining_for_claim() -> float:
                _require_current_privacy_proof(plan)
                return work.remaining_seconds()

            route_digest = (
                adapted._preflight(remaining_for_claim) if adapted is not None else None
            )
            encode_native = (
                adapted._bind_native_decision_encoder(provider)
                if adapted is not None
                else None
            )
            if (
                adapted is not None
                and (active_run := _require_current_privacy_proof(plan)) is not None
            ):
                wire = plan.wire
                assert wire is not None
                try:
                    active_run.check_destination(wire.endpoint)
                except SanitizationUnavailableError:
                    raise RequestHeld("sanitization_unavailable") from None
                adapted._require_local(remaining_for_claim)

            sender_token = None
            if adapted is not None:
                sender_token = active_sender.enter_context(
                    adapted.journal._dispatch_guard(grant=adapted.grant)
                )

            before = work.calls
            before_output_bytes = work.output_bytes
            before_output_reserved = work.output_reserved
            before_tracker_reserved = work.tracker.response_bytes_reserved
            scoped = plan._privacy is not None
            usage_route = new_usage_route(
                provider,
                sanitized.model,
                stage=stage,
                decision=True,
                local_capture=UsageCapture() if adapted is not None or scoped else None,
                before_send=(lambda: adapted.require_current(work.remaining_seconds))
                if adapted is not None
                else None,
            )

            if adapted is not None:
                with work.tracker.dispatch_lock:
                    if work.remaining_seconds() <= 0:
                        raise RequestHeld("deadline_exceeded")
                    live_response_limit = work.remaining_response_bytes()
                    if live_response_limit <= 0:
                        raise RequestHeld("output_budget")
                    wire = plan.wire
                    assert wire is not None
                    assert route_digest is not None
                    assert encode_native is not None
                    with plan._use.reserve_for_journal():
                        adapted._claim_decision(
                            wire,
                            route_digest=route_digest,
                            provider=provider,
                            native_request=sanitized,
                            encode_native=encode_native,
                            packet_digest=payload_sha,
                            response_bytes=live_response_limit,
                            stage=stage,
                            remaining_seconds=remaining_for_claim,
                            original_body_sha256=(
                                plan._privacy.original_sha256
                                if plan._privacy is not None
                                else None
                            ),
                        )
                    if usage_route is not None:
                        admit_provider_usage(usage_route)

            try:
                with observe_usage_route(usage_route):
                    if adapted is not None:
                        adapted.require_current(work.remaining_seconds)
                    result = _dispatch(
                        plan,
                        work.remaining_seconds,
                        lambda _: evaluate(sanitized, work),
                        adapter=evaluate,
                        dispatch_fence=adapted.fence if adapted is not None else None,
                        plan_reserved=adapted is not None,
                        clock=getattr(work, "monotonic", None),
                    )
                    from .review_decision_contract import ReviewDecisionResponse

                    if isinstance(result, ReviewDecisionResponse):
                        _screen_decision_response(result)
                        report_provider_usage(
                            model=result.actual_model
                            if result.actual_model != "unreported"
                            else None,
                            provider=result.actual_provider,
                            tokens=normalize_usage(
                                prompt=result.input_tokens,
                                output=result.output_tokens,
                                reasoning_in_completion=True,
                            ),
                        )
            except (
                RequestHeld,
                OutboundPrivacyRefused,
                ReviewInputError,
                DecisionUnavailable,
                DecisionAnswerError,
                ProviderError,
            ):
                if adapted is not None and usage_route is not None:
                    observation = usage_route.observation()
                    if observation.state == "not_dispatched":
                        adapted.record(
                            observation,
                            output_bytes=None,
                            _sender_token=sender_token,
                        )
                        with work.tracker.dispatch_lock:
                            delta_reserved = (
                                work.output_reserved - before_output_reserved
                            )
                            if delta_reserved > 0:
                                work.output_reserved = before_output_reserved
                                work.tracker.response_bytes_reserved = (
                                    before_tracker_reserved
                                )
                    elif (
                        observation.state == "response_received"
                        and work.output_bytes > before_output_bytes
                    ):
                        adapted.record(
                            observation,
                            output_bytes=work.output_bytes - before_output_bytes,
                            _sender_token=sender_token,
                        )
                raise

            if work.calls != before + 1:
                raise ReviewInputError(
                    "decision adapter did not use one admitted dispatch"
                )
            result.validate(sanitized)
            if adapted is not None and usage_route is not None:
                actual_bytes = max(0, work.output_bytes - before_output_bytes)
                adapted.record(
                    usage_route.observation(),
                    output_bytes=actual_bytes,
                    _sender_token=sender_token,
                )
            return result

        with ExitStack() as active_sender:
            response = DEFAULT_REQUEST_GATEWAY.execute(
                channel_limits=channel_limits,
                provider=sanitized.provider,
                model=sanitized.model,
                endpoint=str(endpoint),
                payload_sha256=payload_sha,
                input_bytes=plan.input_bytes,
                policy_version=PACKING_POLICY,
                admit_and_send=_admit_and_send,
                allow_cache=allow_cache and adapted is None,
                validate_cached=lambda payload: _validate_cached_decision_response(
                    payload, request=sanitized
                ),
                serialize_for_cache=lambda resp: _serialize_decision_response(
                    resp, request=sanitized
                ),
            )
        if sanitized != request:
            return replace(response, request_sha256=request.digest())
        return response
    except RequestHeld as exc:
        if adapted is not None:
            raise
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
    allow_cache: bool = False,
) -> str:
    """Meter verification by default; opt-in hits spend no provider bytes.

    A hit must still fit the current response reservation. Durable receipts
    requiring one provider call per verification must never opt in.
    """
    _require_privacy_http_adapter(provider.complete, owner=provider)
    window = work.tracker.input_window()
    try:
        sanitized, _ = sanitize_primary_request(request, surface="evidence_followup")
    except SanitizationUnavailableError:
        raise RequestHeld("sanitization_unavailable") from None
    plan = plan or _pack_primary_sanitized(provider, sanitized, window=window)
    payload = (
        plan.wire.body.decode("utf-8") if plan.wire is not None else sanitized.prompt
    )
    provider_name = (
        plan.wire.provider
        if plan.wire is not None
        else (getattr(provider, "name", None) or type(provider).__name__)
    )
    model_name = (
        plan.wire.model
        if plan.wire is not None
        else (sanitized.model or getattr(provider, "model", None) or "")
    )
    endpoint = (
        plan.wire.endpoint
        if plan.wire is not None
        else (getattr(provider, "endpoint", "") or "")
    )
    payload_sha = _primary_payload_digest(sanitized, plan, provider=provider)
    # Use the same remaining reservation as DecisionExecution._reserve, not
    # the configured ceiling before earlier calls consumed part of it.
    max_output = min(work.remaining_response_bytes(), sanitized.max_response_bytes)
    channel_limits = ChannelLimits(
        channel="decision_verify_llm",
        max_input_bytes=max(1, route_input_ceiling(provider, window)),
        max_output_bytes=max(1, max_output),
        timeout_seconds=sanitized.timeout_seconds
        or max(0.001, work.settings.timeout_ms / 1000.0),
    )

    def _validate_cached_text(cached_payload: object) -> str:
        if not isinstance(cached_payload, str):
            raise ReviewInputError("cached verification response is invalid")
        size = utf8_size(cached_payload, label="provider response")
        # A sibling call may have reserved or settled output during lookup.
        # Recheck against the live allowance under the same lock as _reserve.
        with work.tracker.dispatch_lock:
            available = min(max_output, work.remaining_response_bytes())
            if available <= 0 or size > available:
                raise ReviewInputError("cached verification response exceeds ceiling")
            return cached_payload

    def _serialize_text(text: str) -> tuple[str, int]:
        if not isinstance(text, str):
            raise ReviewInputError("verification response is not cacheable")
        return text, utf8_size(text, label="provider response")

    def _admit_and_send() -> str:
        route = new_usage_route(provider, model_name, stage="verification")
        with observe_usage_route(route):
            return work.execute_primary(
                payload,
                lambda timeout, maximum: (
                    _complete_primary_sanitized(
                        provider,
                        replace(
                            sanitized,
                            timeout_seconds=timeout,
                            max_response_bytes=min(
                                sanitized.max_response_bytes, maximum
                            ),
                        ),
                        plan,
                        work.remaining_seconds,
                    ).text
                ),
                stage_limits=provider_stage_limits(provider).for_stage(
                    "evidence-verification"
                ),
            )

    text = DEFAULT_REQUEST_GATEWAY.execute(
        channel_limits=channel_limits,
        provider=str(provider_name),
        model=model_name,
        endpoint=str(endpoint),
        payload_sha256=payload_sha,
        input_bytes=plan.input_bytes,
        policy_version=PRIMARY_WIRE_ADMISSION_POLICY,
        admit_and_send=_admit_and_send,
        # An exhausted reservation must go through the ordinary admission
        # check, even when a zero-byte response is present in the cache.
        allow_cache=allow_cache and max_output > 0,
        validate_cached=_validate_cached_text,
        serialize_for_cache=_serialize_text,
    )
    work.tracker.record_review_output(provider)
    return text
