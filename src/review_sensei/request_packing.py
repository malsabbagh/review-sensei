"""Pure provider wire encoding shared by review and Decision adapters."""

from __future__ import annotations

from _thread import LockType
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from threading import Lock
from typing import TYPE_CHECKING, TypeVar

from .errors import ProviderError, ReviewInputError

if TYPE_CHECKING:
    from .models import ProviderRequest, ProviderResponse
    from .providers.base import ReviewProvider


PRIMARY_WIRE_ADMISSION_POLICY = "primary-wire-admission-v1"


@dataclass(frozen=True)
class EncodedRequest:
    """Exact POST target and bytes, without headers, credentials or transport I/O."""

    provider: str
    model: str | None
    endpoint: str = field(repr=False)
    body: bytes = field(repr=False)
    output_tokens: int | None = None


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
    try:
        encoded = getattr(provider, "encode_request")(request)
    except (ProviderError, ReviewInputError, ValueError, TypeError):
        return False, None
    if not isinstance(encoded, EncodedRequest) or type(encoded.body) is not bytes:
        return False, None
    return len(encoded.body) <= min(window, request.max_prompt_bytes), encoded


@dataclass
class _PrimaryDispatch:
    wire: EncodedRequest
    consumed: bool = False
    lock: LockType = field(default_factory=Lock)


_primary_attempt: ContextVar[_PrimaryDispatch | None] = ContextVar(
    "review_sensei_primary_wire", default=None
)


def primary_transport_body(actual: EncodedRequest) -> bytes:
    """Deliver the one preflighted byte string at a concrete adapter boundary."""
    dispatch = _primary_attempt.get()
    if dispatch is None:
        return actual.body
    with dispatch.lock:
        if dispatch.consumed or dispatch.wire != actual:
            raise ProviderError("primary request does not match its wire admission")
        dispatch.consumed = True
        return dispatch.wire.body


def complete_primary(
    provider: ReviewProvider,
    request: ProviderRequest,
    admitted: EncodedRequest | None,
) -> ProviderResponse:
    if admitted is None:
        return provider.complete(request)
    if _primary_attempt.get() is not None:
        raise ProviderError("primary request admission already active")
    dispatch = _PrimaryDispatch(admitted)
    token = _primary_attempt.set(dispatch)
    try:
        result = provider.complete(request)
        if not dispatch.consumed:
            raise ProviderError("primary adapter did not consume its wire admission")
        return result
    finally:
        _primary_attempt.reset(token)
