"""Single-entry request execution and bounded caching gateway across provider channels."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from threading import Lock
from time import monotonic
from typing import Any, Literal, Protocol, TypeVar, runtime_checkable
from urllib.parse import urlsplit

from .errors import ReviewInputError
from .outbound_privacy import privacy_run

RequestChannel = Literal["primary_llm", "decision_api", "decision_verify_llm"]
VALID_REQUEST_CHANNELS: frozenset[str] = frozenset(
    {"primary_llm", "decision_api", "decision_verify_llm"}
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
T = TypeVar("T")


def _sanitize_endpoint(endpoint: str) -> str:
    """Strip URL userinfo, query strings, and fragments so secrets never enter cache keys."""
    if not isinstance(endpoint, str):
        raise ReviewInputError("request gateway endpoint must be a string")
    trimmed = endpoint.strip().split("?", 1)[0].split("#", 1)[0]
    has_scheme = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", trimmed) is not None
    prefix = "//" if trimmed.startswith("//") else ""
    # Local adapters may supply [//]host[:port]/route or an opaque name.
    # For an authority with userinfo, require a valid host/port boundary;
    # a slash within userinfo must be percent-encoded. Never echo parse errors.
    if not has_scheme and "@" not in trimmed:
        return trimmed
    try:
        parts = urlsplit(trimmed if has_scheme else "//" + trimmed.removeprefix(prefix))
        port = parts.port
    except ValueError:
        raise ReviewInputError("invalid request gateway endpoint authority") from None
    if not has_scheme:
        return prefix + parts.netloc.rsplit("@", 1)[-1] + parts.path
    host = parts.hostname or ""
    if port is not None:
        host = f"{host}:{port}"
    return f"{parts.scheme}://{host}{parts.path}"


@dataclass(frozen=True)
class ChannelLimits:
    """Per-channel execution bounds enforced before cache lookup and dispatch."""

    channel: RequestChannel
    max_input_bytes: int
    max_output_bytes: int | None = None
    timeout_seconds: float | None = None

    def __post_init__(self) -> None:
        if self.channel not in VALID_REQUEST_CHANNELS:
            raise ReviewInputError(f"invalid request channel: {self.channel!r}")
        if type(self.max_input_bytes) is not int or self.max_input_bytes < 1:
            raise ReviewInputError("channel max_input_bytes must be a positive integer")
        if self.max_output_bytes is not None and (
            type(self.max_output_bytes) is not int or self.max_output_bytes < 1
        ):
            raise ReviewInputError(
                "channel max_output_bytes must be a positive integer"
            )
        if self.timeout_seconds is not None and (
            not isinstance(self.timeout_seconds, (int, float))
            or isinstance(self.timeout_seconds, bool)
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
        ):
            raise ReviewInputError("channel timeout_seconds must be a positive number")


@dataclass(frozen=True)
class RequestCacheKey:
    """Deterministic content-addressed key excluding credentials and raw secrets."""

    channel: RequestChannel
    provider: str
    model: str
    endpoint: str
    payload_sha256: str
    policy_version: str
    digest: str

    def __post_init__(self) -> None:
        if self.channel not in VALID_REQUEST_CHANNELS:
            raise ReviewInputError(f"invalid cache key channel: {self.channel!r}")
        if not _HEX64_RE.fullmatch(self.payload_sha256):
            raise ReviewInputError("cache key payload_sha256 must be 64 lowercase hex")
        if not _HEX64_RE.fullmatch(self.digest):
            raise ReviewInputError("cache key digest must be 64 lowercase hex")


def build_request_cache_key(
    channel: RequestChannel,
    *,
    provider: str,
    model: str | None,
    endpoint: str,
    payload_sha256: str,
    policy_version: str,
) -> RequestCacheKey:
    """Build a deterministic SHA-256 cache key without secrets or credentials."""
    if channel not in VALID_REQUEST_CHANNELS:
        raise ReviewInputError(f"invalid request channel: {channel!r}")
    if not isinstance(provider, str) or not provider.strip():
        raise ReviewInputError("cache key provider must be a non-empty string")
    if model is not None and not isinstance(model, str):
        raise ReviewInputError("cache key model must be a string or None")
    if not isinstance(policy_version, str) or not policy_version.strip():
        raise ReviewInputError("cache key policy_version must be a non-empty string")
    if not isinstance(payload_sha256, str) or not _HEX64_RE.fullmatch(payload_sha256):
        raise ReviewInputError("cache key payload_sha256 must be 64 lowercase hex")

    clean_endpoint = _sanitize_endpoint(endpoint)
    clean_model = model or ""
    canonical_doc = json.dumps(
        {
            "channel": channel,
            "provider": provider,
            "model": clean_model,
            "endpoint": clean_endpoint,
            "payload_sha256": payload_sha256,
            "policy_version": policy_version,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    digest = hashlib.sha256(canonical_doc).hexdigest()
    return RequestCacheKey(
        channel=channel,
        provider=provider,
        model=clean_model,
        endpoint=clean_endpoint,
        payload_sha256=payload_sha256,
        policy_version=policy_version,
        digest=digest,
    )


@dataclass(frozen=True)
class RequestCacheEntry:
    """Validated cached provider response bounded by byte size and channel."""

    key_digest: str
    channel: RequestChannel
    payload: Any
    response_bytes: int
    created_monotonic: float

    def __post_init__(self) -> None:
        if not isinstance(self.key_digest, str) or not _HEX64_RE.fullmatch(
            self.key_digest
        ):
            raise ReviewInputError("cache entry key_digest must be 64 lowercase hex")
        if self.channel not in VALID_REQUEST_CHANNELS:
            raise ReviewInputError(f"invalid cache entry channel: {self.channel!r}")
        if type(self.response_bytes) is not int or self.response_bytes < 0:
            raise ReviewInputError(
                "cache entry response_bytes must be non-negative int"
            )
        if (
            not isinstance(self.created_monotonic, (int, float))
            or isinstance(self.created_monotonic, bool)
            or not math.isfinite(self.created_monotonic)
        ):
            raise ReviewInputError("cache entry created_monotonic must be finite")


@runtime_checkable
class RequestCacheStore(Protocol):
    """Protocol for scoped request-response cache backends."""

    def get(self, key_digest: str) -> RequestCacheEntry | None: ...

    def put(self, entry: RequestCacheEntry) -> None: ...


class NullRequestCache:
    """No-op cache store used when no scoped cache is active."""

    def get(self, key_digest: str) -> RequestCacheEntry | None:
        del key_digest
        return None

    def put(self, entry: RequestCacheEntry) -> None:
        del entry


class BoundedInMemoryRequestCache:
    """Thread-safe LRU in-memory request cache with strict entry and byte bounds."""

    def __init__(
        self,
        *,
        max_entries: int = 128,
        max_total_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        if type(max_entries) is not int or max_entries < 1:
            raise ReviewInputError("max_entries must be a positive integer")
        if type(max_total_bytes) is not int or max_total_bytes < 1:
            raise ReviewInputError("max_total_bytes must be a positive integer")
        self._max_entries = max_entries
        self._max_total_bytes = max_total_bytes
        self._lock = Lock()
        self._entries: OrderedDict[str, RequestCacheEntry] = OrderedDict()
        self._total_bytes = 0
        self._hits = 0
        self._misses = 0

    def get(self, key_digest: str) -> RequestCacheEntry | None:
        if not isinstance(key_digest, str) or not _HEX64_RE.fullmatch(key_digest):
            with self._lock:
                self._misses += 1
            return None
        with self._lock:
            entry = self._entries.get(key_digest)
            if entry is None:
                self._misses += 1
                return None
            if (
                not isinstance(entry, RequestCacheEntry)
                or entry.key_digest != key_digest
                or entry.response_bytes < 0
                or entry.response_bytes > self._max_total_bytes
            ):
                # Fail closed on corrupted/oversized entry and remove it.
                removed = self._entries.pop(key_digest, None)
                if removed is not None and removed.response_bytes >= 0:
                    self._total_bytes = max(
                        0, self._total_bytes - removed.response_bytes
                    )
                self._misses += 1
                return None
            self._entries.move_to_end(key_digest)
            self._hits += 1
            return entry

    def put(self, entry: RequestCacheEntry) -> None:
        if not isinstance(entry, RequestCacheEntry):
            raise ReviewInputError("cache store requires RequestCacheEntry")
        if (
            entry.response_bytes < 0
            or entry.response_bytes > self._max_total_bytes
            or not _HEX64_RE.fullmatch(entry.key_digest)
            or entry.channel not in VALID_REQUEST_CHANNELS
        ):
            # Fail closed: do not store invalid or oversized entries.
            return
        with self._lock:
            existing = self._entries.pop(entry.key_digest, None)
            if existing is not None:
                self._total_bytes = max(0, self._total_bytes - existing.response_bytes)
            while self._entries and (
                len(self._entries) >= self._max_entries
                or self._total_bytes + entry.response_bytes > self._max_total_bytes
            ):
                _, evicted = self._entries.popitem(last=False)
                self._total_bytes = max(0, self._total_bytes - evicted.response_bytes)
            if (
                len(self._entries) < self._max_entries
                and self._total_bytes + entry.response_bytes <= self._max_total_bytes
            ):
                self._entries[entry.key_digest] = entry
                self._total_bytes += entry.response_bytes

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "hits": self._hits,
                "misses": self._misses,
                "entries": len(self._entries),
                "bytes": self._total_bytes,
            }


_NULL_CACHE = NullRequestCache()
_active_cache: ContextVar[RequestCacheStore] = ContextVar(
    "review_sensei_active_request_cache", default=_NULL_CACHE
)


def active_request_cache() -> RequestCacheStore:
    """Return the active scoped RequestCacheStore (defaults to NullRequestCache)."""
    return _active_cache.get()


@contextmanager
def with_request_cache(
    store: RequestCacheStore | None,
) -> Iterator[RequestCacheStore]:
    """Scope a RequestCacheStore to the current execution context."""
    resolved: RequestCacheStore = _NULL_CACHE if store is None else store
    token = _active_cache.set(resolved)
    try:
        yield resolved
    finally:
        _active_cache.reset(token)


class RequestExecutionGateway:
    """Single execution entry point enforcing ChannelLimits and scoped caching."""

    def __init__(self, cache_store: RequestCacheStore | None = None) -> None:
        self._cache_store = cache_store

    def execute(
        self,
        *,
        channel_limits: ChannelLimits,
        provider: str,
        model: str | None,
        endpoint: str,
        payload_sha256: str,
        input_bytes: int,
        policy_version: str,
        admit_and_send: Callable[[], T],
        allow_cache: bool = True,
        validate_cached: Callable[[Any], T] | None = None,
        serialize_for_cache: Callable[[T], tuple[Any, int]] | None = None,
    ) -> T:
        """Validate channel limits, check scoped cache, or invoke admit_and_send."""
        from .request_packing import RequestHeld

        if not isinstance(channel_limits, ChannelLimits):
            raise ReviewInputError("channel_limits must be a ChannelLimits instance")
        if type(input_bytes) is not int or input_bytes < 0:
            raise ReviewInputError("input_bytes must be a non-negative integer")
        if input_bytes > channel_limits.max_input_bytes:
            raise RequestHeld("prompt_budget")
        if (
            channel_limits.max_output_bytes is not None
            and channel_limits.max_output_bytes <= 0
        ):
            raise RequestHeld("output_budget")
        if (
            channel_limits.timeout_seconds is not None
            and channel_limits.timeout_seconds <= 0
        ):
            raise RequestHeld("deadline_exceeded")

        cache_key = build_request_cache_key(
            channel_limits.channel,
            provider=provider,
            model=model,
            endpoint=endpoint,
            payload_sha256=payload_sha256,
            policy_version=policy_version,
        )
        store = (
            self._cache_store
            if self._cache_store is not None
            else active_request_cache()
        )
        # A callback name/model alone cannot identify its destination.
        # Do not share responses when the sanitized route is absent.
        cache_enabled = (
            allow_cache
            and privacy_run() is None
            and bool(cache_key.endpoint.strip())
            and not isinstance(store, NullRequestCache)
        )

        if cache_enabled:
            try:
                entry = store.get(cache_key.digest)
            except Exception:
                entry = None
            if (
                isinstance(entry, RequestCacheEntry)
                and entry.key_digest == cache_key.digest
                and entry.channel == channel_limits.channel
                and (
                    channel_limits.max_output_bytes is None
                    or entry.response_bytes <= channel_limits.max_output_bytes
                )
            ):
                if validate_cached is not None:
                    try:
                        validated = validate_cached(entry.payload)
                    except Exception:
                        validated = None
                    if validated is not None:
                        return validated

        result = admit_and_send()

        if cache_enabled and serialize_for_cache is not None:
            try:
                serialized, response_bytes = serialize_for_cache(result)
            except Exception:
                return result
            if (
                type(response_bytes) is int
                and response_bytes >= 0
                and (
                    channel_limits.max_output_bytes is None
                    or response_bytes <= channel_limits.max_output_bytes
                )
            ):
                try:
                    store.put(
                        RequestCacheEntry(
                            key_digest=cache_key.digest,
                            channel=channel_limits.channel,
                            payload=serialized,
                            response_bytes=response_bytes,
                            created_monotonic=monotonic(),
                        )
                    )
                except Exception:
                    pass
        return result


DEFAULT_REQUEST_GATEWAY = RequestExecutionGateway()
