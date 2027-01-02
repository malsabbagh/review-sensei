from __future__ import annotations

import errno
import http.client
import io
import math
import re
import socket
import ssl
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import Future
from contextlib import contextmanager
from contextvars import Context, ContextVar
from functools import partial
from threading import TIMEOUT_MAX, BoundedSemaphore, Thread
from time import monotonic
from typing import Any
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPHandler, HTTPSHandler, Request

from .._cancellation import defer_interrupt
from ..errors import ProviderError
from ..execution_ledger import mark_native_provider_http

_TRANSIENT_NETWORK_ERRNOS = frozenset(
    {
        errno.ECONNREFUSED,
        errno.ECONNRESET,
        errno.ETIMEDOUT,
        errno.EHOSTUNREACH,
        errno.ENETUNREACH,
    }
)
# Bound configured values before a request deadline can hide an unrepresentable
# transport setting. This is the platform duration range, not a product ceiling.
MAX_TRANSPORT_TIMEOUT_SECONDS = TIMEOUT_MAX
MAX_RETRY_AFTER_SECONDS = 60.0
_DECIMAL_RETRY_AFTER = re.compile(r"^[0-9]+(\.[0-9]+)?$")


def bounded_transport_timeout(
    configured: float, requested: float | None, *, label: str
) -> float:
    """Validate mutable transport configuration before applying a request cap."""
    if (
        isinstance(configured, bool)
        or not isinstance(configured, (int, float))
        or configured > MAX_TRANSPORT_TIMEOUT_SECONDS
        or not math.isfinite(configured)
        or configured <= 0
    ):
        raise ProviderError(
            f"{label} timeout_seconds must be a finite positive number within the platform transport range"
        )
    return min(configured, requested) if requested is not None else configured


def urllib_error_is_transient(exc: URLError) -> bool:
    """Return whether ``exc`` represents a retryable transport failure.

    DNS lookups that may succeed on retry (``EAI_AGAIN``) and connection-class
    failures are treated as transient; permanent resolver or URL configuration
    errors are not.
    """

    reason = exc.reason
    if isinstance(reason, (TimeoutError, ConnectionError)):
        return True
    if isinstance(reason, socket.gaierror):
        return reason.errno == socket.EAI_AGAIN
    if isinstance(reason, OSError) and getattr(reason, "errno", None) in (
        _TRANSIENT_NETWORK_ERRNOS
    ):
        return True
    return False


def parse_retry_after_seconds(error: Any) -> float | None:
    """Return a bounded Retry-After delay from a transport error.

    Only integer or decimal second hints are honored. HTTP-date values are
    ignored so retry timing stays deterministic and clock-independent.
    """

    headers = getattr(error, "headers", None)
    if headers is None or not hasattr(headers, "get"):
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    text = str(raw).strip()
    if not _DECIMAL_RETRY_AFTER.fullmatch(text):
        return None
    value = float(text)
    if value <= 0:
        return None
    return min(value, MAX_RETRY_AFTER_SECONDS)


def read_bounded_body(response: Any, maximum: int, *, label: str) -> bytearray:
    """Read up to *maximum* bytes from *response*, failing closed on excess."""

    body = bytearray()
    while True:
        remaining = maximum - len(body)
        # Probe one extra byte so an exact-limit body is accepted and any
        # overflow, including a 1-byte overage, fails closed before the extra
        # byte is kept.  Check the chunk against *remaining* before extending
        # because some injected responses ignore the requested size.
        requested = remaining + 1
        try:
            chunk = response.read(requested)
        except TypeError as exc:
            raise ProviderError(f"{label} body could not be read") from exc
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise ProviderError(f"{label} body is invalid")
        if len(chunk) > remaining:
            raise ProviderError(f"{label} exceeded the configured size limit")
        body.extend(chunk)
    return body


# Bound framing separately from the decoded response, as in the hosted Chat reader.
_CHUNK_FRAMING_BYTES = 64 * 1024
_TRAILER_BYTES = 16 * 1024
_HTTP_TOKEN = rb"[!#$%&'*+.^_`|~0-9A-Za-z-]++"
_QUOTED_CHUNK_VALUE = (
    rb'"(?:[\t !#-\x5b\x5d-\x7e\x80-\xff]|\\[\t \x21-\x7e\x80-\xff])*+"'
)
_CHUNK_HEADER = re.compile(
    rb"([0-9a-fA-F]++)"
    rb"(?:[ \t]*+;[ \t]*+"
    + _HTTP_TOKEN
    + rb"(?:[ \t]*+=[ \t]*+(?:"
    + _HTTP_TOKEN
    + rb"|"
    + _QUOTED_CHUNK_VALUE
    + rb"))?)*+\r\n"
)
_FIELD_LINE = re.compile(_HTTP_TOKEN + rb":[\t \x21-\x7e\x80-\xff]*\r\n")
_FRAMING_TRAILERS = frozenset(
    {
        b"content-encoding",
        b"content-length",
        b"content-range",
        b"content-type",
        b"transfer-encoding",
    }
)


def _read_chunked_body(
    response: http.client.HTTPResponse, maximum: int, *, label: str
) -> bytearray:
    """Read exact chunk frames from the existing deadline-aware stream."""
    stream = response.fp
    if stream is None:
        raise ProviderError(f"{label} HTTP response was truncated")
    body = bytearray()
    remaining = _CHUNK_FRAMING_BYTES
    while True:
        header = stream.readline(remaining)
        if not header.endswith(b"\r\n"):
            raise ProviderError(
                f"{label} HTTP response was truncated"
            ) from http.client.IncompleteRead(b"")
        match = _CHUNK_HEADER.fullmatch(header)
        if match is None:
            raise ProviderError(f"{label} response has an invalid HTTP chunk header")
        remaining -= len(header)
        size = int(match[1], 16)
        if size == 0:
            break
        if size > maximum - len(body):
            raise ProviderError(f"{label} response exceeded the configured size limit")
        if remaining < 2:
            raise ProviderError(
                f"{label} response exceeded the HTTP chunk framing limit"
            )
        chunk = stream.read(size)
        if len(chunk) != size:
            raise ProviderError(
                f"{label} HTTP response was truncated"
            ) from http.client.IncompleteRead(b"")
        if stream.read(2) != b"\r\n":
            raise ProviderError(f"{label} response has an invalid HTTP chunk delimiter")
        remaining -= 2
        body.extend(chunk)

    remaining = _TRAILER_BYTES
    while True:
        line = stream.readline(remaining)
        if line == b"\r\n":
            return body
        if not line.endswith(b"\r\n"):
            raise ProviderError(f"{label} HTTP response was truncated")
        if (
            not _FIELD_LINE.fullmatch(line)
            or line.partition(b":")[0].lower() in _FRAMING_TRAILERS
        ):
            raise ProviderError(f"{label} response has an invalid HTTP trailer")
        remaining -= len(line)


def read_bounded_http_body(response: Any, maximum: int, *, label: str) -> bytearray:
    """Check fixed-length and chunked framing before accepting a bounded response."""
    if not isinstance(response, http.client.HTTPResponse):
        return read_bounded_body(response, maximum, label=f"{label} response")

    if response.headers.defects:
        raise ProviderError(f"{label} response has malformed HTTP headers")
    lengths = response.headers.get_all("Content-Length", [])
    transfers = response.headers.get_all("Transfer-Encoding", [])
    if len(lengths) > 1 or len(transfers) > 1 or (lengths and transfers):
        raise ProviderError(f"{label} response has ambiguous HTTP framing")
    if transfers:
        if response.version != 11 or transfers[0].strip(" \t").lower() != "chunked":
            raise ProviderError(
                f"{label} response has an unsupported HTTP Transfer-Encoding"
            )
        return _read_chunked_body(response, maximum, label=label)

    length = None
    if lengths:
        declared = lengths[0].strip(" \t")
        if not declared.isascii() or not declared.isdecimal():
            raise ProviderError(f"{label} response has an invalid HTTP Content-Length")
        length = declared.lstrip("0") or "0"
        ceiling = str(maximum)
        # Bound the declaration without converting arbitrary header digits to int.
        if (len(length), length) > (len(ceiling), ceiling):
            raise ProviderError(f"{label} response exceeded the configured size limit")

    body = read_bounded_body(response, maximum, label=f"{label} response")
    if response.length or (length is not None and length != str(len(body))):
        raise ProviderError(f"{label} HTTP response was truncated")
    return body


_RESPONSE_DEADLINE: ContextVar[float | None] = ContextVar(
    "provider_response_deadline", default=None
)


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("Provider response deadline expired")
    return remaining


@contextmanager
def response_read_deadline(
    timeout: float | None, *, deadline_limit: float | None = None
) -> Iterator[None]:
    """Carry one deadline through urllib, capped by an earlier send deadline."""
    with mark_native_provider_http():
        if timeout is None:
            yield
            return
        deadline = monotonic() + timeout
        if deadline_limit is not None:
            deadline = min(deadline, deadline_limit)
        token = _RESPONSE_DEADLINE.set(deadline)
        try:
            _remaining(deadline)
            yield
            _remaining(deadline)
        finally:
            _RESPONSE_DEADLINE.reset(token)


class _DeadlineReader(io.RawIOBase):
    """Limit each receive, including those inside buffered read and readline."""

    def __init__(self, stream: Any, sock: socket.socket, deadline: float) -> None:
        self.stream = stream
        self.sock = sock
        self.deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        self.sock.settimeout(_remaining(self.deadline))
        # A normal read may make many receives under one inactivity timeout.
        # readinto1 performs at most one raw read and keeps prefetched bytes.
        count: int = self.stream.readinto1(buffer)
        _remaining(self.deadline)
        return count

    def close(self) -> None:
        try:
            # A signal can interrupt construction before stream is assigned.
            if (
                not self.closed
                and (stream := getattr(self, "stream", None)) is not None
            ):
                stream.close()
        finally:
            super().close()


_STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2}) [\t \x21-\x7e\x80-\xff]*\r\n")


_MAX_RESPONSE_HEAD_BYTES = 64 * 1024


class _ResponseBuffer(io.BufferedReader):
    """Check each status and header line consumed by http.client, including EOF."""

    status: int | None = None
    complete = False
    remaining_head_bytes = _MAX_RESPONSE_HEAD_BYTES

    def readline(self, size: Any = -1, /) -> bytes:
        if self.complete:
            return super().readline(size)
        # One budget covers all interim statuses, fields, blank lines and
        # the final head. Do not reset it when http.client skips a 100.
        bound = self.remaining_head_bytes + 1
        line = super().readline(bound if size is None or size < 0 else min(size, bound))
        self.remaining_head_bytes -= len(line)
        if self.remaining_head_bytes < 0:
            raise http.client.HTTPException(
                "HTTP response headers exceed the byte limit"
            )
        if self.status is None:
            match = _STATUS_LINE.fullmatch(line)
            if not match:
                raise http.client.HTTPException("Malformed HTTP status line")
            self.status = int(match[1])
        elif line == b"\r\n":
            if self.status == 100:
                self.status = None
            else:
                self.complete = True
        elif not _FIELD_LINE.fullmatch(line):
            # http.client accepts EOF in place of the final blank line.
            raise http.client.HTTPException("Incomplete or malformed HTTP headers")
        elif self.status < 200 and line.partition(b":")[0].lower() in {
            b"content-length",
            b"transfer-encoding",
        }:
            # RFC 9110 §8.6 and RFC 9112 §6.1 forbid framing fields on 1xx.
            # http.client discards 100 headers before exposing the final response.
            raise http.client.HTTPException("Framing field on informational response")
        return line


class _CancellationSafeHTTPResponse(http.client.HTTPResponse):
    # A signal can interrupt __init__ before sock.makefile() assigns fp.
    # IOBase finalization still calls close()/flush(), which expect fp to exist.
    # A class default also covers interruption before __init__ starts; normal
    # initialization and cleanup continue to own the instance's file object.
    # typeshed omits the None state that HTTPResponse itself uses after close.
    fp = None  # type: ignore[assignment]

    def __init__(self, sock: socket.socket, *args: Any, **kwargs: Any) -> None:
        # CPython runs the CLI handler on the main thread even if a worker
        # receives the signal. Finish sock.makefile() before unwinding so a
        # partially initialized SocketIO never reaches its finalizer.
        try:
            with defer_interrupt():
                super().__init__(sock, *args, **kwargs)
                deadline = _RESPONSE_DEADLINE.get()
                if deadline is not None:
                    self.fp = _ResponseBuffer(_DeadlineReader(self.fp, sock, deadline))
        except BaseException:
            # getresponse() has not taken ownership yet. Even a retained
            # traceback must not keep the socket file open.
            self.close()
            raise


def has_request_deadline(response: object) -> bool:
    """Only the live request's timed reader can prove bounded HTTP delivery."""
    if not isinstance(response, _CancellationSafeHTTPResponse):
        return False
    stream = response.fp
    return (
        isinstance(stream, _ResponseBuffer)
        and stream.complete
        and stream.status == response.status
        and isinstance(stream.raw, _DeadlineReader)
        and stream.raw.deadline == _RESPONSE_DEADLINE.get()
        and monotonic() < stream.raw.deadline
    )


# getaddrinfo has no portable cancellation API. Bound even the lookups
# whose callers have already stopped waiting. A resolver never owns a
# socket, HTTP request or credential and cannot start a late connection.
_DNS_SLOTS = BoundedSemaphore(4)
_Addresses = Sequence[tuple[int, int, int, str, tuple[Any, ...]]]


def _resolve_before(deadline: float, address: tuple[str, int]) -> _Addresses:
    result: Future[_Addresses] = Future()
    slots = _DNS_SLOTS

    def lookup() -> None:
        # The worker owns the slot for the entire lifetime of getaddrinfo.
        # An interrupted start cannot transfer or release a slot twice.
        try:
            if not slots.acquire(blocking=False):
                raise TimeoutError("Provider resolver capacity exhausted")
            try:
                _remaining(deadline)
                addresses = socket.getaddrinfo(*address, 0, socket.SOCK_STREAM)
            finally:
                slots.release()
        except BaseException as exc:
            result.set_exception(exc)
        else:
            result.set_result(addresses)

    worker = Thread(
        target=Context().run, args=(lookup,), name="review-sensei-dns", daemon=True
    )
    _remaining(deadline)
    try:
        worker.start()
    except RuntimeError:
        raise ProviderError("Provider resolver unavailable") from None
    return result.result(timeout=_remaining(deadline))


def _connect_before(
    deadline: float,
    address: tuple[str, int],
    _timeout: float | None,
    source: tuple[str, int] | None,
) -> socket.socket:
    """Charge resolution and every fallback address to the same request."""
    addresses = _resolve_before(deadline, address)
    _remaining(deadline)
    failure = OSError("Provider hostname resolved to no addresses")
    for family, kind, proto, _, target in addresses:
        _remaining(deadline)
        try:
            sock = socket.socket(family, kind, proto)
            try:
                if source:
                    sock.bind(source)
                sock.settimeout(_remaining(deadline))
                sock.connect(target)
                # Direct TLS or a proxy CONNECT starts after the TCP handshake.
                sock.settimeout(_remaining(deadline))
                return sock
            except BaseException:
                sock.close()
                raise
        except OSError as exc:
            failure = exc
    _remaining(deadline)
    raise failure


class _CancellationSafeHTTPConnection(http.client.HTTPConnection):
    response_class = _CancellationSafeHTTPResponse
    _create_connection: Callable[..., socket.socket]

    def connect(self) -> None:
        deadline = _RESPONSE_DEADLINE.get()
        if deadline is None:
            return super().connect()
        # The standard connection still handles proxying and TLS. Only this
        # connection gets a deadline-aware socket factory.
        original = self._create_connection
        self._create_connection = partial(_connect_before, deadline)
        try:
            super().connect()
            _remaining(deadline)
        finally:
            self._create_connection = original

    def send(self, data: Any) -> None:
        deadline = _RESPONSE_DEADLINE.get()
        if deadline is None:
            return super().send(data)
        # http.client normally connects inside send. Charge setup before
        # setting the remaining sendall timeout on each header/body write.
        if self.sock is None and self.auto_open:
            self.connect()
        if self.sock is not None:
            self.sock.settimeout(_remaining(deadline))
        super().send(data)
        _remaining(deadline)


class _CancellationSafeHTTPSConnection(
    _CancellationSafeHTTPConnection, http.client.HTTPSConnection
):
    def _tunnel(self) -> None:
        super()._tunnel()  # type: ignore[misc]
        deadline = _RESPONSE_DEADLINE.get()
        if deadline is not None and self.sock is not None:
            self.sock.settimeout(_remaining(deadline))


class CancellationSafeHTTPHandler(HTTPHandler):
    def http_open(self, req: Request) -> http.client.HTTPResponse:
        return self.do_open(_CancellationSafeHTTPConnection, req)


class CancellationSafeHTTPSHandler(HTTPSHandler):
    def __init__(self, context: ssl.SSLContext) -> None:
        super().__init__(context=context)
        self._tls_context = context

    def https_open(self, req: Request) -> http.client.HTTPResponse:
        return self.do_open(
            _CancellationSafeHTTPSConnection, req, context=self._tls_context
        )


class DestinationBoundHTTPSHandler(CancellationSafeHTTPSHandler):
    """Keep direct and proxied HTTPS requests bound to an admitted destination.

    urllib owns proxy discovery and CONNECT. Its standard HTTPSConnection parses
    the authority and selects SNI from the origin, including through a tunnel.
    """

    def __init__(
        self,
        context: ssl.SSLContext,
        *,
        expected_hostname: str,
        expected_port: int,
        label: str,
    ) -> None:
        super().__init__(context=context)
        self._destination = (expected_hostname, expected_port)
        self._label = label

    def _authority(self, url: str) -> tuple[str, int]:
        try:
            parsed = urlsplit(url)
            if (
                parsed.scheme.casefold() != "https"
                or parsed.hostname is None
                or "@" in parsed.netloc
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("invalid destination")
            return (
                parsed.hostname.encode("idna").decode("ascii").casefold(),
                443 if parsed.port is None else parsed.port,
            )
        except (UnicodeError, ValueError) as exc:
            raise ProviderError(f"{self._label} TLS host mismatch") from exc

    def https_open(self, req: Request) -> http.client.HTTPResponse:
        tunnel_host = getattr(req, "_tunnel_host", None)
        if tunnel_host is not None and not isinstance(tunnel_host, str):
            raise ProviderError(f"{self._label} TLS host mismatch")
        destination = tunnel_host or req.host
        if (
            self._authority(req.full_url) != self._destination
            or self._authority(f"https://{destination}") != self._destination
        ):
            raise ProviderError(f"{self._label} TLS host mismatch")
        return super().https_open(req)
