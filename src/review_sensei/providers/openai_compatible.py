"""Explicit OpenAI-compatible Chat Completions adapter.

This adapter is intentionally standalone and has no fallback to Ollama or any
other provider.  A non-empty API key is required by the constructor and is sent
only to the configured HTTPS endpoint.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import ssl
import stat
import unicodedata
from collections.abc import Callable, Mapping
from contextlib import suppress
from email.message import Message
from http.client import HTTPException, HTTPResponse
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    Request,
    build_opener,
    urlopen,
)

import certifi

from ..errors import ProviderError, ProviderHTTPRejected, ReviewInputError
from ..llm_routing import LLMRouteError
from ..models import ProviderRequest, ProviderResponse
from ..outbound_privacy import privacy_run, require_model_response_clean
from ..provider_usage import mark_provider_response_received, mark_provider_sent
from ..request_packing import (
    EncodedRequest,
    RequestHeld,
    authorize_http_send,
    consume_transport,
    observes_provider_transport,
    primary_adapter,
    verify_http_outbound,
)
from ..stage_limits import (
    GENERATION_POLICY,
    StageLimits,
    output_limit,
    valid_tokens,
)
from ..validation import validate_bounded_text
from .openai_completion import ChatEvidence, http_status
from .openai_reasoning import openai_chat_reasoning_effort
from .transport import (
    MAX_TRANSPORT_TIMEOUT_SECONDS,
    DestinationBoundHTTPSHandler,
    bounded_transport_timeout,
    has_request_deadline,
    parse_retry_after_seconds,
    read_bounded_body,
    response_read_deadline,
    urllib_error_is_transient,
)

# Provider credentials are untrusted configuration input.  Keep a generous
# but finite ceiling so a malformed environment value cannot become an
# unbounded request header, and reject all Unicode control/format/surrogate
# code points before constructing ``Authorization``.
MAX_API_KEY_BYTES = 4_096
MAX_CA_BUNDLE_BYTES = 1_048_576
ALLOWLISTED_OPENAI_HOSTNAME = "api.openai.com"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
OPENAI_CHAT_BACKENDS = frozenset({"openai", "openai-compatible"})


# RFC 9112 section 7.1. Bound framing separately from generated content.
_CHUNK_FRAMING_BYTES = 64 * 1024
_TRAILER_BYTES = 16 * 1024
_TOKEN = rb"[!#$%&'*+.^_\x60|~0-9A-Za-z-]++"
_QUOTED = rb'"(?:[\t !#-\x5b\x5d-\x7e\x80-\xff]|\\[\t \x21-\x7e\x80-\xff])*+"'
_CHUNK_HEADER = re.compile(
    rb"([0-9a-fA-F]++)"
    rb"(?:[ \t]*+;[ \t]*+"
    + _TOKEN
    + rb"(?:[ \t]*+=[ \t]*+(?:"
    + _TOKEN
    + rb"|"
    + _QUOTED
    + rb"))?)*+\r\n"
)
_TRAILER = re.compile(_TOKEN + rb":[\t \x21-\x7e\x80-\xff]*+\r\n")
_CHAT_MEDIA_TYPE = re.compile(
    r'[ \t]*application/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?[ \t]*',
    re.ASCII | re.IGNORECASE,
)


def _read_chunked_body(response: HTTPResponse, maximum: int) -> bytearray:
    """Read the buffered wire once, before http.client discards delimiters."""
    stream = response.fp
    body = bytearray()
    remaining = _CHUNK_FRAMING_BYTES
    while True:
        header = stream.readline(remaining)
        match = _CHUNK_HEADER.fullmatch(header)
        if not match:
            raise ProviderError("Hosted Chat chunk header is invalid or too long")
        remaining -= len(header)
        size = int(match[1], 16)
        if not size:
            break
        if size > maximum - len(body) or remaining < 2:
            raise ProviderError("Hosted Chat chunk exceeds the configured limit")
        chunk = stream.read(size)
        if len(chunk) != size or stream.read(2) != b"\r\n":
            raise ProviderError("Hosted Chat chunk is incomplete")
        remaining -= 2
        body.extend(chunk)

    remaining = _TRAILER_BYTES
    while True:
        line = stream.readline(remaining)
        if line == b"\r\n":
            return body
        if not _TRAILER.fullmatch(line) or line.partition(b":")[0].lower() in {
            b"content-encoding",
            b"content-length",
            b"content-range",
            b"content-type",
            b"transfer-encoding",
        }:
            raise ProviderError("Chat trailer is invalid or too long")
        remaining -= len(line)


def _valid_chunked_head(
    response: HTTPResponse, transfer: str, length: str | None
) -> bool:
    # RFC 9112 section 6.1 forbids accepting transfer coding on HTTP/1.0.
    # http.client may leave chunked false for legal trailing whitespace.
    return (
        response.version == 11
        and length is None
        and transfer.strip(" \t").lower() == "chunked"
    )


def _verified_error_head(error: HTTPError) -> bool:
    """Confirm the actual first-party HTTP rejection without reading its body."""
    response = error.fp
    if (
        not isinstance(response, HTTPResponse)
        or not has_request_deadline(response)
        or response.status != error.code
        or response.headers is not error.headers
        or response.headers.defects
        or len(response.headers.get_all("Retry-After", [])) > 1
    ):
        return False
    length = response.getheader("Content-Length")
    transfer = response.getheader("Transfer-Encoding")
    if transfer is not None:
        return _valid_chunked_head(response, transfer, length)
    return length is None or bool(re.fullmatch(r"[ \t]*[0-9]+[ \t]*", length))


def _framing_header(response: Any, name: str) -> str | None:
    """Accept a local reader without headers, but never ambiguous framing."""
    headers = getattr(response, "headers", None)
    if isinstance(headers, (Message, Mapping)):
        values = [
            value
            for key, value in headers.items()
            if isinstance(key, str) and key.lower() == name.lower()
        ]
        if not values:
            return None
        if len(values) != 1 or not isinstance(values[0], str):
            raise ProviderError("Chat response has ambiguous framing")
        return values[0]
    getheader = getattr(response, "getheader", None)
    value = getheader(name) if callable(getheader) else None
    if value is not None and not isinstance(value, str):
        raise ProviderError("Chat response has invalid framing")
    return value


def _read_chat_body(response: Any, maximum: int, *, hosted: bool) -> bytearray:
    """A valid JSON prefix is insufficient without a complete HTTP message."""
    if isinstance(response, HTTPResponse) and response.headers.defects:
        raise ProviderError("Chat response has malformed headers")
    # A single event can itself contain a plausible, fully formed completion.
    # Check the representation before reading either fixed or chunked data.
    if _framing_header(response, "Content-Range") is not None:
        raise ProviderError("Chat response declares a byte range")
    media_type = _framing_header(response, "Content-Type")
    if media_type is not None and not _CHAT_MEDIA_TYPE.fullmatch(media_type):
        raise ProviderError("Chat response does not declare a JSON completion")
    encoding = _framing_header(response, "Content-Encoding")
    if encoding is not None and not re.fullmatch(
        r"[ \t]*identity[ \t]*", encoding, re.ASCII | re.IGNORECASE
    ):
        raise ProviderError("Chat response uses an unsupported content encoding")
    declared = _framing_header(response, "Content-Length")
    transfer = _framing_header(response, "Transfer-Encoding")
    label = "OpenAI-compatible response"
    if transfer is not None:
        if not isinstance(response, HTTPResponse) or not _valid_chunked_head(
            response, transfer, declared
        ):
            raise ProviderError("Chat response has ambiguous framing")
        return _read_chunked_body(response, maximum)
    # Only local readers can omit framing. Check any explicit length against
    # the bytes received, even if a sized read silently stopped at EOF.
    if declared is None and not hosted:
        return read_bounded_body(response, maximum, label=label)
    length = (declared or "").strip(" \t")
    if not length.isascii() or not length.isdecimal():
        raise ProviderError("Chat response needs one declared length")
    # Compare canonical decimal strings before touching the body. A header
    # may contain more digits than the interpreter permits for int().
    length = length.lstrip("0") or "0"
    ceiling = str(maximum)
    if (len(length), length) > (len(ceiling), ceiling):
        raise ProviderError("Chat response exceeds the byte limit")
    body = read_bounded_body(response, maximum, label=label)
    if (isinstance(response, HTTPResponse) and response.length) or length != str(
        len(body)
    ):
        raise ProviderError("Chat response length does not match its body")
    return body


def _openai_endpoint_has_userinfo(parsed: Any) -> bool:
    """Return whether a parsed URL carries userinfo in ``netloc``."""

    return "@" in parsed.netloc or bool(parsed.username) or bool(parsed.password)


def is_allowlisted_openai_compatible_endpoint(base_url: str) -> bool:
    """Return whether ``base_url`` is the built-in OpenAI Chat Completions host."""

    if not isinstance(base_url, str) or not base_url.strip():
        return False
    parsed = urlsplit(base_url)
    if parsed.scheme.casefold() != "https" or parsed.hostname is None:
        return False
    if _openai_endpoint_has_userinfo(parsed):
        return False
    if parsed.query or parsed.fragment:
        return False
    try:
        hostname = parsed.hostname.encode("idna").decode("ascii").casefold()
        port = parsed.port
    except (UnicodeError, ValueError):
        return False
    path = parsed.path.rstrip("/") or "/"
    return (
        hostname == ALLOWLISTED_OPENAI_HOSTNAME
        and (port is None or port == 443)
        and (path == "/v1" or path.startswith("/v1/"))
    )


def supports_first_party_chat_endpoint(base_url: str) -> bool:
    """Identify the fixed Chat Completions wire profile, not another API."""
    if not is_allowlisted_openai_compatible_endpoint(base_url):
        return False
    parsed = urlsplit(base_url)
    return (
        parsed.netloc.lower() in {"api.openai.com", "api.openai.com:443"}
        and parsed.path.rstrip("/") in {"/v1", "/v1/chat/completions"}
        and not any(c in "?#" or c.isspace() or ord(c) < 32 for c in base_url)
    )


def require_openai_chat_endpoint(
    base_url: str, *, allow_custom_endpoint: bool = False
) -> None:
    """The first-party selector cannot opt into a custom Chat service."""
    try:
        if allow_custom_endpoint is False and supports_first_party_chat_endpoint(
            base_url
        ):
            return
    except ValueError:
        pass
    raise LLMRouteError(
        "llm_route_incompatible",
        "openai requires the first-party OpenAI Chat Completions endpoint. "
        "Use openai-compatible for an explicitly authorized custom service",
    )


def validate_openai_compatible_endpoint(
    base_url: str, *, allow_custom_endpoint: bool = False
) -> str:
    """Validate endpoint authority without credentials or network access."""

    if not isinstance(allow_custom_endpoint, bool):
        raise ValueError("allow_custom_endpoint must be a boolean")
    if any(c == "\\" or c.isspace() or ord(c) < 32 for c in base_url):
        raise ValueError("OpenAI-compatible endpoint contains an invalid character")
    parsed = urlsplit(base_url)
    if parsed.scheme.casefold() != "https" or parsed.hostname is None:
        raise ValueError("OpenAI-compatible endpoint must use HTTPS")
    if _openai_endpoint_has_userinfo(parsed):
        raise ValueError("OpenAI-compatible endpoint must not contain credentials")
    if "?" in base_url or "#" in base_url:
        raise ValueError(
            "OpenAI-compatible endpoint must not contain a query or fragment"
        )
    try:
        hostname = parsed.hostname.encode("idna").decode("ascii").casefold()
    except UnicodeError as exc:
        raise ValueError("OpenAI-compatible endpoint host is invalid") from exc
    path = parsed.path.rstrip("/") or "/"
    if not allow_custom_endpoint and (
        hostname != "api.openai.com" or not (path == "/v1" or path.startswith("/v1/"))
    ):
        raise ValueError(
            "OpenAI-compatible endpoint is not allowlisted; pass "
            "allow_custom_endpoint=True only for an explicitly trusted service"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("OpenAI-compatible endpoint port is invalid") from exc
    if port is not None and port != 443 and not allow_custom_endpoint:
        raise ValueError("OpenAI-compatible endpoint must use the default HTTPS port")
    return hostname


class _NoRedirect(HTTPRedirectHandler):
    """Reject redirects so the configured bearer token cannot be forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, new):
        if fp is not None:
            with suppress(OSError):
                fp.close()
        raise ProviderError("OpenAI-compatible endpoint redirected")


class OpenAICompatibleProvider:
    """Bounded adapter for ``/v1/chat/completions`` compatible APIs."""

    name = "openai-compatible"
    model: str | None

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_OPENAI_BASE_URL,
        model: str,
        api_key: str | None = None,
        timeout_seconds: float = 120,
        max_output_tokens: int | None = GENERATION_POLICY.output_default(name),
        stage_limits: StageLimits = StageLimits(),
        reasoning_effort: str | None = None,
        allow_model_override: bool = True,
        allow_custom_endpoint: bool = False,
        first_party_only: bool = False,
        require_completion_metadata: bool = False,
        opener: Callable[..., Any] = urlopen,
    ) -> None:
        if type(require_completion_metadata) is not bool:
            raise ValueError("Chat completion metadata policy must be boolean")
        if require_completion_metadata and opener is not urlopen:
            raise ValueError("Hosted Chat requires the built-in HTTPS transport")
        self._require_completion_metadata = require_completion_metadata
        if first_party_only:
            require_openai_chat_endpoint(
                base_url, allow_custom_endpoint=allow_custom_endpoint
            )
            self.name = "openai"
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("OpenAI-compatible base_url must be non-empty")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("OpenAI-compatible model must be non-empty")
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("OpenAI-compatible provider requires an API key")
        try:
            validate_bounded_text(
                api_key,
                MAX_API_KEY_BYTES,
                label="OpenAI-compatible API key",
                allow_empty=False,
            )
        except ReviewInputError as exc:
            raise ValueError(
                "OpenAI-compatible API key exceeds the configured size limit"
            ) from exc
        if any(
            unicodedata.category(character) in {"Cc", "Cf", "Cs"}
            for character in api_key
        ):
            raise ValueError(
                "OpenAI-compatible API key contains a forbidden control character"
            )
        try:
            api_key.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "OpenAI-compatible API key must contain only ASCII characters"
            ) from exc
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or timeout_seconds > MAX_TRANSPORT_TIMEOUT_SECONDS
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError(
                "OpenAI-compatible timeout_seconds must be a finite positive number within the platform transport range"
            )
        if max_output_tokens is not None and not valid_tokens(max_output_tokens):
            raise ValueError(
                "OpenAI-compatible max_output_tokens must be a positive integer"
            )
        hostname = validate_openai_compatible_endpoint(
            base_url, allow_custom_endpoint=allow_custom_endpoint
        )
        if is_allowlisted_openai_compatible_endpoint(
            base_url
        ) and not supports_first_party_chat_endpoint(base_url):
            raise ProviderError(
                "llm_route_incompatible: first-party profile must use Chat Completions"
            )
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.stage_limits = stage_limits
        self.max_output_tokens = max_output_tokens
        selected_reasoning = openai_chat_reasoning_effort(
            model=model,
            first_party=supports_first_party_chat_endpoint(base_url),
            reasoning=None,
            provider_options=(
                {"reasoning_effort": reasoning_effort}
                if reasoning_effort is not None
                else {}
            ),
        )
        self._reasoning_binding = (
            (model, selected_reasoning) if selected_reasoning is not None else None
        )
        self.allow_model_override = (
            allow_model_override
            and self._reasoning_binding is None
            and not require_completion_metadata
        )
        self.allow_custom_endpoint = allow_custom_endpoint
        self._expected_hostname = hostname
        self._opener = opener
        self._ssl_context = self._build_ssl_context()
        endpoint_port = urlsplit(self.base_url).port
        self._safe_opener = build_opener(
            _NoRedirect(),
            DestinationBoundHTTPSHandler(
                self._ssl_context,
                expected_hostname=self._expected_hostname,
                expected_port=443 if endpoint_port is None else endpoint_port,
                label="OpenAI-compatible",
            ),
        )

    @staticmethod
    def _load_ca_bundle(cert_path: Path) -> ssl.SSLContext:
        """Load a CA bundle from a regular file without following symlinks."""

        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(cert_path), flags)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise ProviderError("configured SSL_CERT_FILE is missing") from exc
            if exc.errno in {errno.EACCES, errno.EPERM}:
                raise ProviderError("configured SSL_CERT_FILE is unreadable") from exc
            if exc.errno == errno.ELOOP:
                raise ProviderError(
                    "configured SSL_CERT_FILE is not a regular file"
                ) from exc
            raise ProviderError("configured SSL_CERT_FILE is unavailable") from exc
        try:
            try:
                file_stat_before = os.fstat(fd)
                if not stat.S_ISREG(file_stat_before.st_mode):
                    raise ProviderError(
                        "configured SSL_CERT_FILE is not a regular file"
                    )
                with os.fdopen(fd, "rb") as handle:
                    fd = -1
                    contents = handle.read(MAX_CA_BUNDLE_BYTES + 1)
                    file_stat_after = os.fstat(handle.fileno())
                if (
                    file_stat_before.st_dev != file_stat_after.st_dev
                    or file_stat_before.st_ino != file_stat_after.st_ino
                ):
                    raise ProviderError("configured SSL_CERT_FILE changed during read")
                if len(contents) > MAX_CA_BUNDLE_BYTES:
                    raise ProviderError(
                        "configured SSL_CERT_FILE exceeds the configured size limit"
                    )
            finally:
                if fd >= 0:
                    os.close(fd)
        except ProviderError:
            raise
        except OSError as exc:
            raise ProviderError("configured SSL_CERT_FILE is unavailable") from exc
        try:
            context = ssl.create_default_context()
            context.load_verify_locations(cadata=contents.decode("ascii"))
            return context
        except (OSError, ssl.SSLError, UnicodeDecodeError) as exc:
            raise ProviderError("configured SSL_CERT_FILE could not be loaded") from exc

    @staticmethod
    def _build_ssl_context() -> ssl.SSLContext:
        """Build one verified context, using only an explicit CA override."""

        configured = os.getenv("SSL_CERT_FILE")
        if configured:
            context = OpenAICompatibleProvider._load_ca_bundle(Path(configured))
        else:
            # Standalone PyInstaller bundles do not inherit a usable system CA path
            # on every supported host. Prefer certifi after an explicit override.
            try:
                context = ssl.create_default_context(cafile=certifi.where())
            except (OSError, ssl.SSLError) as exc:
                raise ProviderError(
                    "OpenAI-compatible TLS trust store could not be loaded"
                ) from exc
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    @property
    def endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    def _call_custom_opener(self, http_request: Request, *, timeout: float) -> Any:
        """Invoke an injected opener with the verified TLS context."""

        opener = getattr(self._opener, "open", self._opener)
        try:
            return opener(
                http_request,
                timeout=timeout,
                context=self._ssl_context,
            )
        except TypeError:
            raise ProviderError(
                "OpenAI-compatible opener must accept timeout and context kwargs"
            ) from None

    def encode_request(self, request: ProviderRequest) -> EncodedRequest:
        binding = self._reasoning_binding
        model = (
            binding[0]
            if binding is not None
            else (request.model if self.allow_model_override else None) or self.model
        )
        try:
            validate_bounded_text(
                model,
                request.limits.max_model_bytes,
                label="OpenAI-compatible model",
                allow_empty=False,
            )
        except ReviewInputError as exc:
            raise ProviderError(
                "OpenAI-compatible model exceeds the configured size limit"
            ) from exc

        output_tokens = output_limit(self.max_output_tokens, request.max_output_tokens)
        payload: dict[str, object] = {
            "model": model,
            "messages": [{"role": "user", "content": request.prompt}],
            "stream": False,
        }
        # Use the supported first-party Chat Completions cap without sending
        # sampling controls that reasoning models can reject. Custom services
        # retain the older OpenAI-compatible contract they already receive.
        token_field = (
            "max_completion_tokens"
            if supports_first_party_chat_endpoint(self.base_url)
            else "max_tokens"
        )
        if output_tokens is not None:
            payload[token_field] = output_tokens
        if binding is not None:
            if token_field != "max_completion_tokens":
                raise ProviderError(
                    "admitted reasoning requires first-party OpenAI Chat"
                )
            payload["reasoning_effort"] = binding[1]
        if request.json_mode:
            # The adapter returns message.content as text; ReviewService validates JSON.
            payload["response_format"] = {"type": "json_object"}
        return EncodedRequest(
            self.name,
            model,
            self.endpoint,
            json.dumps(payload).encode("utf-8"),
            output_tokens,
            privacy_paths=(("messages", 0, "content"),),
        )

    @observes_provider_transport
    @primary_adapter
    def complete(self, request: ProviderRequest) -> ProviderResponse:
        timeout = bounded_transport_timeout(
            self.timeout_seconds, request.timeout_seconds, label="OpenAI-compatible"
        )
        encoded = self.encode_request(request)
        model = encoded.model
        assert isinstance(model, str)
        request_body, timeout = consume_transport(encoded, timeout)
        http_request = Request(
            encoded.endpoint,
            data=request_body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )

        evidence = ChatEvidence(
            expected_model=model if self._require_completion_metadata else None,
            output_limit=encoded.output_tokens,
            observed_provider="openai"
            if supports_first_party_chat_endpoint(self.base_url)
            else None,
        )
        try:
            return self._send(http_request, request, model, timeout, evidence)
        except ProviderError:
            evidence.warn()
            raise

    def _send(
        self,
        http_request: Request,
        request: ProviderRequest,
        model: str,
        timeout: float,
        evidence: ChatEvidence,
    ) -> ProviderResponse:
        builtin_opener = self._opener is urlopen
        open_response = (
            self._safe_opener.open if builtin_opener else self._call_custom_opener
        )
        outbound = verify_http_outbound(http_request, timeout)
        opened = False
        verified_head = not self._require_completion_metadata
        try:
            if self._require_completion_metadata and not builtin_opener:
                raise ProviderError("Hosted Chat requires the built-in HTTPS transport")
            timeout = authorize_http_send(outbound)
            if not builtin_opener or self._opener is not urlopen:
                if privacy_run() is not None:
                    raise RequestHeld("sanitization_unavailable")
                if outbound.has_dispatch_fence:
                    raise RequestHeld("transport_route_denied")
            with response_read_deadline(
                timeout if builtin_opener else None, deadline_limit=outbound.deadline
            ):
                mark_provider_sent(preauthorized=True)
                try:
                    response_ctx = open_response(http_request, timeout=timeout)
                except HTTPError as error:
                    if builtin_opener:
                        # Check the reader while the request deadline is live.
                        verified_head = verified_head or _verified_error_head(error)
                    raise
                opened = True
                evidence.category = "response_read"
                with response_ctx as response:
                    # A local opener may omit HTTP metadata. An explicit
                    # partial or pending response cannot prove completion.
                    status = getattr(response, "status", None)
                    getcode = getattr(response, "getcode", None)
                    if callable(getcode):
                        code = getcode()
                        if status is None:
                            status = code
                        elif code is not None and http_status(code) != http_status(
                            status
                        ):
                            raise ProviderError(
                                "Chat response has conflicting HTTP statuses"
                            )
                    evidence.status = http_status(status)
                    if evidence.status != 200 and (
                        self._require_completion_metadata or status is not None
                    ):
                        if evidence.status is not None:
                            mark_provider_response_received()
                        raise ProviderError(
                            "OpenAI-compatible response has an unexpected HTTP status"
                        )
                    if evidence.status is not None:
                        mark_provider_response_received()
                    if self._require_completion_metadata and not has_request_deadline(
                        response
                    ):
                        raise ProviderError(
                            "Hosted Chat response lacks a deadline-bound HTTP reader"
                        )
                    if evidence.status is None:
                        mark_provider_response_received()
                    body = _read_chat_body(
                        response,
                        request.max_response_bytes,
                        hosted=self._require_completion_metadata,
                    )
        except ProviderError:
            raise
        except HTTPError as exc:
            # Keep a pre-body rejection distinct from uncertain output. Do
            # not open the error body or log HTTP reason text or headers.
            evidence.status = http_status(exc.code)
            if verified_head and evidence.status is not None:
                mark_provider_response_received()
            status = evidence.status or 0
            gateway = not supports_first_party_chat_endpoint(self.base_url)
            if gateway:
                # Local and hosted gateways can report an HTTP error after
                # forwarding the request, including a rate limit.
                uncertain = True
            elif self._require_completion_metadata:
                uncertain = status != 429
            else:
                # Either selector can use this same first-party endpoint.
                # Refusing to follow a redirect does not undo the original
                # POST. Neither redirects nor 5xx prove non-generation.
                uncertain = 300 <= status < 400 or 500 <= status < 600
            rejected = not opened and verified_head and status >= 300 and not uncertain
            if uncertain:
                evidence.category = (
                    "gateway_uncertain" if gateway else "http_outcome_uncertain"
                )
            else:
                evidence.category = "http_rejected" if rejected else "response_read"
            transient = rejected and status == 429
            failure = ProviderHTTPRejected if rejected else ProviderError
            retry_after = parse_retry_after_seconds(exc) if transient else None
            with suppress(OSError):
                exc.close()
            raise failure(
                f"OpenAI-compatible request failed with HTTP {status or 'unknown'}",
                transient=transient,
                retry_after_seconds=retry_after,
            ) from None
        except (TimeoutError, URLError) as exc:
            if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower():
                evidence.category = "timeout"
                raise ProviderError(
                    "OpenAI-compatible request timed out", transient=True
                ) from None
            transient = isinstance(exc, URLError) and urllib_error_is_transient(exc)
            raise ProviderError(
                "OpenAI-compatible request failed", transient=transient
            ) from None
        except TypeError:
            # Context-manager protocol and builtin opener TypeErrors only.
            # Custom opener TypeErrors are normalized in ``_call_custom_opener``;
            # reader TypeErrors are normalized in ``read_bounded_body``.
            raise ProviderError(
                "OpenAI-compatible response could not be opened"
            ) from None
        except (OSError, HTTPException) as exc:
            if "timed out" in str(exc).lower():
                evidence.category = "timeout"
                raise ProviderError(
                    "OpenAI-compatible request timed out", transient=True
                ) from None
            if isinstance(exc, ConnectionError):
                raise ProviderError(
                    "OpenAI-compatible request failed", transient=True
                ) from None
            raise ProviderError("OpenAI-compatible request failed") from None
        require_model_response_clean(body, surface="model_response")
        data, text = evidence.decode(body)
        try:
            validate_bounded_text(
                text,
                request.max_response_bytes,
                label="OpenAI-compatible review response",
                allow_empty=False,
            )
        except ReviewInputError as exc:
            raise ProviderError(
                "OpenAI-compatible review response exceeded the configured size limit"
            ) from exc
        revision = None
        if isinstance(data, dict):
            fingerprint = data.get("system_fingerprint")
            observed_model = data.get("model")
            candidate = (
                fingerprint
                if isinstance(fingerprint, str) and fingerprint.strip()
                else observed_model
            )
            if isinstance(candidate, str) and candidate.strip():
                try:
                    validate_bounded_text(
                        candidate.strip(),
                        request.limits.max_revision_bytes,
                        label="OpenAI-compatible observed revision",
                        allow_empty=False,
                    )
                except ReviewInputError as exc:
                    raise ProviderError(
                        "OpenAI-compatible observed revision exceeded the "
                        "configured size limit"
                    ) from exc
                revision = candidate.strip()
        return ProviderResponse(
            text=text,
            finish_reason=evidence.finish,
            provider=self.name,
            model=model,
            limits=request.limits,
            revision=revision,
            token_usage=evidence.tokens,
        )
