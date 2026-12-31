"""Explicit OpenRouter Chat Completions adapter with bounded routing policy.

This adapter is intentionally standalone.  It sends requests only to the
canonical OpenRouter HTTPS API and applies a typed, immutable routing and
privacy policy.  It does not fall back to Ollama, OpenAI, or any other
provider.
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
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, localcontext
from http.client import HTTPException, HTTPResponse
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    Request,
    build_opener,
)

import certifi

from ..errors import ProviderError, ProviderHTTPRejected, ReviewInputError
from ..models import (
    ProviderRequest,
    ProviderResponse,
)
from ..outbound_privacy import privacy_run, require_model_response_clean
from ..provider_usage import (
    ProviderCharge,
    chat_token_usage,
    mark_provider_response_received,
    mark_provider_sent,
    report_provider_usage,
    usage_identifier,
)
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
from .transport import (
    MAX_TRANSPORT_TIMEOUT_SECONDS,
    DestinationBoundHTTPSHandler,
    bounded_transport_timeout,
    parse_retry_after_seconds,
    read_bounded_body,
    response_read_deadline,
    urllib_error_is_transient,
)

MAX_API_KEY_BYTES = 4_096
MAX_CA_BUNDLE_BYTES = 1_048_576
MAX_UPSTREAM_PROVIDER_BYTES = 128
ALLOWLISTED_OPENROUTER_HOSTNAME = "openrouter.ai"
DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_APP_REFERER = "https://reviewsensei.dev"
DEFAULT_APP_TITLE = "ReviewSensei"
# Bounded subset of the documented provider[/variant][/region][/tier] grammar.
# No normalization may silently drop a routing suffix.
_UPSTREAM_PROVIDER_SLUG = re.compile(
    r"^[a-z0-9][a-z0-9_-]{0,63}(?:/[a-z0-9][a-z0-9_-]{0,63}){0,3}$"
)


def _validated_upstream_provider_slug(value: str) -> str:
    try:
        validate_bounded_text(
            value,
            MAX_UPSTREAM_PROVIDER_BYTES,
            label="OpenRouter upstream provider",
            allow_empty=False,
        )
    except ReviewInputError as exc:
        raise ValueError(
            "OpenRouter upstream provider exceeds the configured size limit"
        ) from exc
    slug = value.strip().casefold()
    if not slug:
        raise ValueError("OpenRouter upstream provider must be non-empty")
    if slug != value:
        raise ValueError("OpenRouter upstream provider must be normalized")
    if not _UPSTREAM_PROVIDER_SLUG.fullmatch(slug):
        raise ValueError("OpenRouter upstream provider slug is invalid")
    return slug


def _endpoint_has_userinfo(parsed: Any) -> bool:
    return "@" in parsed.netloc or bool(parsed.username) or bool(parsed.password)


def _path_is_allowlisted_openrouter_prefix(path: str) -> bool:
    normalized = path.rstrip("/") or "/"
    if normalized != "/api/v1" and not normalized.startswith("/api/v1/"):
        return False
    for segment in normalized.split("/"):
        if segment in {"", "."}:
            continue
        if segment == "..":
            return False
    return True


def is_allowlisted_openrouter_endpoint(base_url: str) -> bool:
    """Return whether ``base_url`` is the built-in OpenRouter Chat Completions host."""

    if not isinstance(base_url, str) or not base_url.strip():
        return False
    parsed = urlsplit(base_url)
    if parsed.scheme.casefold() != "https" or parsed.hostname is None:
        return False
    if _endpoint_has_userinfo(parsed):
        return False
    if parsed.query or parsed.fragment:
        return False
    try:
        hostname = parsed.hostname.encode("idna").decode("ascii").casefold()
        port = parsed.port
    except (UnicodeError, ValueError):
        return False
    if hostname != ALLOWLISTED_OPENROUTER_HOSTNAME:
        return False
    if port is not None and port != 443:
        return False
    return _path_is_allowlisted_openrouter_prefix(parsed.path)


@dataclass(frozen=True)
class OpenRouterRoutingPolicy:
    """Immutable OpenRouter upstream routing and privacy constraints."""

    upstream_provider: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "upstream_provider",
            _validated_upstream_provider_slug(self.upstream_provider),
        )

    def to_request_provider(self) -> dict[str, object]:
        upstream_provider = _validated_upstream_provider_slug(self.upstream_provider)
        return {
            "order": [upstream_provider],
            "allow_fallbacks": False,
            "require_parameters": True,
            "data_collection": "deny",
            "zdr": True,
        }

    def identity_fields(self) -> Mapping[str, object]:
        """Return non-secret fields for configuration identity digests."""

        return {
            "schema_version": 1,
            **self.to_request_provider(),
            "upstream_provider": self.upstream_provider,
        }


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new):
        if fp is not None:
            with suppress(OSError):
                fp.close()
        raise ProviderError("OpenRouter endpoint redirected")


def _http_failure_is_transient(code: int) -> bool:
    return code in {408, 425, 429} or 500 <= code < 600


def _validate_openrouter_header_value(value: str, *, label: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"OpenRouter {label} must be non-empty")
    if any(
        unicodedata.category(character) in {"Cc", "Cf", "Cs"} for character in value
    ):
        raise ValueError(f"OpenRouter {label} contains a forbidden control character")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"OpenRouter {label} must contain only ASCII characters"
        ) from exc


class OpenRouterProvider:
    """Bounded adapter for OpenRouter ``/v1/chat/completions``."""

    name = "openrouter"
    model: str | None

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_OPENROUTER_BASE_URL,
        model: str,
        api_key: str,
        routing_policy: OpenRouterRoutingPolicy,
        timeout_seconds: float = 120,
        max_output_tokens: int | None = GENERATION_POLICY.output_default(name),
        stage_limits: StageLimits = StageLimits(),
        allow_model_override: bool = True,
        app_referer: str = DEFAULT_APP_REFERER,
        app_title: str = DEFAULT_APP_TITLE,
        _test_opener: Callable[..., Any] | None = None,
    ) -> None:
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("OpenRouter base_url must be non-empty")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("OpenRouter model must be non-empty")
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("OpenRouter provider requires an API key")
        if not isinstance(routing_policy, OpenRouterRoutingPolicy):
            raise ValueError(
                "OpenRouter routing_policy must be an OpenRouterRoutingPolicy"
            )
        try:
            validate_bounded_text(
                api_key,
                MAX_API_KEY_BYTES,
                label="OpenRouter API key",
                allow_empty=False,
            )
        except ReviewInputError as exc:
            raise ValueError(
                "OpenRouter API key exceeds the configured size limit"
            ) from exc
        if any(
            unicodedata.category(character) in {"Cc", "Cf", "Cs"}
            for character in api_key
        ):
            raise ValueError(
                "OpenRouter API key contains a forbidden control character"
            )
        try:
            api_key.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "OpenRouter API key must contain only ASCII characters"
            ) from exc
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or timeout_seconds > MAX_TRANSPORT_TIMEOUT_SECONDS
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError(
                "OpenRouter timeout_seconds must be a finite positive number within the platform transport range"
            )
        if max_output_tokens is not None and not valid_tokens(max_output_tokens):
            raise ValueError("OpenRouter max_output_tokens must be a positive integer")
        _validate_openrouter_header_value(app_referer, label="app_referer")
        _validate_openrouter_header_value(app_title, label="app_title")
        if not is_allowlisted_openrouter_endpoint(base_url):
            raise ValueError("OpenRouter endpoint is not allowlisted")
        parsed = urlsplit(base_url)
        if parsed.hostname is None:
            raise ValueError("OpenRouter endpoint host is invalid")
        try:
            hostname = parsed.hostname.encode("idna").decode("ascii").casefold()
        except UnicodeError as exc:
            raise ValueError("OpenRouter endpoint host is invalid") from exc
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.routing_policy = routing_policy
        self.timeout_seconds = timeout_seconds
        self.stage_limits = stage_limits
        self.max_output_tokens = max_output_tokens
        self.allow_model_override = allow_model_override
        self.app_referer = app_referer
        self.app_title = app_title
        self._expected_hostname = hostname
        self._test_opener = _test_opener
        self._ssl_context = self._build_ssl_context()
        endpoint_port = urlsplit(self.base_url).port
        self._safe_opener = build_opener(
            _NoRedirect(),
            DestinationBoundHTTPSHandler(
                self._ssl_context,
                expected_hostname=self._expected_hostname,
                expected_port=443 if endpoint_port is None else endpoint_port,
                label="OpenRouter",
            ),
        )

    @staticmethod
    def _load_ca_bundle(cert_path: Path) -> ssl.SSLContext:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            path_stat_before = os.stat(str(cert_path), follow_symlinks=False)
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
        if not stat.S_ISREG(path_stat_before.st_mode):
            raise ProviderError("configured SSL_CERT_FILE is not a regular file")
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
                with os.fdopen(fd, "rb") as handle:
                    fd = -1
                    chunks: list[bytes] = []
                    total = 0
                    while True:
                        piece = handle.read(
                            min(65_536, MAX_CA_BUNDLE_BYTES + 1 - total)
                        )
                        if not piece:
                            break
                        total += len(piece)
                        if total > MAX_CA_BUNDLE_BYTES:
                            raise ProviderError(
                                "configured SSL_CERT_FILE exceeds the configured "
                                "size limit"
                            )
                        chunks.append(piece)
                    contents = b"".join(chunks)
                path_stat_after = os.stat(str(cert_path), follow_symlinks=False)
                if (
                    path_stat_before.st_dev != path_stat_after.st_dev
                    or path_stat_before.st_ino != path_stat_after.st_ino
                ):
                    raise ProviderError("configured SSL_CERT_FILE changed during read")
            finally:
                if fd >= 0:
                    os.close(fd)
        except ProviderError:
            raise
        except OSError as exc:
            raise ProviderError("configured SSL_CERT_FILE is unavailable") from exc
        try:
            # Augment the default trust store with the operator-provided bundle.
            context = ssl.create_default_context()
            context.load_verify_locations(cadata=contents.decode("utf-8-sig"))
            return context
        except (OSError, ssl.SSLError, UnicodeDecodeError) as exc:
            raise ProviderError("configured SSL_CERT_FILE could not be loaded") from exc

    @staticmethod
    def _build_ssl_context() -> ssl.SSLContext:
        configured = os.getenv("SSL_CERT_FILE")
        if configured:
            context = OpenRouterProvider._load_ca_bundle(Path(configured))
        else:
            try:
                context = ssl.create_default_context(cafile=certifi.where())
            except (OSError, ssl.SSLError) as exc:
                raise ProviderError(
                    "OpenRouter TLS trust store could not be loaded"
                ) from exc
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    @property
    def endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    def _call_test_opener(
        self, http_request: Request, *, timeout: float | None = None
    ) -> Any:
        # ``_test_opener`` is an internal test seam only.  Production traffic uses
        # ``_safe_opener`` so redirect rejection and verified TLS always apply.
        if self._test_opener is None:
            raise ProviderError("OpenRouter test opener is unavailable")
        if not is_allowlisted_openrouter_endpoint(http_request.full_url):
            raise ProviderError("OpenRouter endpoint is not allowlisted")
        opener = getattr(self._test_opener, "open", self._test_opener)
        try:
            return opener(
                http_request,
                timeout=self.timeout_seconds if timeout is None else timeout,
                context=self._ssl_context,
            )
        except TypeError as exc:
            message = str(exc).casefold()
            if (
                "unexpected keyword argument" not in message
                and "required positional" not in message
            ):
                raise
            raise ProviderError(
                "OpenRouter opener must accept timeout and context kwargs"
            ) from exc

    def encode_request(self, request: ProviderRequest) -> EncodedRequest:
        model = (request.model if self.allow_model_override else None) or self.model
        try:
            validate_bounded_text(
                model,
                request.limits.max_model_bytes,
                label="OpenRouter model",
                allow_empty=False,
            )
        except ReviewInputError as exc:
            raise ProviderError(
                "OpenRouter model exceeds the configured size limit"
            ) from exc

        output_tokens = output_limit(self.max_output_tokens, request.max_output_tokens)
        payload: dict[str, object] = {
            "model": model,
            "messages": [{"role": "user", "content": request.prompt}],
            "stream": False,
            "provider": self.routing_policy.to_request_provider(),
        }
        if output_tokens is not None:
            payload["max_tokens"] = output_tokens
        if request.json_mode:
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
            self.timeout_seconds, request.timeout_seconds, label="OpenRouter"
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
                "Referer": self.app_referer,
                "X-OpenRouter-Title": self.app_title,
            },
            method="POST",
        )

        builtin_opener = self._test_opener is None
        open_response = (
            self._safe_opener.open if builtin_opener else self._call_test_opener
        )
        outbound = verify_http_outbound(http_request, timeout)
        opened = False
        try:
            timeout = authorize_http_send(outbound)
            if privacy_run() is not None and (
                not builtin_opener or self._test_opener is not None
            ):
                raise RequestHeld("sanitization_unavailable")
            with response_read_deadline(
                timeout if builtin_opener else None, deadline_limit=outbound.deadline
            ):
                mark_provider_sent(preauthorized=True)
                response_ctx = open_response(http_request, timeout=timeout)
                opened = True
                with response_ctx as response:
                    mark_provider_response_received()
                    body = read_bounded_body(
                        response,
                        request.max_response_bytes,
                        label="OpenRouter response",
                    )
                    if isinstance(response, HTTPResponse) and response.length:
                        raise ProviderError("OpenRouter HTTP response was truncated")
        except ProviderError:
            raise
        except HTTPError as exc:
            mark_provider_response_received()
            failure = ProviderError if opened else ProviderHTTPRejected
            raise failure(
                f"OpenRouter request failed with HTTP {exc.code}",
                transient=_http_failure_is_transient(exc.code),
                retry_after_seconds=parse_retry_after_seconds(exc),
            ) from exc
        except (TimeoutError, URLError) as exc:
            cause = exc.reason if isinstance(exc, URLError) else exc
            if isinstance(cause, TimeoutError) or "timed out" in str(exc).lower():
                raise ProviderError(
                    "OpenRouter request timed out", transient=True
                ) from exc
            transient = isinstance(exc, URLError) and urllib_error_is_transient(exc)
            raise ProviderError(
                "OpenRouter request failed", transient=transient
            ) from exc
        except TypeError as exc:
            raise ProviderError("OpenRouter response could not be opened") from exc
        except (HTTPException, OSError) as exc:
            if "timed out" in str(exc).lower():
                raise ProviderError(
                    "OpenRouter request timed out", transient=True
                ) from exc
            if isinstance(exc, ConnectionError):
                raise ProviderError(
                    "OpenRouter request failed", transient=True
                ) from exc
            raise ProviderError("OpenRouter request failed") from exc

        require_model_response_clean(body, surface="model_response")
        try:
            body_text = body.decode("utf-8", errors="strict")
            with localcontext() as context:
                # Unrepresentable JSON numbers become non-finite, so an optional
                # cost can stay unknown while the rest of the response is usable.
                context.traps[InvalidOperation] = False
                data = json.loads(body_text, parse_float=Decimal)
        except UnicodeDecodeError as exc:
            raise ProviderError("OpenRouter response was not valid UTF-8") from exc
        except (TypeError, ValueError) as exc:
            raise ProviderError("OpenRouter response was not valid JSON") from exc

        # Capture allowlisted fields before validating the actual review output.
        # Chat Completions reports the OpenRouter account charge in USD.
        metadata = data if isinstance(data, dict) else {}
        observed_model = usage_identifier(
            metadata.get("model"), request.limits.max_model_bytes
        )
        observed_upstream = usage_identifier(
            metadata.get("provider"), MAX_UPSTREAM_PROVIDER_BYTES
        )
        revision = usage_identifier(
            metadata.get("system_fingerprint"), request.limits.max_revision_bytes
        )
        usage = metadata.get("usage")
        token_usage = chat_token_usage(usage)
        charge = (
            ProviderCharge.from_report(usage.get("cost"), "USD")
            if isinstance(usage, dict)
            else None
        )
        if isinstance(data, dict):
            report_provider_usage(
                model=observed_model,
                provider=observed_upstream,
                tokens=token_usage,
                charge=charge,
            )
            if data.get("error") is not None:
                raise ProviderError("OpenRouter response reported an error")

        text: object = None
        finish_reason: object = None
        if isinstance(data, dict):
            choices = data.get("choices")
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                choice = choices[0]
                finish_reason = choice.get("finish_reason")
                message = choice.get("message")
                if isinstance(message, dict):
                    refusal = message.get("refusal")
                    if isinstance(refusal, str) and refusal.strip():
                        raise ProviderError("OpenRouter response was refused")
                    text = message.get("content")
        if finish_reason == "length":
            raise ProviderError("OpenRouter response was truncated")
        if finish_reason == "content_filter":
            raise ProviderError("OpenRouter response was filtered")
        if finish_reason is not None and finish_reason != "stop":
            raise ProviderError("OpenRouter response did not complete")
        if not isinstance(text, str) or not text.strip():
            raise ProviderError("OpenRouter response did not contain review text")
        try:
            validate_bounded_text(
                text,
                request.max_response_bytes,
                label="OpenRouter review response",
                allow_empty=False,
            )
        except ReviewInputError as exc:
            raise ProviderError(
                "OpenRouter review response exceeded the configured size limit"
            ) from exc

        return ProviderResponse(
            text=text,
            provider=self.name,
            model=model,
            limits=request.limits,
            revision=revision,
            observed_model=observed_model,
            observed_upstream=observed_upstream,
            revision_source="provider-system-fingerprint" if revision else None,
            token_usage=token_usage,
            finish_reason="stop" if finish_reason == "stop" else None,
        )


__all__ = [
    "DEFAULT_OPENROUTER_BASE_URL",
    "OpenRouterProvider",
    "OpenRouterRoutingPolicy",
    "is_allowlisted_openrouter_endpoint",
]
