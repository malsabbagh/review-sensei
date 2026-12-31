from __future__ import annotations

import json
import math
import os
import ssl
import unicodedata
from collections.abc import Callable
from contextlib import suppress
from http.client import HTTPException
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
from ..models import ProviderRequest, ProviderResponse
from ..outbound_privacy import privacy_run, require_model_response_clean
from ..provider_usage import (
    mark_provider_response_received,
    mark_provider_sent,
    ollama_token_usage,
    report_provider_usage,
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
from ..stage_limits import StageLimits, valid_tokens
from ..validation import validate_bounded_text
from .transport import (
    MAX_TRANSPORT_TIMEOUT_SECONDS,
    CancellationSafeHTTPHandler,
    CancellationSafeHTTPSHandler,
    bounded_transport_timeout,
    parse_retry_after_seconds,
    read_bounded_http_body,
    response_read_deadline,
    urllib_error_is_transient,
)

MAX_API_KEY_BYTES = 4_096
COMPLETE_TEXT_CONTRACT = "bounded-complete-text-v1"


def _validate_completion(
    data: object, *, model: str, output_tokens: int | None, required: bool
) -> None:
    if not isinstance(data, dict):
        raise ProviderError("Ollama returned an invalid completion envelope")
    if required and any(
        field not in data for field in ("done", "done_reason", "eval_count", "model")
    ):
        raise ProviderError("Ollama completion metadata is missing")
    if "done" in data and (type(data["done"]) is not bool or not data["done"]):
        raise ProviderError("Ollama completion is incomplete")
    if "done_reason" in data and (
        type(data["done_reason"]) is not str or data["done_reason"] != "stop"
    ):
        raise ProviderError("Ollama completion did not stop normally")
    if "eval_count" in data:
        count = data["eval_count"]
        if type(count) is not int or not 0 <= count <= 2**31 - 1:
            raise ProviderError("Ollama output token accounting is invalid")
        if output_tokens is not None and count > output_tokens:
            raise ProviderError("Ollama output exceeded the enforced token limit")
    if required and (type(data["model"]) is not str or data["model"] != model):
        raise ProviderError("Ollama completion model does not match the request")


class _NoRedirect(HTTPRedirectHandler):
    """Reject redirects before urllib can replay a credentialed request."""

    def redirect_request(self, req, fp, code, msg, headers, new):
        if fp is not None:
            with suppress(OSError):
                fp.close()
        raise ProviderError("Ollama endpoint redirected")


class OllamaProvider:
    """Ollama ``/api/generate`` adapter for local or hosted Ollama servers.

    Production callers use the default ``urlopen`` transport, which is always
    wrapped with redirect rejection before any credentialed request is sent.
    Injected openers exist only as an explicit test seam.
    """

    name = "ollama"
    model: str | None

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:11434/api",
        model: str,
        api_key: str | None = None,
        timeout_seconds: float = 900,
        max_output_tokens: int | None = None,
        stage_limits: StageLimits = StageLimits(),
        allow_model_override: bool = True,
        require_completion_metadata: bool = False,
        opener: Callable[..., Any] = urlopen,
    ) -> None:
        if not base_url.strip():
            raise ValueError("Ollama base_url must be non-empty")
        if not model.strip():
            raise ValueError("Ollama model must be non-empty")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or timeout_seconds > MAX_TRANSPORT_TIMEOUT_SECONDS
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError(
                "Ollama timeout_seconds must be a finite positive number within the platform transport range"
            )
        if type(require_completion_metadata) is not bool:
            raise ValueError("Ollama completion metadata policy must be a boolean")
        if require_completion_metadata and allow_model_override:
            raise ValueError("strict Ollama completion requires a fixed model")
        if max_output_tokens is not None and (not valid_tokens(max_output_tokens)):
            raise ValueError("Ollama output token limit is invalid")
        if api_key is not None:
            if not isinstance(api_key, str):
                raise ValueError("Ollama api_key must be a string")
            try:
                validate_bounded_text(
                    api_key,
                    MAX_API_KEY_BYTES,
                    label="Ollama API key",
                    allow_empty=False,
                )
            except ReviewInputError as exc:
                raise ValueError(
                    "Ollama API key exceeds the configured size limit"
                ) from exc
            if any(
                unicodedata.category(character) in {"Cc", "Cf", "Cs"}
                for character in api_key
            ):
                raise ValueError("Ollama API key must not contain control characters")
            try:
                api_key.encode("ascii")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    "Ollama API key must contain only ASCII characters"
                ) from exc
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.stage_limits = stage_limits
        self.max_output_tokens = max_output_tokens
        self.allow_model_override = allow_model_override
        self._require_completion_metadata = require_completion_metadata
        self._completion_endpoint = self.endpoint
        self._completion_model = model
        self._opener = opener
        self._ssl_context: ssl.SSLContext | None = None
        if self.base_url.lower().startswith("https://"):
            # Standalone PyInstaller bundles do not inherit a usable system
            # CA path on every supported host. Prefer an explicit operator
            # override, then the bundled certifi roots, while retaining
            # normal certificate verification.
            cafile = os.getenv("SSL_CERT_FILE") or certifi.where()
            try:
                self._ssl_context = ssl.create_default_context(cafile=cafile)
            except (OSError, ssl.SSLError) as exc:
                raise ProviderError(
                    "Ollama TLS trust store could not be loaded"
                ) from exc
        self._safe_opener: Any | None = None
        if opener is urlopen:
            handlers: list[Any] = [_NoRedirect()]
            if self._ssl_context is not None:
                handlers.append(CancellationSafeHTTPSHandler(context=self._ssl_context))
            else:
                handlers.append(CancellationSafeHTTPHandler())
            self._safe_opener = build_opener(*handlers)

    def _call_custom_opener(self, http_request: Request, *, timeout: float) -> Any:
        """Invoke an injected opener with timeout and TLS context kwargs."""

        opener = getattr(self._opener, "open", self._opener)
        kwargs: dict[str, object] = {
            "timeout": timeout,
            "context": self._ssl_context,
        }
        try:
            return opener(http_request, **kwargs)
        except TypeError as exc:
            raise ProviderError(
                "Ollama opener must accept timeout and context kwargs"
            ) from exc

    @property
    def require_completion_metadata(self) -> bool:
        return self._require_completion_metadata

    @property
    def completion_contract(self) -> str | None:
        return COMPLETE_TEXT_CONTRACT if self.require_completion_metadata else None

    @property
    def endpoint(self) -> str:
        if self.base_url.endswith("/generate"):
            return self.base_url
        return f"{self.base_url}/generate"

    def _require_completion_binding(self) -> None:
        if self.require_completion_metadata and (
            self.endpoint != self._completion_endpoint
            or self.model != self._completion_model
            or self.allow_model_override
        ):
            raise ProviderError("Ollama qualified transport binding changed")

    def encode_request(self, request: ProviderRequest) -> EncodedRequest:
        self._require_completion_binding()
        return self._encode_request(request)

    def _encode_request(self, request: ProviderRequest) -> EncodedRequest:
        model = (request.model if self.allow_model_override else None) or self.model
        try:
            validate_bounded_text(
                model,
                request.limits.max_model_bytes,
                label="Ollama model",
                allow_empty=False,
            )
        except ReviewInputError as exc:
            raise ProviderError(
                "Ollama model exceeds the configured size limit"
            ) from exc
        assert isinstance(model, str)
        payload: dict[str, object] = {
            "model": model,
            "prompt": request.prompt,
            "stream": False,
            "think": False,
        }
        if request.json_mode:
            payload["format"] = "json"
        # Configuration is public and mutable: validate the current cap before
        # taking its minimum, never send a malformed/unbounded num_predict.
        if self.max_output_tokens is not None and (
            not valid_tokens(self.max_output_tokens)
        ):
            raise ProviderError("Ollama output token limit is invalid")
        output_tokens = request.max_output_tokens
        if self.max_output_tokens is not None:
            output_tokens = (
                min(self.max_output_tokens, output_tokens)
                if output_tokens is not None
                else self.max_output_tokens
            )
        if output_tokens is not None and (not valid_tokens(output_tokens)):
            raise ProviderError("Ollama effective output token limit is invalid")
        if output_tokens is not None:
            payload["options"] = {"num_predict": output_tokens}
        elif self.require_completion_metadata:
            raise ProviderError("strict Ollama completion requires an output limit")

        return EncodedRequest(
            self.name,
            model,
            self.endpoint,
            json.dumps(payload).encode("utf-8"),
            output_tokens,
            privacy_paths=(("prompt",),),
        )

    @property
    def usage_provider(self) -> str:
        if self.base_url in {
            "https://ollama.com/api",
            "https://ollama.com/api/generate",
        }:
            return "cloud-ollama"
        return self.name

    @observes_provider_transport
    @primary_adapter
    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self._require_completion_binding()
        timeout = bounded_transport_timeout(
            self.timeout_seconds, request.timeout_seconds, label="Ollama"
        )
        encoded = self._encode_request(request)
        model = encoded.model
        assert isinstance(model, str)
        request_body, timeout = consume_transport(encoded, timeout)
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        http_request = Request(
            encoded.endpoint,
            data=request_body,
            headers=headers,
            method="POST",
        )

        builtin_opener = self._opener is urlopen
        if builtin_opener:
            assert self._safe_opener is not None
            open_response = self._safe_opener.open
        else:
            open_response = self._call_custom_opener
        outbound = verify_http_outbound(http_request, timeout)
        opened = False
        try:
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
                response_ctx = open_response(http_request, timeout=timeout)
                opened = True
                with response_ctx as response:
                    mark_provider_response_received()
                    body = read_bounded_http_body(
                        response,
                        request.max_response_bytes,
                        label="Ollama",
                    )
        except HTTPError as exc:
            mark_provider_response_received()
            rejected = outbound.direct_rejection(exc.code, opened=opened)
            failure = ProviderHTTPRejected if rejected else ProviderError
            with suppress(OSError):
                exc.close()
            raise failure(
                f"Ollama request failed with HTTP {exc.code}",
                transient=rejected and exc.code in {429, 503},
                retry_after_seconds=parse_retry_after_seconds(exc),
            ) from exc
        except ProviderError as exc:
            # Keep errors from an injected transport from reflecting a bearer
            # token supplied by the caller.  The built-in redirect error is
            # already generic, but this guard preserves that property for
            # custom openers too.
            rendered = str(exc)
            if self.api_key and (
                self.api_key in rendered
                or self.api_key.casefold() in rendered.casefold()
            ):
                raise ProviderError("Ollama request failed") from exc
            raise
        except (TimeoutError, URLError) as exc:
            cause = exc.reason if isinstance(exc, URLError) else exc
            if isinstance(cause, TimeoutError) or "timed out" in str(exc).lower():
                raise ProviderError("Ollama request timed out", transient=True) from exc
            transient = isinstance(exc, URLError) and urllib_error_is_transient(exc)
            raise ProviderError("Ollama request failed", transient=transient) from exc
        except (HTTPException, OSError) as exc:
            if "timed out" in str(exc).lower():
                raise ProviderError("Ollama request timed out", transient=True) from exc
            if isinstance(exc, ConnectionError):
                raise ProviderError("Ollama request failed", transient=True) from exc
            raise ProviderError("Ollama request failed") from exc
        except TypeError as exc:
            raise ProviderError("Ollama request failed") from exc

        require_model_response_clean(body, surface="model_response")
        try:
            body_text = body.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ProviderError("Ollama response was not valid UTF-8") from exc
        try:
            data = json.loads(body_text)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ProviderError("Ollama returned invalid JSON") from exc

        tokens = ollama_token_usage(data)
        if isinstance(data, dict):
            try:
                host = urlsplit(encoded.endpoint).hostname
            except ValueError:
                host = None
            observed_provider = (
                self.usage_provider
                if (
                    self.usage_provider == "cloud-ollama"
                    or host in {"localhost", "127.0.0.1", "::1"}
                )
                else None
            )
            report_provider_usage(
                model=data.get("model"),
                provider=observed_provider,
                tokens=tokens,
            )
            if data.get("error") is not None:
                raise ProviderError("Ollama response reported an error")

        _validate_completion(
            data,
            model=model,
            output_tokens=encoded.output_tokens,
            required=self.require_completion_metadata,
        )

        text = data.get("response") if isinstance(data, dict) else None
        if not isinstance(text, str) or not text.strip():
            raise ProviderError("Ollama response did not contain review text")
        try:
            validate_bounded_text(
                text,
                request.max_response_bytes,
                label="Ollama review response",
                allow_empty=False,
            )
        except ReviewInputError as exc:
            raise ProviderError(
                "Ollama review response exceeded the configured size limit"
            ) from exc

        revision = None
        observed = data.get("model") if isinstance(data, dict) else None
        if isinstance(observed, str) and observed.strip():
            observed = observed.strip()
            if observed != model:
                try:
                    validate_bounded_text(
                        observed,
                        request.limits.max_revision_bytes,
                        label="Ollama observed revision",
                        allow_empty=False,
                    )
                except ReviewInputError as exc:
                    raise ProviderError(
                        "Ollama observed revision exceeded the configured size limit"
                    ) from exc
                revision = observed

        return ProviderResponse(
            text=text,
            provider=self.name,
            model=model,
            limits=request.limits,
            revision=revision,
            token_usage=tokens,
            finish_reason="stop" if data.get("done_reason") == "stop" else None,
        )
