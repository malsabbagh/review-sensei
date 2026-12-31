"""Google Gemini text generation and destination-bound REST transport."""

from __future__ import annotations

import re
import ssl
from http.client import HTTPException, HTTPResponse
from typing import Any, TypeGuard
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import certifi

from ..decision_provider import canonical
from ..errors import ProviderError, ProviderHTTPRejected, ReviewInputError
from ..models import ProviderRequest, ProviderResponse
from ..outbound_privacy import require_model_response_clean
from ..provider_usage import (
    mark_provider_response_received,
    mark_provider_sent,
    normalize_usage,
    report_provider_usage,
    usage_counter,
)
from ..request_packing import (
    EncodedRequest,
    authorize_http_send,
    consume_transport,
    observes_provider_transport,
    primary_adapter,
    verify_http_outbound,
)
from ..review_decision_contract import strict_json
from ..stage_limits import (
    GENERATION_POLICY,
    StageLimits,
    output_limit,
    valid_tokens,
)
from .transport import (
    DestinationBoundHTTPSHandler,
    bounded_transport_timeout,
    parse_retry_after_seconds,
    read_bounded_body,
    response_read_deadline,
    urllib_error_is_transient,
)

GEMINI_HOST = "generativelanguage.googleapis.com"
GEMINI_BASE_URL = f"https://{GEMINI_HOST}/v1beta"


def valid_gemini_model(model: object) -> TypeGuard[str]:
    """A model ID occupies exactly one segment of the generateContent URL."""
    return (
        isinstance(model, str)
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", model) is not None
    )


def require_gemini_endpoint(base_url: str) -> None:
    if base_url not in (GEMINI_BASE_URL, GEMINI_BASE_URL + "/"):
        raise ReviewInputError("Gemini requires its fixed HTTPS endpoint")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new):
        fp.close()
        raise ProviderError("Gemini endpoint redirected")


class GeminiAPI:
    """Transport shared by the two native APIs. Each POST is one physical call."""

    def __init__(self, api_key: str | None) -> None:
        if not isinstance(api_key, str) or not re.fullmatch(r"[!-~]{1,4096}", api_key):
            raise ReviewInputError("Gemini credential is missing or invalid")
        self._key = api_key
        try:
            context = ssl.create_default_context(cafile=certifi.where())
        except OSError:
            raise ProviderError("Gemini TLS trust store unavailable") from None
        self._opener = build_opener(
            ProxyHandler({}),
            _NoRedirect(),
            DestinationBoundHTTPSHandler(
                context,
                expected_hostname=GEMINI_HOST,
                expected_port=443,
                label="Gemini",
            ),
        )

    def post(self, path: str, body: str | bytes, timeout: float, maximum: int) -> str:
        request = Request(
            f"{GEMINI_BASE_URL}/{path}",
            data=body.encode("utf-8") if isinstance(body, str) else body,
            headers={"Content-Type": "application/json", "x-goog-api-key": self._key},
            method="POST",
        )
        open_response = self._opener.open
        outbound = verify_http_outbound(request, timeout)
        opened = False
        try:
            timeout = authorize_http_send(outbound)
            with response_read_deadline(timeout, deadline_limit=outbound.deadline):
                mark_provider_sent(preauthorized=True)
                response_ctx = open_response(request, timeout=timeout)
                opened = True
                with response_ctx as response:
                    mark_provider_response_received()
                    if response.status != 200:
                        raise ProviderError("Gemini HTTP response was unsuccessful")
                    raw = read_bounded_body(response, maximum, label="Gemini response")
                    if isinstance(response, HTTPResponse) and response.length:
                        raise ProviderError("Gemini HTTP response was truncated")
                    return raw.decode("utf-8", errors="strict")
        except HTTPError as exc:
            mark_provider_response_received()
            exc.close()
            failure = ProviderError if opened else ProviderHTTPRejected
            raise failure(
                f"Gemini request failed with HTTP {exc.code}",
                transient=exc.code == 429 or 500 <= exc.code < 600,
                retry_after_seconds=parse_retry_after_seconds(exc),
            ) from None
        except URLError as exc:
            raise ProviderError(
                "Gemini request failed", transient=urllib_error_is_transient(exc)
            ) from None
        except (TimeoutError, ConnectionError):
            raise ProviderError(
                "Gemini transport unavailable", transient=True
            ) from None
        except (HTTPException, OSError, UnicodeError):
            raise ProviderError("Gemini response unavailable or incomplete") from None


def _blocked_by_rating(container: dict[str, Any]) -> bool:
    ratings = container.get("safetyRatings", [])
    return not isinstance(ratings, list) or any(
        not isinstance(rating, dict) or rating.get("blocked", False) is not False
        for rating in ratings
    )


def _review_text(response: dict[str, Any]) -> str:
    feedback = response.get("promptFeedback", {})
    candidates = response.get("candidates")
    if (
        not isinstance(feedback, dict)
        or "blockReason" in feedback
        or _blocked_by_rating(feedback)
        or not isinstance(candidates, list)
        or len(candidates) != 1
        or not isinstance(candidates[0], dict)
        or candidates[0].get("finishReason") != "STOP"
        or _blocked_by_rating(candidates[0])
    ):
        raise ProviderError("Gemini review was blocked or incomplete")
    content = candidates[0].get("content")
    if not isinstance(content, dict) or content.get("role", "model") != "model":
        raise ProviderError("Gemini review content is invalid")
    parts = content.get("parts")
    if not isinstance(parts, list):
        raise ProviderError("Gemini review parts are invalid")
    texts: list[str] = []
    for part in parts:
        if (
            not isinstance(part, dict)
            or part.keys() - {"text", "thought", "thoughtSignature"}
            or not isinstance(part.get("text"), str)
            or type(part.get("thought", False)) is not bool
        ):
            raise ProviderError("Gemini review part is not text")
        if not part.get("thought"):
            texts.append(part["text"])
    text = "".join(texts)
    if not text.strip():
        raise ProviderError("Gemini response did not contain review text")
    return text


class GeminiProvider:
    name = "gemini"
    base_url = GEMINI_BASE_URL
    model: str | None

    def __init__(
        self,
        *,
        model: str,
        api_key: str | None,
        base_url: str = GEMINI_BASE_URL,
        timeout_seconds: float = 120,
        max_output_tokens: int | None = GENERATION_POLICY.output_default(name),
        stage_limits: StageLimits = StageLimits(),
        allow_model_override: bool = True,
    ) -> None:
        require_gemini_endpoint(base_url)
        if not valid_gemini_model(model):
            raise ReviewInputError("Gemini requires a bare model ID")
        if max_output_tokens is not None and not valid_tokens(max_output_tokens):
            raise ReviewInputError("Gemini output token bound is invalid")
        self.model = model
        self.allow_model_override = allow_model_override
        self.stage_limits = stage_limits
        self.max_output_tokens = max_output_tokens
        self.timeout_seconds = bounded_transport_timeout(
            timeout_seconds, None, label="Gemini"
        )
        self._api = GeminiAPI(api_key)

    def _effective_model(self, request: ProviderRequest) -> str:
        model = (request.model if self.allow_model_override else None) or self.model
        if not valid_gemini_model(model) or len(model) > request.limits.max_model_bytes:
            raise ProviderError("Gemini review model ID is invalid")
        return model

    def encode_request(self, request: ProviderRequest) -> EncodedRequest:
        return self._encode_request(request, self._effective_model(request))

    def _encode_request(self, request: ProviderRequest, model: str) -> EncodedRequest:
        allowance = output_limit(self.max_output_tokens, request.max_output_tokens)
        config: dict[str, object] = {}
        if allowance is not None:
            config["maxOutputTokens"] = allowance
        if request.json_mode:
            config["responseMimeType"] = "application/json"
        payload = {
            "contents": [{"role": "user", "parts": [{"text": request.prompt}]}],
            "generationConfig": config,
        }
        return EncodedRequest(
            self.name,
            model,
            f"{GEMINI_BASE_URL}/models/{model}:generateContent",
            canonical(payload).encode("utf-8"),
            allowance,
            privacy_paths=(("contents", 0, "parts", 0, "text"),),
        )

    @observes_provider_transport
    @primary_adapter
    def complete(self, request: ProviderRequest) -> ProviderResponse:
        model = self._effective_model(request)
        timeout = bounded_transport_timeout(
            self.timeout_seconds, request.timeout_seconds, label="Gemini"
        )
        encoded = self._encode_request(request, model)
        output_limit = encoded.output_tokens
        body, timeout = consume_transport(encoded, timeout)
        raw = self._api.post(
            encoded.endpoint.removeprefix(GEMINI_BASE_URL + "/"),
            body,
            timeout,
            request.max_response_bytes,
        )
        require_model_response_clean(raw, surface="model_response")
        try:
            value = strict_json(raw)
            if not isinstance(value, dict):
                raise ProviderError("Gemini review response is invalid")
            observed = value.get("modelVersion")
            usage = value.get("usageMetadata")
            reported = usage if isinstance(usage, dict) else {}
            prompt_count = reported.get("promptTokenCount")
            output_count = reported.get("candidatesTokenCount")
            total_count = reported.get("totalTokenCount")
            thought_count = reported.get("thoughtsTokenCount")
            tokens = normalize_usage(
                prompt=prompt_count,
                output=output_count,
                total=total_count,
                cached=reported.get("cachedContentTokenCount"),
                reasoning=thought_count,
                reasoning_in_completion=False,
            )
            report_provider_usage(
                model=observed if valid_gemini_model(observed) else None,
                provider=self.name,
                tokens=tokens,
            )
            if "error" in value:
                raise ProviderError("Gemini review response is invalid")
            text = _review_text(value)
            if observed is not None and (
                not valid_gemini_model(observed)
                or (observed != model and not observed.startswith(model + "-"))
            ):
                raise ProviderError(
                    "Gemini review model version conflicts with the request"
                )
            if usage is not None and not isinstance(usage, dict):
                raise ProviderError("Gemini review usage is invalid")
            if any(
                count is not None and usage_counter(count) is None
                for count in (prompt_count, output_count, total_count)
            ) or (
                "thoughtsTokenCount" in reported
                and usage_counter(thought_count) is None
            ):
                raise ReviewInputError("provider-reported token count is invalid")
            if (
                tokens is not None
                and output_limit is not None
                and (tokens.completion_tokens or 0) + (tokens.reasoning_tokens or 0)
                > output_limit
            ):
                raise ProviderError("Gemini review exceeded its output token bound")
            return ProviderResponse(
                text=text,
                provider=self.name,
                model=model,
                revision=observed,
                observed_model=observed,
                token_usage=tokens,
                finish_reason="stop",
                limits=request.limits,
            )
        except (ReviewInputError, UnicodeError):
            raise ProviderError("Gemini review response is invalid") from None
