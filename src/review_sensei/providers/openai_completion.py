"""Bounded Chat Completions evidence. No response text is retained in diagnostics."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

from ..errors import ProviderError
from ..models import MAX_PROVIDER_TOKEN_COUNT, ProviderTokenUsage
from ..provider_usage import normalize_usage, report_provider_usage

_LOGGER = logging.getLogger(__name__)
_FINISH_REASONS = frozenset(
    {"stop", "length", "content_filter", "function_call", "tool_calls"}
)
_ERROR_CODES = frozenset(
    {
        "invalid_api_key",
        "insufficient_quota",
        "rate_limit_exceeded",
        "model_not_found",
        "context_length_exceeded",
        "unsupported_parameter",
        "unsupported_value",
        "invalid_request_error",
        "server_error",
    }
)


def _counter(value: object) -> int | None:
    return (
        value if type(value) is int and 0 <= value <= MAX_PROVIDER_TOKEN_COUNT else None
    )


def _valid_prompt_details(details: object, prompt: int) -> bool:
    if details is None:
        return True
    if not isinstance(details, dict):
        return False
    # Cache counts can overlap the input modalities. Check them independently.
    remaining = prompt
    for key in ("cached_tokens", "cache_write_tokens"):
        count = _counter(details.get(key, 0))
        if count is None or count > prompt:
            return False
    for key in ("audio_tokens", "image_tokens", "text_tokens"):
        count = _counter(details.get(key, 0))
        if count is None or count > remaining:
            return False
        remaining -= count
    return True


_FILTER_CATEGORIES = frozenset(
    {
        "hate",
        "sexual",
        "violence",
        "self_harm",
        "profanity",
        "jailbreak",
        "indirect_attack",
        "protected_material_text",
        "protected_material_code",
    }
)


def _clear_category(value: object) -> bool:
    return (
        isinstance(value, dict)
        and value.get("filtered") is False
        and type(value.get("detected", False)) is bool
        and isinstance(value.get("severity", ""), str)
    )


def _clear_filters(results: object) -> bool:
    if not isinstance(results, dict) or results.get("error") is not None:
        return False
    for key in _FILTER_CATEGORIES.intersection(results):
        if not _clear_category(results[key]):
            return False
    # Both a list and an aggregate with item details occur on gateways.
    blocks = results.get("custom_blocklists", [])
    if isinstance(blocks, dict):
        if "filtered" in blocks and not _clear_category(blocks):
            return False
        if "filtered" not in blocks and "details" not in blocks:
            return False
        blocks = blocks.get("details", [])
    if not isinstance(blocks, list) or not all(_clear_category(b) for b in blocks):
        return False
    # Unknown extensions may have their own shape, but never ignore an
    # explicit filtering signal. Only walk filter metadata, never review text.
    pending: list[Any] = [results]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            if node.get("filtered", False) is not False:
                return False
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return True


def _filter_blocks_review(data: dict[str, Any], choice: dict[str, Any]) -> bool:
    prompts = data.get("prompt_filter_results", [])
    # The adapter sends one Chat prompt. Multiple entries cannot be
    # assigned unambiguously, even when a gateway omits prompt_index.
    if not isinstance(prompts, list) or len(prompts) > 1:
        return True
    # Choice and response filters are optional. Each supplied prompt
    # entry, however, must include the result it is reporting.
    if any(
        not isinstance(item, dict)
        or _counter(item.get("prompt_index", 0)) != 0
        or "content_filter_results" not in item
        for item in prompts
    ):
        return True
    # An outer filtering decision cannot be cancelled by a clean category.
    # Inspect only metadata on these wrappers, never the generated text.
    envelopes = [data, choice, *prompts]
    message = choice.get("message")
    if isinstance(message, dict):
        envelopes.append(message)
    return any(
        item.get("filtered", False) is not False
        or item.get("error") is not None
        or (
            "content_filter_results" in item
            and not _clear_filters(item["content_filter_results"])
        )
        for item in envelopes
    )


def _has_text_budget(details: dict[str, Any], completion: int) -> bool:
    # Rejected predictions are billed, but never appear in the assistant text.
    remaining = completion
    for key in ("reasoning_tokens", "rejected_prediction_tokens", "audio_tokens"):
        count = _counter(details.get(key, 0))
        if count is None:
            return False
        remaining -= count
    # Accepted predictions already contribute to the returned text.
    text = _counter(details.get("text_tokens", remaining))
    accepted = _counter(details.get("accepted_prediction_tokens", 0))
    return (
        text is not None
        and 0 < text <= remaining
        and accepted is not None
        and accepted <= text
    )


def _incomplete(part: dict[str, Any]) -> bool:
    """A normal stop cannot override a nested report of incomplete output."""
    return (
        part.get("status", "completed") != "completed"
        or part.get("incomplete_details") is not None
    )


def http_status(value: object) -> int | None:
    return int(value) if isinstance(value, int) and 100 <= value <= 599 else None


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid JSON number")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Conflicting status or finish markers must not collapse to the last value.
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


@dataclass(slots=True)
class ChatEvidence:
    """One attempt. Keep only fixed categories, protocol enums and bounded counts."""

    status: int | None = None
    category: str = "transport"
    finish: str | None = None
    error_code: str | None = None
    tokens: ProviderTokenUsage | None = None
    reasoning_tokens: int | None = None
    expected_model: str | None = None
    output_limit: int | None = None
    observed_provider: str | None = None

    def warn(self) -> None:
        fields: dict[str, object] = {
            "category": self.category,
            "http_status": self.status,
            "finish_reason": self.finish,
            "error_code": self.error_code,
            "reasoning_tokens": self.reasoning_tokens,
        }
        if self.tokens is not None:
            fields.update(
                prompt_tokens=self.tokens.prompt_tokens,
                completion_tokens=self.tokens.completion_tokens,
                total_tokens=self.tokens.total_tokens,
            )
        _LOGGER.warning(
            "review-sensei: provider_diagnostic %s",
            json.dumps(
                {k: v for k, v in fields.items() if v is not None},
                sort_keys=True,
                separators=(",", ":"),
            ),
        )

    def _usage(self, raw: object) -> ProviderTokenUsage | None:
        if not isinstance(raw, dict):
            return None
        counts = ProviderTokenUsage(
            prompt_tokens=_counter(raw.get("prompt_tokens")),
            completion_tokens=_counter(raw.get("completion_tokens")),
            total_tokens=_counter(raw.get("total_tokens")),
        )
        if any(
            n is not None
            for n in (
                counts.prompt_tokens,
                counts.completion_tokens,
                counts.total_tokens,
            )
        ):
            self.tokens = counts
        details = raw.get("completion_tokens_details")
        if isinstance(details, dict):
            self.reasoning_tokens = _counter(details.get("reasoning_tokens"))
        inputs = raw.get("prompt_tokens_details")
        return normalize_usage(
            prompt=counts.prompt_tokens,
            output=counts.completion_tokens,
            total=counts.total_tokens,
            cached=inputs.get("cached_tokens") if isinstance(inputs, dict) else None,
            reasoning=self.reasoning_tokens,
            reasoning_in_completion=True,
        )

    def _usage_matches_text(self, raw: object, *, strict: bool) -> bool:
        """Validate reported counters without filling in missing local counts."""
        usage = self.tokens
        if usage is None or not isinstance(raw, dict):
            return False
        prompt = usage.prompt_tokens
        completion = usage.completion_tokens
        total = usage.total_tokens
        for key, value in (
            ("prompt_tokens", prompt),
            ("completion_tokens", completion),
            ("total_tokens", total),
        ):
            if value == 0 or (value is None and (strict or key in raw)):
                return False
        # Both the review prompt and its visible reply are nonempty.
        # Partial reports must still leave room for the missing component.
        if total is not None:
            if prompt is not None and completion is not None:
                if total != prompt + completion:
                    return False
            elif prompt is not None:
                if total <= prompt:
                    return False
                # Bound the missing component for validation only. The
                # returned usage still contains only reported counters.
                completion = total - prompt
            elif completion is not None:
                if total <= completion:
                    return False
                prompt = total - completion
            elif total < 2:
                return False
        if completion is not None and self.output_limit is not None:
            if completion > self.output_limit:
                return False
        inputs = raw.get("prompt_tokens_details")
        if inputs is not None and (
            prompt is None or not _valid_prompt_details(inputs, prompt)
        ):
            return False
        details = raw.get("completion_tokens_details")
        return details is None or (
            completion is not None
            and isinstance(details, dict)
            and _has_text_budget(details, completion)
        )

    def decode(self, body: bytearray) -> tuple[dict[str, Any], str]:
        self.category = "invalid_json"
        try:
            data = json.loads(
                body.decode("utf-8", errors="strict"),
                object_pairs_hook=_unique,
                parse_constant=_reject_constant,
            )
        except UnicodeDecodeError:
            raise ProviderError(
                "OpenAI-compatible response was not valid UTF-8"
            ) from None
        except (ValueError, RecursionError):
            raise ProviderError(
                "OpenAI-compatible response was not valid JSON"
            ) from None
        self.category = "invalid_envelope"
        if not isinstance(data, dict):
            raise ProviderError(
                "OpenAI-compatible response did not contain review text"
            )
        observed_usage = self._usage(data.get("usage"))
        report_provider_usage(
            model=data.get("model"),
            provider=self.observed_provider,
            tokens=observed_usage,
        )
        error = data.get("error")
        if error is not None:
            self.category = "provider_error"
            code = error.get("code") if isinstance(error, dict) else None
            if isinstance(code, str) and code in _ERROR_CODES:
                self.error_code = code
            raise ProviderError("OpenAI-compatible response reported an error")
        incomplete = _incomplete(data)
        choices = data.get("choices")
        if (
            not isinstance(choices, list)
            or len(choices) != 1
            or not isinstance(choices[0], dict)
        ):
            if incomplete:
                self.category = "incomplete_generation"
                raise ProviderError("OpenAI-compatible generation was incomplete")
            raise ProviderError(
                "OpenAI-compatible response did not contain review text"
            )
        choice = choices[0]
        # We request one choice. Never substitute a different choice,
        # even if the response includes only one complete-looking message.
        if _counter(choice.get("index", 0)) != 0:
            raise ProviderError("Chat completion returned an unexpected choice index")
        # A complete-looking message can accompany a streaming fragment.
        # Omitted metadata remains compatible, but contradictory markers do not.
        if (
            data.get("object", "chat.completion") != "chat.completion"
            or data.get("stream", False) is not False
            or "delta" in choice
        ):
            self.category = "incomplete_generation"
            raise ProviderError("Chat review requires a non-streaming completion")
        if "finish_reason" in choice:
            finish = choice["finish_reason"]
            self.finish = (
                finish
                if isinstance(finish, str) and finish in _FINISH_REASONS
                else "unknown"
            )
        message = choice.get("message")
        # Only the local compatibility mode accepts missing completion metadata.
        strict = self.expected_model is not None
        # Local gateways may omit the role, but an explicit role must
        # identify the assistant in both modes.
        require_assistant = strict or (isinstance(message, dict) and "role" in message)
        if require_assistant and (
            not isinstance(message, dict) or message.get("role") != "assistant"
        ):
            raise ProviderError("Chat completion requires an assistant message")
        if isinstance(message, dict):
            tools = message.get("tool_calls")
            function = message.get("function_call")
            refusal = message.get("refusal")
            # In text reviews, null or an absent field means no action.
            # An empty tool list is also valid. False, zero and empty objects
            # must not be interpreted as affirmative completion evidence.
            has_calls = tools not in (None, []) or function is not None
            refused = refusal is not None
        else:
            has_calls = refused = False
        if (
            self.finish not in {None, "stop"}
            or (strict and self.finish != "stop")
            or incomplete
            or _incomplete(choice)
            or choice.get("error") is not None
            or _filter_blocks_review(data, choice)
            or has_calls
            or (isinstance(message, dict) and _incomplete(message))
        ):
            self.category = "incomplete_generation"
            raise ProviderError("OpenAI-compatible generation was incomplete")
        if refused:
            self.category = "refusal"
            raise ProviderError("OpenAI-compatible response was refused")
        if strict and data.get("model") != self.expected_model:
            self.category = "model_mismatch"
            raise ProviderError("Chat completion model does not match the request")
        if not self._usage_matches_text(data.get("usage"), strict=strict):
            if strict:
                self.category = "invalid_usage"
                raise ProviderError("Chat completion token accounting is invalid")
            self.tokens = None
        text = message.get("content") if isinstance(message, dict) else None
        if not isinstance(text, str) or not text.strip():
            self.category = "empty_content"
            raise ProviderError(
                "OpenAI-compatible response did not contain review text"
            )
        self.category = "invalid_response"
        return data, text
