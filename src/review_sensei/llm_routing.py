"""Explicit provider/model route selection, before any transport or key lookup."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
from types import MappingProxyType
from typing import Any, Literal, Protocol, cast
from urllib.parse import urlsplit

from .budgets import COMPLETE_TEXT_CONTRACT, ProviderCapabilities
from .errors import ProviderError, ReviewInputError
from .llm_capability_data import known_first_party_chat_models
from .provider_usage import usage_identifier
from .stage_limits import (
    GENERATION_POLICY,
    LIMIT_FIELDS,
    TIMEOUT_SECONDS_CEILING,
    StageLimits,
    valid_stage_value,
    valid_tokens,
)

SHARED_ROUTING_FILENAME = ".sensei.yml"
OPTION_ID = re.compile(r"[a-z][a-z0-9._-]{0,63}\Z")
# Stage.id is up to 64 characters. The routing namespace is additional.
STAGE_ID = re.compile(r"(?:primary-[a-z0-9][a-z0-9._-]{0,63}|[a-z][a-z0-9._-]{0,63})\Z")
_TOOLS = frozenset({"manager", "code", "qa", "review"})


class LLMRouteError(ReviewInputError):
    """An explicitly selected LLM route cannot run (no provider was called)."""

    def __init__(self, diagnostic: str, message: str) -> None:
        super().__init__(f"{diagnostic}: {message}", diagnostic=diagnostic)


def stage_suffix(stage_id: str) -> str:
    if not isinstance(stage_id, str) or not STAGE_ID.fullmatch(stage_id):
        raise LLMRouteError("llm_route_invalid_stage", "expected a registered stage ID")
    return re.sub(r"[^A-Z0-9]", "_", stage_id.upper())


def validate_stage_ids(stage_ids: Iterable[str]) -> None:
    names: dict[str, str] = {}
    for stage_id in stage_ids:
        suffix = stage_suffix(stage_id)
        if suffix in names and names[suffix] != stage_id:
            raise LLMRouteError(
                "llm_route_invalid_stage",
                "registered stage IDs collide after normalization",
            )
        names[suffix] = stage_id


@dataclass(frozen=True)
class RouteValue:
    value: str
    source: str
    detail: str


@dataclass(frozen=True)
class RouteLayer:
    provider: RouteValue | None = None
    model: RouteValue | None = None
    reasoning: RouteValue | None = None
    provider_options: Mapping[str, Mapping[str, object]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    options_source: tuple[str, str] | None = None
    limits: StageLimits = field(default_factory=StageLimits)


@dataclass(frozen=True)
class SharedRoutes:
    common: RouteLayer = field(default_factory=RouteLayer)
    review: RouteLayer = field(default_factory=RouteLayer)
    review_stages: Mapping[str, RouteLayer] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def layers(self, stage: str | None) -> tuple[RouteLayer, ...]:
        stages = () if stage is None else (self.review_stages.get(stage, RouteLayer()),)
        return (*stages, self.review, self.common)


def _fields(value: object, allowed: set[str] | frozenset[str], path: str) -> dict:
    if not isinstance(value, dict) or any(key not in allowed for key in value):
        raise LLMRouteError("llm_route_invalid_config", f"invalid fields at {path}")
    return value


def parse_limits(
    values: Mapping[str, object],
    *,
    source: str,
    text: bool = False,
) -> StageLimits:
    """Validate ordinary values before dispatch, without interpreting provider options."""
    parsed: dict[str, int | float | str] = {}
    sources: list[tuple[str, str]] = []
    for name in LIMIT_FIELDS:
        if name not in values:
            continue
        raw = values[name]
        detail = (
            "--" + name.replace("_", "-")
            if source == "invocation"
            else f"{source}_{name.upper()}"
            if text
            else f"{source}.{name}"
        )

        def invalid(detail: str = detail, name: str = name) -> LLMRouteError:
            return LLMRouteError(
                "llm_route_invalid_config", f"invalid {name} allowance at {detail}"
            )

        if text and isinstance(raw, str):
            raw = raw.strip()
            if name == "timeout_seconds":
                try:
                    raw = float(raw)
                except (ValueError, OverflowError):
                    raise invalid() from None
            elif re.fullmatch(r"[0-9]{1,16}", raw):
                raw = int(raw)
        if not valid_stage_value(name, raw):
            raise invalid()
        assert isinstance(raw, (str, int, float))
        # An explicit timeout historically accepts any representable platform
        # duration. Configured policy keeps its own narrower ceiling.
        if (
            name == "timeout_seconds"
            and source != "invocation"
            and float(raw) > TIMEOUT_SECONDS_CEILING
        ):
            raise invalid()
        parsed[name] = float(raw) if name == "timeout_seconds" else raw
        sources.append((name, detail))
    return StageLimits(**cast(dict[str, Any], parsed), sources=tuple(sources))


def resolve_limits(
    layers: tuple[RouteLayer, ...], *, backend: str, default_timeout: float | None
) -> StageLimits:
    """Independent fields inherit separately, including across provider changes."""
    output = GENERATION_POLICY.output_default(backend)
    defaults = StageLimits(
        max_output_tokens=output,
        timeout_seconds=default_timeout,
        sources=(
            (
                "max_output_tokens",
                "packaged generation_policy.default_output_tokens"
                if output is not None
                else "packaged provider default",
            ),
            ("timeout_seconds", "packaged transport timeout"),
        ),
    )
    selected: dict[str, Any] = {}
    sources: list[tuple[str, str]] = []
    for name in LIMIT_FIELDS:
        limits = next(
            (
                layer.limits
                for layer in layers
                if getattr(layer.limits, name) is not None
            ),
            defaults,
        )
        selected[name] = getattr(limits, name)
        if limits.source(name):
            sources.append((name, limits.source(name)))
    resolved = StageLimits(**selected, sources=tuple(sources))
    # A fixture has no generation wire. Keep explicit unsupported options invalid.
    if (
        resolved.wire_output_tokens is None
        and backend not in GENERATION_POLICY.optional_output_field
        and (backend != "fixture" or resolved.max_output_tokens is not None)
    ):
        raise LLMRouteError(
            "llm_route_incompatible",
            "selected adapter does not allow an omitted output field",
        )
    if (
        resolved.context_output_reserve_tokens is not None
        and resolved.wire_output_tokens is not None
        and resolved.context_output_reserve_tokens < resolved.wire_output_tokens
    ):
        raise LLMRouteError(
            "llm_route_incompatible",
            "context output reserve is below the selected wire allowance",
        )
    return resolved


def _shared_layer(value: object, path: str) -> RouteLayer:
    fields = _fields(
        value,
        {"provider", "model", "reasoning", "provider_options", *LIMIT_FIELDS},
        path,
    )

    def field_value(name: str) -> RouteValue | None:
        if name not in fields:
            return None
        raw = fields[name]
        if not isinstance(raw, str) or not raw.strip():
            raise LLMRouteError(
                "llm_route_invalid_config", f"{path}.{name} must be a nonempty string"
            )
        return RouteValue(
            raw.strip(), "shared configuration file", f".sensei.yml {path}.{name}"
        )

    return RouteLayer(
        field_value("provider"),
        field_value("model"),
        field_value("reasoning"),
        parse_provider_options(fields.get("provider_options", {})),
        ("shared configuration file", f".sensei.yml {path}.provider_options"),
        parse_limits(fields, source=f".sensei.yml {path}"),
    )


def parse_shared_routes(document: object) -> SharedRoutes:
    root = _fields(document, {"schema", "llm"}, ".sensei.yml")
    if type(root.get("schema")) is not int or root["schema"] != 1:
        raise LLMRouteError(
            "llm_route_invalid_config", ".sensei.yml requires schema: 1"
        )
    llm = _fields(root.get("llm", {}), {"default", "tools"}, "llm")
    common = _shared_layer(llm.get("default", {}), "llm.default")
    tools = _fields(llm.get("tools", {}), _TOOLS, "llm.tools")
    review = RouteLayer()
    review_stages: dict[str, RouteLayer] = {}
    for tool, raw in tools.items():
        path = f"llm.tools.{tool}"
        fields = _fields(raw, {"default", "stages"}, path)
        default = _shared_layer(fields.get("default", {}), f"{path}.default")
        stages = fields.get("stages", {})
        if not isinstance(stages, dict):
            raise LLMRouteError(
                "llm_route_invalid_config", f"{path}.stages must be a mapping"
            )
        validate_stage_ids(stages)
        for stage, raw_route in stages.items():
            route = _shared_layer(raw_route, f"{path}.stages.{stage}")
            if tool == "review":
                review_stages[stage] = route
        if tool == "review":
            review = default
    return SharedRoutes(common, review, MappingProxyType(review_stages))


def _env_keys(stage: str | None) -> tuple[str, ...]:
    prefix = () if stage is None else (f"SENSEI_REVIEW_{stage_suffix(stage)}",)
    aliases = ("REVIEWSENSEI",) if stage == "primary" else ()
    return (*prefix, *aliases, "SENSEI_REVIEW", "SENSEI")


def review_route_environment_names(stage: str = "primary") -> frozenset[str]:
    """Enumerate the exact ordinary settings needed for this role."""
    return frozenset(
        f"{prefix}_{name}"
        for prefix in _env_keys(stage)
        for name in (
            ("PROVIDER", "MODEL")
            if prefix == "REVIEWSENSEI"
            else (
                "PROVIDER",
                "MODEL",
                "REASONING",
                *(field.upper() for field in LIMIT_FIELDS),
            )
        )
    )


def review_environment_layers(
    environment: Mapping[str, str], stage: str
) -> tuple[RouteLayer, ...]:
    def route(prefix: str) -> RouteLayer:
        def value(name: str) -> RouteValue | None:
            key = f"{prefix}_{name}"
            text = environment.get(key, "").strip()
            return RouteValue(text, "environment variable", key) if text else None

        return RouteLayer(
            value("PROVIDER"),
            value("MODEL"),
            value("REASONING") if prefix != "REVIEWSENSEI" else None,
            limits=parse_limits(
                {
                    name: setting.value
                    for name in LIMIT_FIELDS
                    if (setting := value(name.upper()))
                },
                source=prefix,
                text=True,
            )
            if prefix != "REVIEWSENSEI"
            else StageLimits(),
        )

    layers = tuple(route(prefix) for prefix in _env_keys(stage))
    if stage != "primary":
        return layers
    scoped, legacy, *broader = layers
    for canonical, alias in (
        (scoped.provider, legacy.provider),
        (scoped.model, legacy.model),
    ):
        if canonical and alias and canonical.value != alias.value:
            raise LLMRouteError(
                "llm_route_conflict",
                f"conflicting {canonical.detail} and {alias.detail}",
            )
    return (
        RouteLayer(
            scoped.provider or legacy.provider,
            scoped.model or legacy.model,
            scoped.reasoning,
            limits=scoped.limits,
        ),
        *broader,
    )


def resolve_route(
    layers: tuple[RouteLayer, ...], *, stage: str
) -> tuple[RouteValue, RouteValue]:
    provider_pick = next(
        (
            (i, layer.provider)
            for i, layer in enumerate(layers)
            if layer.provider is not None
        ),
        None,
    )
    model_pick = next(
        ((i, layer.model) for i, layer in enumerate(layers) if layer.model is not None),
        None,
    )
    if provider_pick is None:
        raise LLMRouteError(
            "llm_route_unconfigured", f"{stage}: configure an explicit provider"
        )
    provider_index, provider = provider_pick
    assert provider is not None
    if provider.value.casefold() == "fixture":
        # Explicit test-only routes must not acquire a live model from lower
        # repository/environment layers. This identifier does not send a call.
        model = layers[provider_index].model or RouteValue(
            "fixture-v1", "fixture", "explicit fixture"
        )
        return provider, model
    if model_pick is None:
        raise LLMRouteError(
            "llm_route_unconfigured", f"{stage}: configure an explicit model"
        )
    model_index, model = model_pick
    assert model is not None
    if model_index > provider_index:
        # A lower-layer model is explicitly associated with the nearest
        # provider at or below that layer, not with an unrelated new provider.
        associated = next(
            (
                layer.provider
                for layer in layers[model_index:]
                if layer.provider is not None
            ),
            None,
        )
        if associated and associated.value.casefold() != provider.value.casefold():
            raise LLMRouteError(
                "llm_route_incompatible",
                f"{stage}: provider override requires a compatible explicit model",
            )
    # An exact known first-party model must not be reinterpreted as an
    # Ollama route. Unknown custom names are not classified by prefix.
    if (
        provider.value.casefold()
        in {
            "cloud-ollama",
            "local-ollama",
        }
        and model.value.casefold() in known_first_party_chat_models()
    ):
        raise LLMRouteError(
            "llm_route_incompatible",
            f"{stage}: an OpenAI model is incompatible with the selected Ollama backend",
        )
    return provider, model


def options_apply_to_route(
    layers: tuple[RouteLayer, ...], index: int, *, backend: str, model: str
) -> bool:
    """Apply standalone preferences or exact pair-bound options, not stale ones."""
    origin = layers[index]
    if origin.provider is None and origin.model is None:
        return True
    lower = layers[index:]
    origin_provider = next(
        (row.provider for row in lower if row.provider is not None), None
    )
    origin_model = next((row.model for row in lower if row.model is not None), None)
    return (
        origin_provider is None or origin_provider.value.casefold() == backend
    ) and (origin_model is None or origin_model.value == model)


def parse_provider_options(raw: object) -> Mapping[str, Mapping[str, object]]:
    """Read a bounded provider-keyed configuration map without forwarding it."""
    if not isinstance(raw, dict) or len(raw) > 16:
        raise LLMRouteError(
            "llm_route_invalid_config", "provider_options must be a mapping"
        )
    out: dict[str, Mapping[str, object]] = {}
    for provider, values in raw.items():
        if not isinstance(provider, str) or not OPTION_ID.fullmatch(provider):
            raise LLMRouteError(
                "llm_route_invalid_config", "invalid provider_options scope"
            )
        if (
            not isinstance(values, dict)
            or len(values) > 16
            or any(
                not isinstance(key, str)
                or not OPTION_ID.fullmatch(key)
                or type(value) not in (str, bool, int)
                for key, value in values.items()
            )
        ):
            raise LLMRouteError(
                "llm_route_invalid_config", "invalid provider_options fields"
            )
        out[provider] = MappingProxyType(dict(values))
    return MappingProxyType(out)


def parse_invocation_provider_options(value: str) -> Mapping[str, Mapping[str, object]]:
    def unique_pairs(rows: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(rows)
        if len(result) != len(rows):
            raise ValueError("duplicate option")
        return result

    if len(value.encode("utf-8")) > 4096:
        raise LLMRouteError(
            "llm_route_invalid_config", "--provider-options is too large"
        )
    try:
        parsed = json.loads(value, object_pairs_hook=unique_pairs)
    except (ValueError, RecursionError) as exc:
        raise LLMRouteError(
            "llm_route_invalid_config", "--provider-options requires unique-key JSON"
        ) from exc
    return parse_provider_options(parsed)


@dataclass(frozen=True)
class TransportRequest:
    """Credential-free selection supplied explicitly by the embedding product."""

    provider: str
    model: str
    transport: Literal["api", "native-cli"]
    endpoint_profile: str
    origin: str
    options: tuple[tuple[str, str | int | bool], ...] = ()
    required: tuple[str, ...] = ()
    schema: str = "review-sensei.transport-request/1"

    def __post_init__(self) -> None:
        if (
            self.schema != "review-sensei.transport-request/1"
            or self.transport not in ("api", "native-cli")
            or not all(
                isinstance(value, str) and OPTION_ID.fullmatch(value)
                for value in (self.provider, self.endpoint_profile, self.origin)
            )
            or usage_identifier(self.model) is None
            or len(self.options) > 16
            or tuple(sorted(dict(self.options).items())) != self.options
            or any(
                not OPTION_ID.fullmatch(key)
                or type(value) not in (str, int, bool)
                or isinstance(value, str)
                and usage_identifier(value) is None
                for key, value in self.options
            )
            or len(self.required) > 16
            or tuple(sorted(set(self.required))) != self.required
            or any(not OPTION_ID.fullmatch(value) for value in self.required)
        ):
            raise LLMRouteError(
                "transport_request_invalid", "invalid transport request"
            )


def _public_transport_options(request: TransportRequest, endpoint: str) -> bool:
    """Check the product's allowed route controls before calling an adapter."""
    if not request.options:
        return True
    options = dict(request.options)
    json_mode = options.pop("json_mode", True)
    if type(json_mode) is not bool:
        return False
    effort = options.pop("reasoning_effort", None)
    if request.transport == "native-cli":
        from .providers.native_cli import native_cli_effort

        if not json_mode or request.provider not in {"codex", "muse-cli"} or options:
            return False
        if effort is None:
            return True
        if not isinstance(effort, str):
            return False
        try:
            native_cli_effort(request.provider, request.model, effort, {})
        except ProviderError:
            return False
        return True

    if request.provider not in {
        "ollama",
        "gemini",
        "openai",
        "openai-compatible",
        "openrouter",
    }:
        return False
    output = options.pop("max_output_tokens", None)
    if output is not None and not valid_tokens(output):
        return False
    if effort is not None:
        from .providers.openai_compatible import supports_first_party_chat_endpoint
        from .providers.openai_reasoning import openai_chat_reasoning_effort

        if request.provider not in {"openai", "openai-compatible"}:
            return False
        try:
            openai_chat_reasoning_effort(
                model=request.model,
                first_party=supports_first_party_chat_endpoint(endpoint),
                reasoning=None,
                provider_options={"reasoning_effort": effort},
            )
        except (ReviewInputError, ValueError):
            return False
    if request.provider == "openrouter" and "upstream" in options:
        from .providers.openrouter import OpenRouterRoutingPolicy

        upstream = options.pop("upstream")
        if not isinstance(upstream, str):
            return False
        try:
            OpenRouterRoutingPolicy(upstream_provider=upstream)
        except ValueError:
            return False
    return not options


def _valid_native_destination(endpoint: str, transport: str) -> bool:
    """Validate the bounded endpoint before consulting transport compatibility."""
    if (
        not isinstance(endpoint, str)
        or not 0 < len(endpoint) <= 1024
        or any(not 33 <= ord(char) <= 126 for char in endpoint)
    ):
        return False

    allowed_schemes = {"http", "https"} if transport == "api" else {"native-cli"}
    try:
        parts = urlsplit(endpoint)
        return (
            parts.scheme in allowed_schemes
            and bool(parts.hostname)
            and parts.username is None
            and parts.password is None
            and not parts.query
            and not parts.fragment
            # Accessing .port validates its numeric range. A bare colon
            # also parses as None, so distinguish it from an absent port.
            and (parts.port is not None or not parts.netloc.endswith(":"))
        )
    except ValueError:
        return False


@dataclass(frozen=True)
class NativeTransportPolicy:
    """Exact route selected and approved by native, credential-free configuration."""

    selection: TransportRequest
    endpoint: str = field(repr=False)
    capabilities: frozenset[str] = frozenset()
    token_policy: ProviderCapabilities | None = None

    def resolve(
        self,
        request: TransportRequest,
        *,
        adapter: RouteCompatibility | None = None,
    ) -> str:
        """Resolve before constructing a credential-bearing provider."""
        selection = self.selection
        required = tuple(sorted(set(selection.required).union(request.required)))
        if (
            replace(request, required=()) != replace(selection, required=())
            or any(
                type(requested_value) is not type(selected_value)
                for (_, requested_value), (_, selected_value) in zip(
                    request.options, selection.options, strict=True
                )
            )
            or not set(required) <= self.capabilities
        ):
            raise LLMRouteError(
                "transport_route_denied",
                "route or capability differs from native policy",
            )
        if not _valid_native_destination(self.endpoint, request.transport):
            raise LLMRouteError(
                "transport_route_denied", "unsupported native destination"
            )
        if not (
            _public_transport_options(selection, self.endpoint)
            and _public_transport_options(request, self.endpoint)
        ):
            raise LLMRouteError(
                "transport_route_denied", "unsupported native transport options"
            )
        if "token-limit" in required and (
            self.token_policy is None or not self.token_policy.qualified
        ):
            raise LLMRouteError(
                "transport_route_denied", "native token limit is unqualified"
            )
        if self.token_policy is not None:
            self.token_policy.require_identity(
                provider_name=request.provider,
                model=request.model,
                endpoint=self.endpoint,
                completion_contract=COMPLETE_TEXT_CONTRACT,
            )
        if required != request.required:
            request = replace(request, required=required)
        if adapter is not None:
            try:
                compatible = adapter.is_compatible(request) is True
            except Exception:
                compatible = False
            if not compatible:
                raise LLMRouteError(
                    "transport_route_denied", "adapter compatibility unavailable"
                )
        return sha256(
            json.dumps(
                dict(
                    request=asdict(request),
                    endpoint=self.endpoint,
                    capabilities=sorted(self.capabilities),
                    limits=self.token_policy and asdict(self.token_policy),
                ),
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode()
        ).hexdigest()


class RouteCompatibility(Protocol):
    """Optional host-selected adapter checks the public selection only."""

    def is_compatible(self, request: TransportRequest) -> bool: ...
