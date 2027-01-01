from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from ..errors import ProviderError
from ..stage_limits import GENERATION_POLICY, StageLimits
from .base import ReviewProvider, validate_provider_contract
from .fixture import FixtureProvider
from .gemini import GEMINI_BASE_URL, GeminiProvider
from .native_cli import (
    NATIVE_CLI_BACKENDS,
    NativeCLIBinding,
    NativeCLIProvider,
    native_cli_endpoint,
)
from .ollama import OllamaProvider
from .ollama_cli import OLLAMA_CLI, OllamaCLIProvider
from .openai_compatible import (
    DEFAULT_OPENAI_BASE_URL,
    OPENAI_CHAT_BACKENDS,
    OpenAICompatibleProvider,
)
from .openrouter import (
    DEFAULT_OPENROUTER_BASE_URL,
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from .profiles import ProviderProfile, get_provider_profile


def profile_limits(limits: StageLimits, profile: ProviderProfile) -> StageLimits:
    """Keep profile bounds identical in previews, planning and execution."""
    sources = dict(limits.sources)
    for name in ("timeout_seconds", "max_output_tokens"):
        if limits.explicit(name):
            if getattr(limits, name) != getattr(profile, name):
                raise ProviderError(
                    f"llm_route_incompatible: provider profile {name} cannot be overridden"
                )
        else:
            sources[name] = f"packaged profile {profile.name}"
    if (
        limits.context_output_reserve_tokens is not None
        and limits.context_output_reserve_tokens < profile.max_output_tokens
    ):
        raise ProviderError(
            "llm_route_incompatible: context output reserve is below the profile allowance"
        )
    return replace(
        limits,
        timeout_seconds=profile.timeout_seconds,
        max_output_tokens=profile.max_output_tokens,
        sources=tuple(sources.items()),
    )


@dataclass(frozen=True)
class ProviderSettings:
    name: str
    model: str | None = None
    base_url: str | None = None
    api_key: str | None = None
    fixture_response: Path | None = None
    timeout_seconds: float | None = None
    max_output_tokens: int | None = None
    profile: str | None = None
    freeze_model: bool = False
    reasoning_effort: str | None = None
    allow_custom_endpoint: bool = False
    openrouter_policy: OpenRouterRoutingPolicy | None = None
    stage_limits: StageLimits = StageLimits()
    require_chat_metadata: bool = False
    native_cli_binding: NativeCLIBinding | None = None

    def with_limits(self, limits: StageLimits) -> ProviderSettings:
        """Apply route limits without displacing an immutable profile's policy."""
        if self.profile:
            limits = profile_limits(limits, get_provider_profile(self.profile))
            return replace(self, stage_limits=limits)
        return replace(
            self,
            max_output_tokens=limits.wire_output_tokens
            if limits.max_output_tokens is not None
            else self.max_output_tokens,
            timeout_seconds=limits.timeout_seconds
            if limits.timeout_seconds is not None
            else self.timeout_seconds,
            stage_limits=limits,
        )

    @property
    def wire_output_tokens(self) -> int | None:
        if self.max_output_tokens is not None or self.profile is not None:
            return self.max_output_tokens
        if self.stage_limits.max_output_tokens is not None:
            return self.stage_limits.wire_output_tokens
        return GENERATION_POLICY.output_default(self.name.strip().lower())

    @classmethod
    def for_profile(
        cls,
        profile: str,
        *,
        model: str,
        api_key: str | None = None,
        reasoning_effort: str | None = None,
    ) -> "ProviderSettings":
        """Build settings from a named profile without reading the environment."""

        selected = get_provider_profile(profile)
        if not isinstance(model, str) or not model.strip():
            raise ProviderError("llm_route_unconfigured: configure an explicit model")
        if selected.requires_api_key and (
            not isinstance(api_key, str) or not api_key.strip()
        ):
            raise ProviderError(
                f"provider profile '{selected.name}' requires an explicit API key"
            )
        if selected.provider == "openrouter":
            if selected.openrouter_policy is None:
                raise ProviderError(
                    f"provider profile '{selected.name}' requires an OpenRouter "
                    "routing policy"
                )
        elif selected.openrouter_policy is not None:
            raise ProviderError(
                f"provider profile '{selected.name}' must not declare openrouter_policy"
            )
        if not selected.requires_api_key and api_key is not None:
            raise ProviderError(
                f"provider profile '{selected.name}' does not accept an API key"
            )
        return cls(
            name=selected.provider,
            model=model,
            reasoning_effort=reasoning_effort,
            base_url=selected.base_url,
            api_key=api_key,
            timeout_seconds=selected.timeout_seconds,
            max_output_tokens=selected.max_output_tokens,
            profile=selected.name,
            openrouter_policy=selected.openrouter_policy,
        )


ProviderFactory = Callable[[ProviderSettings], ReviewProvider]


class ProviderRegistry:
    """Explicit provider factory registry for future adapters."""

    def __init__(self) -> None:
        self._factories: dict[str, ProviderFactory] = {}

    def register(self, name: str, factory: ProviderFactory) -> None:
        normalized = name.strip().lower()
        if not normalized:
            raise ValueError("provider name must be non-empty")
        self._factories[normalized] = factory

    def create(self, settings: ProviderSettings) -> ReviewProvider:
        return self._create(settings, stage_routed=False)

    def create_for_stage(self, settings: ProviderSettings) -> ReviewProvider:
        return self._create(settings, stage_routed=True)

    def _create(
        self, settings: ProviderSettings, *, stage_routed: bool
    ) -> ReviewProvider:
        name = settings.name.strip().lower()
        if (
            settings.reasoning_effort is not None
            and name not in OPENAI_CHAT_BACKENDS
            and name not in NATIVE_CLI_BACKENDS
            and name != OLLAMA_CLI
        ):
            raise ProviderError(
                "llm_route_incompatible: adapter does not declare reasoning support"
            )
        if name != "fixture" and (
            not isinstance(settings.model, str) or not settings.model.strip()
        ):
            raise ProviderError("llm_route_unconfigured: configure an explicit model")
        if settings.profile is not None:
            profile = get_provider_profile(settings.profile)
            if settings.allow_custom_endpoint:
                raise ProviderError(
                    "allow_custom_endpoint cannot be used with a named provider profile"
                )
            if settings.name.strip().lower() != profile.provider:
                raise ProviderError(
                    "provider profile and provider name must select the same adapter"
                )
            if profile.requires_api_key and (
                not isinstance(settings.api_key, str) or not settings.api_key.strip()
            ):
                raise ProviderError(
                    f"provider profile '{profile.name}' requires an explicit API key"
                )
            if not profile.requires_api_key and settings.api_key is not None:
                raise ProviderError(
                    f"provider profile '{profile.name}' does not accept an API key"
                )
            # A named profile is an immutable routing and budget policy.  None
            # means that the caller omitted a value; every explicit value must
            # match the canonical profile before the settings are replaced by
            # the profile's complete, canonical values below.  The only allowed
            # model values are the profile default and its declared per-stage
            # models; this is not a generic override or failover path.  Run-level
            # ``settings.model`` may select one of those declared models for the
            # default provider; per-stage model selection is owned exclusively by
            # ``bind_stage_providers`` through ``create(..., _stage_routed=True)``.
            allowed_models = profile.allowed_models()
            if settings.model is not None and settings.model not in allowed_models:
                raise ProviderError("provider profile model cannot be overridden")
            if (
                settings.model is not None
                and settings.model != profile.model
                and not stage_routed
            ):
                raise ProviderError(
                    "provider profile per-stage models must be selected through "
                    "stage routing"
                )
            if settings.base_url is not None and settings.base_url != profile.base_url:
                raise ProviderError("provider profile endpoint cannot be overridden")
            if (
                settings.timeout_seconds is not None
                and settings.timeout_seconds != profile.timeout_seconds
            ):
                raise ProviderError("provider profile timeout cannot be overridden")
            if (
                settings.max_output_tokens is not None
                and settings.max_output_tokens != profile.max_output_tokens
            ):
                raise ProviderError(
                    "provider profile output budget cannot be overridden"
                )
            if (
                settings.openrouter_policy is not None
                and settings.openrouter_policy != profile.openrouter_policy
            ):
                raise ProviderError(
                    "provider profile routing policy cannot be overridden"
                )
            settings = replace(
                settings,
                name=profile.provider,
                base_url=profile.base_url,
                timeout_seconds=profile.timeout_seconds,
                max_output_tokens=profile.max_output_tokens,
                profile=profile.name,
                allow_custom_endpoint=False,
                openrouter_policy=profile.openrouter_policy,
            )
        name = settings.name.strip().lower()
        if name == "openrouter" and settings.profile is None:
            if not isinstance(settings.openrouter_policy, OpenRouterRoutingPolicy):
                raise ProviderError("openrouter provider requires a routing policy")
            # ProviderSettings is trusted explicit configuration. Canonical YAML
            # and legacy CLI callers resolve their policy before this boundary;
            # ambient environment must not replace or veto that selected policy.
        try:
            factory = self._factories[name]
        except KeyError as exc:
            available = ", ".join(sorted(self._factories)) or "none"
            raise ProviderError(
                f"Unknown provider '{settings.name}'. Available providers: {available}"
            ) from exc
        return validate_provider_contract(factory(settings))


def _required_live_model(settings: ProviderSettings) -> str:
    if not isinstance(settings.model, str) or not settings.model.strip():
        raise ProviderError("llm_route_unconfigured: configure an explicit model")
    return settings.model


def default_registry() -> ProviderRegistry:
    registry = ProviderRegistry()

    def ollama_factory(settings: ProviderSettings) -> ReviewProvider:
        return OllamaProvider(
            base_url=settings.base_url or "http://127.0.0.1:11434/api",
            model=_required_live_model(settings),
            api_key=settings.api_key,
            timeout_seconds=(
                settings.timeout_seconds
                if settings.timeout_seconds is not None
                else 900
            ),
            max_output_tokens=settings.wire_output_tokens,
            stage_limits=settings.stage_limits,
            allow_model_override=settings.profile is None and not settings.freeze_model,
        )

    registry.register("ollama", ollama_factory)

    def ollama_cli_factory(settings: ProviderSettings) -> ReviewProvider:
        if (
            settings.base_url
            or settings.api_key is not None
            or settings.allow_custom_endpoint
            or settings.require_chat_metadata
        ):
            raise ProviderError("ollama-cli does not accept HTTP transport settings")
        return OllamaCLIProvider(
            model=_required_live_model(settings),
            timeout_seconds=(
                900 if settings.timeout_seconds is None else settings.timeout_seconds
            ),
            reasoning_effort=settings.reasoning_effort,
            max_output_tokens=settings.wire_output_tokens,
            stage_limits=settings.stage_limits,
        )

    registry.register("ollama-cli", ollama_cli_factory)

    def gemini_factory(settings: ProviderSettings) -> ReviewProvider:
        if settings.allow_custom_endpoint:
            raise ProviderError("Gemini requires its fixed HTTPS endpoint")
        return GeminiProvider(
            allow_model_override=settings.profile is None and not settings.freeze_model,
            model=_required_live_model(settings),
            base_url=GEMINI_BASE_URL
            if settings.base_url is None
            else settings.base_url,
            api_key=settings.api_key,
            timeout_seconds=120
            if settings.timeout_seconds is None
            else settings.timeout_seconds,
            max_output_tokens=settings.wire_output_tokens,
            stage_limits=settings.stage_limits,
        )

    registry.register("gemini", gemini_factory)

    def openai_chat_factory(settings: ProviderSettings) -> ReviewProvider:
        name = settings.name.strip().lower()
        if settings.api_key is None:
            raise ProviderError(f"{name} provider requires an API key")
        return OpenAICompatibleProvider(
            base_url=settings.base_url or DEFAULT_OPENAI_BASE_URL,
            first_party_only=name == "openai",
            require_completion_metadata=settings.require_chat_metadata,
            model=_required_live_model(settings),
            api_key=settings.api_key,
            reasoning_effort=settings.reasoning_effort,
            timeout_seconds=(
                settings.timeout_seconds
                if settings.timeout_seconds is not None
                else 120
            ),
            max_output_tokens=settings.wire_output_tokens,
            stage_limits=settings.stage_limits,
            allow_model_override=settings.profile is None and not settings.freeze_model,
            allow_custom_endpoint=settings.allow_custom_endpoint,
        )

    registry.register("openai", openai_chat_factory)
    registry.register("openai-compatible", openai_chat_factory)

    def openrouter_factory(settings: ProviderSettings) -> ReviewProvider:
        if settings.api_key is None:
            raise ProviderError("openrouter provider requires an API key")
        if settings.openrouter_policy is None:
            raise ProviderError("openrouter provider requires a routing policy")
        if not isinstance(settings.model, str) or not settings.model.strip():
            raise ProviderError("openrouter provider requires a model")
        # Named profiles select per-stage models through ``bind_stage_providers``;
        # disable runtime ``request.model`` overrides whenever a profile is active,
        # matching the openai-compatible and ollama factories.
        return OpenRouterProvider(
            base_url=settings.base_url or DEFAULT_OPENROUTER_BASE_URL,
            model=settings.model,
            api_key=settings.api_key,
            routing_policy=settings.openrouter_policy,
            timeout_seconds=(
                settings.timeout_seconds
                if settings.timeout_seconds is not None
                else 120
            ),
            max_output_tokens=settings.wire_output_tokens,
            stage_limits=settings.stage_limits,
            allow_model_override=settings.profile is None and not settings.freeze_model,
        )

    registry.register("openrouter", openrouter_factory)

    def fixture_factory(settings: ProviderSettings) -> ReviewProvider:
        if settings.fixture_response is None:
            raise ProviderError("fixture provider requires --fixture-response")
        return FixtureProvider(
            response_path=settings.fixture_response,
            model=settings.model or "fixture-v1",
        )

    registry.register("fixture", fixture_factory)

    def native_cli_factory(settings: ProviderSettings) -> ReviewProvider:
        name = settings.name.strip().lower()
        if (
            settings.native_cli_binding is None
            or settings.api_key is not None
            or settings.base_url not in (None, native_cli_endpoint(name))
            or settings.allow_custom_endpoint
            or settings.profile is not None
            or settings.wire_output_tokens is not None
        ):
            raise ProviderError(
                "native CLI requires an operator binding and no HTTP options"
            )
        return NativeCLIProvider(
            name=name,
            model=_required_live_model(settings),
            reasoning_effort=settings.reasoning_effort,
            timeout_seconds=settings.timeout_seconds or 120,
            binding=settings.native_cli_binding,
            stage_limits=settings.stage_limits,
        )

    for name in NATIVE_CLI_BACKENDS:
        registry.register(name, native_cli_factory)
    return registry


__all__ = [
    "ProviderProfile",
    "ProviderRegistry",
    "ProviderSettings",
    "default_registry",
    "get_provider_profile",
]
