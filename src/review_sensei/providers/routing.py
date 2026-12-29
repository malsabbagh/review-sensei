"""Deterministic per-stage provider profile routing.

A run selects at most one named profile.  A stage may pin the same profile or a
narrower local/private profile.  Routing never falls back to a remote endpoint
from a local run and never forwards one profile's credential to another
endpoint.  Per-stage model overrides stay on the same adapter and endpoint as
the named profile that declares them.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace

from ..errors import ProviderError
from ..stage_limits import StageLimits
from ..stages import Stage
from .base import ReviewProvider
from .profiles import canonical_profile_name, get_provider_profile
from .registry import ProviderRegistry, ProviderSettings


def resolve_stage_profile_name(
    *,
    run_profile: str | None,
    stage_profile: str | None,
) -> str | None:
    """Return the canonical profile used for one stage.

    ``None`` means the run has no named profile and the stage inherits the
    unprofiled provider.  Local/private and unprofiled runs cannot select a
    remote stage profile.  Remote runs may narrow to ``local-private``.
    """

    if run_profile is not None:
        run_profile = canonical_profile_name(run_profile)
    if stage_profile is None:
        return run_profile
    if stage_profile.strip().lower() == "fixture":
        raise ProviderError(
            "fixture provider cannot be combined with stage provider_profile"
        )
    selected = get_provider_profile(stage_profile)
    if run_profile is None:
        if selected.endpoint_scope == "remote":
            raise ProviderError(
                "unprofiled local runs cannot select a remote stage profile"
            )
        raise ProviderError(
            "unprofiled runs cannot pin a stage to a named provider profile"
        )
    run = get_provider_profile(run_profile)
    if selected.name == run.name:
        return selected.name
    if run.endpoint_scope == "local" and selected.endpoint_scope == "remote":
        raise ProviderError(
            "local/private profile cannot fall back to a remote stage profile"
        )
    if selected.endpoint_scope == "local":
        return selected.name
    if selected.provider != run.provider or selected.base_url != run.base_url:
        raise ProviderError("stage profile cannot switch providers")
    if selected.api_key_env != run.api_key_env:
        raise ProviderError("stage profile cannot switch credentials")
    return selected.name


def _run_uses_fixture_provider(settings: ProviderSettings) -> bool:
    return (
        settings.name.strip().lower() == "fixture"
        or settings.fixture_response is not None
    )


def _api_key_for_stage_profile(
    *,
    resolved: str,
    run_settings: ProviderSettings,
) -> str | None:
    """Return the credential permitted for a stage provider on ``resolved``."""

    profile = get_provider_profile(resolved)
    run_profile = (
        canonical_profile_name(run_settings.profile)
        if run_settings.profile is not None
        else None
    )
    if run_profile != profile.name:
        raise ProviderError("stage profile cannot reuse another profile's credential")
    run_profile_def = get_provider_profile(run_profile)
    if profile.api_key_env != run_profile_def.api_key_env:
        raise ProviderError("stage profile cannot switch credentials")
    if profile.endpoint_scope == "remote" and not profile.requires_api_key:
        raise ProviderError("remote provider profile requires an explicit API key")
    if not profile.requires_api_key:
        return None
    if run_settings.profile is None:
        raise ProviderError(
            f"provider profile '{profile.name}' requires an explicit API key"
        )
    api_key = run_settings.api_key
    if not isinstance(api_key, str) or not api_key.strip():
        raise ProviderError(
            f"provider profile '{profile.name}' requires an explicit API key"
        )
    return api_key


def _stage_provider_settings(
    *,
    resolved: str,
    model: str,
    run_settings: ProviderSettings,
    run_profile_name: str | None,
) -> ProviderSettings:
    """Build canonical profile settings for one stage provider."""

    profile = get_provider_profile(resolved)
    if resolved != run_profile_name:
        if profile.requires_api_key:
            raise ProviderError(
                "stage profile cannot reuse another profile's credential"
            )
        settings = ProviderSettings.for_profile(resolved, model=model)
    else:
        api_key = _api_key_for_stage_profile(
            resolved=resolved, run_settings=run_settings
        )
        settings = ProviderSettings.for_profile(resolved, model=model, api_key=api_key)
    return settings


def bind_stage_providers(
    *,
    registry: ProviderRegistry,
    settings: ProviderSettings,
    stages: Sequence[Stage],
    stage_models: Mapping[str, str] | None = None,
    stage_efforts: Mapping[str, str | None] | None = None,
    stage_limits: Mapping[str, StageLimits] | None = None,
) -> tuple[ReviewProvider, Mapping[str, ReviewProvider]]:
    """Create the run provider and any stage-specific providers.

    An unchanged profile inherits the already selected run model. A different
    profile must receive an explicitly configured stage model. Qualification
    metadata can restrict that model but never selects it implicitly.
    """

    if _run_uses_fixture_provider(settings) and any(
        stage.provider_profile for stage in stages
    ):
        raise ProviderError(
            "fixture provider cannot be combined with stage provider_profile"
        )
    selected_models = stage_models or {}
    efforts = stage_efforts or {}
    limits = stage_limits or {}
    if set(limits) - set(selected_models):
        raise ProviderError(
            "llm_route_incompatible: stage limits require an admitted stage"
        )
    if set(efforts) - set(selected_models):
        raise ProviderError(
            "llm_route_incompatible: stage effort needs an explicit model"
        )
    if selected_models and (
        _run_uses_fixture_provider(settings)
        or set(selected_models) - {stage.name for stage in stages}
    ):
        raise ProviderError("invalid explicit discovery stage routes")
    default_provider = registry.create(settings)
    run_profile_name = (
        canonical_profile_name(settings.profile)
        if settings.profile is not None
        else None
    )
    mapping: dict[str, ReviewProvider] = {}
    for stage in stages:
        resolved = resolve_stage_profile_name(
            run_profile=settings.profile, stage_profile=stage.provider_profile
        )
        model = selected_models.get(stage.name)
        operational = limits.get(stage.name, settings.stage_limits)
        if (
            model is None
            and stage.id is not None
            and operational.metered
            and resolved == run_profile_name
            and not _run_uses_fixture_provider(settings)
        ):
            # Inherited per-stage ceilings apply independently to registered
            # stages even when every model and option is the same.
            scoped = operational.for_stage(f"primary-{stage.id}")
            mapping[stage.name] = registry.create(settings.with_limits(scoped))
            continue
        if resolved is None:
            if model is not None:
                mapping[stage.name] = registry.create_for_stage(
                    replace(
                        settings,
                        model=model,
                        freeze_model=True,
                        reasoning_effort=efforts.get(stage.name),
                    ).with_limits(operational)
                )
            continue
        if efforts.get(stage.name) is not None:
            raise ProviderError(
                "llm_route_incompatible: named stages do not support reasoning overrides"
            )
        if model is None:
            if resolved == run_profile_name:
                continue
            raise ProviderError(
                "llm_route_unconfigured: profile narrowing requires an explicit stage model"
            )
        if (
            resolved == run_profile_name
            and model == settings.model
            and operational == settings.stage_limits
        ):
            continue
        profile = get_provider_profile(resolved)
        inherits_review_revision = (
            resolved == run_profile_name
            and model == settings.model
            and profile.accepts_review_model(model)
        )
        if not (
            inherits_review_revision
            or model in (profile.model, profile.model_for_stage(stage.name))
        ):
            raise ProviderError(
                "llm_route_incompatible: model is not qualified for the named stage profile"
            )
        stage_settings = _stage_provider_settings(
            resolved=resolved,
            model=model,
            run_settings=settings,
            run_profile_name=run_profile_name,
        ).with_limits(operational)
        if not profile.accepts_review_model(model):
            mapping[stage.name] = registry.create_for_stage(stage_settings)
        else:
            mapping[stage.name] = registry.create(stage_settings)
    return default_provider, mapping
