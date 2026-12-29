"""Deterministic, named provider profiles.

Profiles are configuration presets, not failover routes.  Selecting one chooses
one qualified endpoint and allowed model set; callers explicitly select a model and provide a credential when
the profile requires one.  Optional per-stage models stay on that same adapter
and endpoint.  No environment lookup happens in this module.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Mapping

from ..errors import ProviderError, UnknownProviderProfileError
from ..llm_capability_data import packaged_profile_rows
from .openrouter import (
    OpenRouterRoutingPolicy,
    is_allowlisted_openrouter_endpoint,
)

EndpointScope = Literal["local", "remote"]
StructuredOutput = Literal["json_object"]
FallbackPolicy = Literal["none"]
QualificationStatus = Literal["qualified", "unqualified"]


@dataclass(frozen=True)
class ProviderProfile:
    """A bounded provider preset with explicit endpoint/credential policy."""

    name: str
    provider: str
    model: str
    base_url: str
    endpoint_scope: EndpointScope
    timeout_seconds: float
    max_output_tokens: int
    api_key_env: str | None = None
    requires_api_key: bool = False
    structured_output: StructuredOutput = "json_object"
    permitted_fallback: FallbackPolicy = "none"
    stage_models: tuple[tuple[str, str], ...] = ()
    openrouter_policy: OpenRouterRoutingPolicy | None = None
    qualification_status: QualificationStatus = "qualified"
    review_model_revisions: tuple[str, ...] = ()
    _stage_models_map: dict[str, str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.name.strip() or not self.provider.strip() or not self.model.strip():
            raise ValueError("provider profile identifiers must be non-empty")
        if not self.base_url.strip():
            raise ValueError("provider profile base_url must be non-empty")
        if self.endpoint_scope not in ("local", "remote"):
            raise ValueError(
                "provider profile endpoint_scope must be 'local' or 'remote'"
            )
        if self.timeout_seconds <= 0:
            raise ValueError("provider profile timeout_seconds must be positive")
        if isinstance(self.max_output_tokens, bool) or self.max_output_tokens < 1:
            raise ValueError("provider profile max_output_tokens must be positive")
        if self.requires_api_key and not self.api_key_env:
            raise ValueError("credentialed provider profiles require api_key_env")
        if self.endpoint_scope == "remote" and not self.base_url.lower().startswith(
            "https://"
        ):
            raise ValueError("remote provider profiles require an HTTPS endpoint")
        if self.structured_output != "json_object":
            raise ValueError("provider profile structured_output must be 'json_object'")
        if self.permitted_fallback != "none":
            raise ValueError("provider profiles do not permit fallback")
        if self.qualification_status not in ("qualified", "unqualified"):
            raise ValueError(
                "provider profile qualification_status must be "
                "'qualified' or 'unqualified'"
            )
        if self.provider == "openrouter":
            if self.openrouter_policy is None:
                raise ValueError(
                    "openrouter provider profiles require openrouter_policy"
                )
            if not is_allowlisted_openrouter_endpoint(self.base_url):
                raise ValueError(
                    "openrouter provider profiles require an allowlisted base_url"
                )
        elif self.openrouter_policy is not None:
            raise ValueError(
                "openrouter_policy is only valid for openrouter provider profiles"
            )
        if (
            not isinstance(self.review_model_revisions, tuple)
            or any(
                not isinstance(model, str) or not model or model.strip() != model
                for model in self.review_model_revisions
            )
            or len(set(self.review_model_revisions)) != len(self.review_model_revisions)
            or self.model in self.review_model_revisions
        ):
            raise ValueError(
                "provider profile review revisions must be distinct model IDs"
            )
        self._validate_stage_models()

    def _validate_stage_models(self) -> None:
        """Ensure ``stage_models`` keys match ``Stage.name`` values exactly."""
        if not isinstance(self.stage_models, tuple):
            raise ValueError("provider profile stage_models must be a tuple")
        seen: set[str] = set()
        for item in self.stage_models:
            if (
                not isinstance(item, tuple)
                or len(item) != 2
                or not isinstance(item[0], str)
                or not isinstance(item[1], str)
            ):
                raise ValueError(
                    "provider profile stage_models must be name/model pairs"
                )
            stage_name, model = item[0].strip(), item[1].strip()
            if not stage_name or not model:
                raise ValueError("provider profile stage_models must be non-empty")
            if stage_name in seen:
                raise ValueError("provider profile stage_models must be unique")
            seen.add(stage_name)
        object.__setattr__(
            self,
            "_stage_models_map",
            {name: model for name, model in self.stage_models},
        )

    @property
    def backend(self) -> str:
        """The canonical backend admitted by this profile's adapter and scope."""
        if self.provider == "ollama":
            return "local-ollama" if self.endpoint_scope == "local" else "cloud-ollama"
        return self.provider

    def accepts_provider(self, provider: str) -> bool:
        """An adapter alias is allowed, but an explicit backend must match scope."""
        return provider.strip().casefold() in (self.provider, self.backend)

    def model_for_stage(self, stage_name: str) -> str | None:
        """Return extra stage model qualification, never a default route."""

        if not isinstance(stage_name, str) or not stage_name.strip():
            raise ValueError("stage name must be a non-empty string")
        mapping: Mapping[str, str] = self._stage_models_map
        return mapping.get(stage_name.strip())

    def accepts_review_model(self, model: str | None) -> bool:
        """Admit only the profile's explicitly listed run-level revisions."""
        return model == self.model or model in self.review_model_revisions

    def qualification_for_model(self, model: str | None) -> QualificationStatus:
        # Adding an explicitly selectable revision is not release qualification.
        if model in self.review_model_revisions:
            return "unqualified"
        return self.qualification_status

    def allowed_models(self) -> frozenset[str]:
        """Return the closed set of models this profile may select."""

        return frozenset(
            (
                self.model,
                *self.review_model_revisions,
                *(model for _, model in self.stage_models),
            )
        )

    def policy_identity_fields(self) -> Mapping[str, object] | None:
        """Return non-secret routing policy fields for configuration digests."""

        if self.openrouter_policy is None:
            return None
        return dict(self.openrouter_policy.identity_fields())


def _load_profiles() -> dict[str, ProviderProfile]:
    profiles: dict[str, ProviderProfile] = {}
    for name, row in packaged_profile_rows().items():
        fields = dict(row)
        revisions = fields.pop("review_model_revisions", [])
        if not isinstance(revisions, list):
            raise ValueError("provider profile review revisions must be a list")
        fields["review_model_revisions"] = tuple(revisions)
        upstream = fields.pop("openrouter_upstream", None)
        if upstream is not None:
            fields["openrouter_policy"] = OpenRouterRoutingPolicy(
                upstream_provider=upstream
            )
        # The packaged model is a qualified member, not an invocation default.
        profiles[name] = ProviderProfile(name=name, **fields)
    return profiles


PROVIDER_PROFILES = _load_profiles()

_ALIASES = {
    "local": "local-private",
    "private": "local-private",
    "local/private": "local-private",
}


def canonical_profile_name(name: str) -> str:
    """Return the canonical profile name, resolving aliases."""

    return get_provider_profile(name).name


def get_provider_profile(name: str) -> ProviderProfile:
    """Return a canonical profile, rejecting unknown names before any call."""

    if not isinstance(name, str) or not name.strip():
        raise ProviderError("provider profile must be a non-empty name")
    key = name.strip().lower()
    key = _ALIASES.get(key, key)
    try:
        return PROVIDER_PROFILES[key]
    except KeyError as exc:
        available = ", ".join(sorted(PROVIDER_PROFILES))
        raise UnknownProviderProfileError(
            f"Unknown provider profile '{name}'. Available profiles: {available}"
        ) from exc


def profile_names() -> tuple[str, ...]:
    """Return canonical profile names in deterministic order."""

    return tuple(sorted(PROVIDER_PROFILES))
