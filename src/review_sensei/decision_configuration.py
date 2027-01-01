"""Explicit opt-in review decision settings; never inherit review credentials."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, fields, replace
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .decision_provider import digest
from .errors import ReviewInputError
from .ollama_model import is_ollama_cloud_tag

if TYPE_CHECKING:
    from .outcomes import ResourceBudget

_DEFAULT_CALLS = 4
_DEFAULT_TIMEOUT_MS = 30_000
_MAX_CALLS = 8
_MAX_TIMEOUT_MS = 120_000


@dataclass(frozen=True)
class RemoteDecisionRoute:
    hostname: str
    prefix: str
    review_backend: str


# These are direct vendor endpoints, not arbitrary "compatible" servers.
REMOTE_DECISION_ROUTES = {
    "cloud-ollama": RemoteDecisionRoute("ollama.com", "/v1", "cloud-ollama"),
    "openai": RemoteDecisionRoute("api.openai.com", "/v1", "openai-compatible"),
    "openrouter": RemoteDecisionRoute("openrouter.ai", "/api/v1", "openrouter"),
}

# These are admission ceilings, not promised additional work. All counters
# are still subordinate to the actual provider/host budget and deadline.
_FETCH_BOUNDS = {
    "max_evidence_fetch_rounds": 3,
    "max_evidence_fetch_files": 6,
    "max_evidence_fetch_bytes": 65_536,
    "max_total_evidence_fetch_calls": 32,
    "max_total_evidence_fetch_bytes": 262_144,
}
_SHADOW_BOUNDS = {
    "shadow_max_calls": _MAX_CALLS,
    "shadow_max_input_bytes": 262_144,
    "shadow_max_output_bytes": 65_536,
    "shadow_timeout_ms": _MAX_TIMEOUT_MS,
}
_EXCEPTION_FIELDS = frozenset({"verdict_mode", *_FETCH_BOUNDS, *_SHADOW_BOUNDS})


@dataclass(frozen=True)
class DecisionConfiguration:
    enabled: bool = False
    provider: str | None = None
    model: str | None = None
    base_url: str | None = None
    api_key_env: str | None = None
    allow_remote: bool = False
    upstream_provider: str | None = None
    max_calls: int = _DEFAULT_CALLS
    max_input_bytes: int = 65_536
    max_output_bytes: int = 32_768
    timeout_ms: int = _DEFAULT_TIMEOUT_MS
    verdict_mode: str | None = None
    max_evidence_fetch_rounds: int = 2
    max_evidence_fetch_files: int = 4
    max_evidence_fetch_bytes: int = 24_576
    max_total_evidence_fetch_calls: int = 8
    max_total_evidence_fetch_bytes: int = 65_536
    shadow_max_calls: int = _DEFAULT_CALLS
    shadow_max_input_bytes: int = 65_536
    shadow_max_output_bytes: int = 32_768
    shadow_timeout_ms: int = _DEFAULT_TIMEOUT_MS

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool or type(self.allow_remote) is not bool:
            raise ReviewInputError("decision flags must be booleans")
        if self.verdict_mode not in (None, "shadow", "enforce"):
            raise ReviewInputError(
                "decision.verdict_mode must be shadow, enforce or null"
            )
        if self.verdict_mode is not None and not self.enabled:
            raise ReviewInputError("decision.verdict_mode requires enabled decisions")
        for name, ceiling in (*_FETCH_BOUNDS.items(), *_SHADOW_BOUNDS.items()):
            value = getattr(self, name)
            minimum = 1 if name in _SHADOW_BOUNDS else 0
            if type(value) is not int or not minimum <= value <= ceiling:
                raise ReviewInputError(
                    f"decision.{name} must be an integer from {minimum} to {ceiling}"
                )
        # Also guard direct library construction: an inactive non-default
        # setting must not disappear from the persisted identity.
        for setting in fields(self):
            inactive = (
                self.verdict_mode is None and setting.name in _FETCH_BOUNDS
            ) or (self.verdict_mode != "shadow" and setting.name in _SHADOW_BOUNDS)
            if inactive and getattr(self, setting.name) != setting.default:
                raise ReviewInputError(
                    f"decision.{setting.name} is inactive in this mode"
                )
        for field, ceiling in (
            ("max_calls", _MAX_CALLS),
            ("max_input_bytes", 262_144),
            ("max_output_bytes", 65_536),
            ("timeout_ms", _MAX_TIMEOUT_MS),
        ):
            value = getattr(self, field)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise ReviewInputError("decision work bound is invalid")
        if not self.enabled and all(
            v is None
            for v in (
                self.provider,
                self.model,
                self.base_url,
                self.api_key_env,
                self.upstream_provider,
            )
        ):
            return
        if self.provider == "gemini":
            from .providers.gemini import (
                GEMINI_BASE_URL,
                require_gemini_endpoint,
                valid_gemini_model,
            )

            if self.base_url is None:
                object.__setattr__(self, "base_url", GEMINI_BASE_URL)
            require_gemini_endpoint(self.endpoint)
            if (
                not self.allow_remote
                or self.upstream_provider is not None
                or not valid_gemini_model(self.model)
                or not isinstance(self.api_key_env, str)
                or re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", self.api_key_env) is None
            ):
                raise ReviewInputError(
                    "Gemini decisions require remote permission, a model ID and an explicit credential variable"
                )
            return
        if (
            not isinstance(self.provider, str)
            or re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", self.provider) is None
            or not isinstance(self.model, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", self.model)
        ):
            raise ReviewInputError("decision requires an explicit provider and model")
        if self.base_url is not None and not isinstance(self.base_url, str):
            raise ReviewInputError("decision endpoint is invalid")
        if self.provider == "ollama-cli":
            if (
                self.base_url is not None
                or self.api_key_env is not None
                or self.upstream_provider is not None
                or self.verdict_mode == "shadow"
            ):
                raise ReviewInputError(
                    "Ollama CLI Decision uses daemon authentication and does not "
                    "accept an endpoint, credential variable, upstream, or shadow mode"
                )
            if is_ollama_cloud_tag(self.model) and not self.allow_remote:
                raise ReviewInputError(
                    "Ollama CLI Decision with a cloud model requires allow_remote: true"
                )
            return
        endpoint = self.endpoint
        try:
            parsed = urlsplit(endpoint)
            port = parsed.port
        except ValueError as exc:
            raise ReviewInputError("decision endpoint is invalid") from exc
        if (
            parsed.username
            or parsed.password
            or "@" in parsed.netloc
            or "?" in endpoint
            or "#" in endpoint
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in endpoint)
        ):
            raise ReviewInputError("decision endpoint carries unsupported fields")
        if self.provider == "ollama":
            if (
                parsed.scheme != "http"
                or parsed.hostname not in {"127.0.0.1", "::1"}
                or parsed.path.rstrip("/") != "/api"
                or port == 0
                or self.api_key_env is not None
                or self.upstream_provider is not None
                or ":cloud" in self.model
                or self.model.endswith("-cloud")
            ):
                raise ReviewInputError(
                    "decision Ollama requires a literal loopback local endpoint and local model"
                )
        elif self.provider in REMOTE_DECISION_ROUTES:
            route = REMOTE_DECISION_ROUTES[self.provider]
            if (
                not self.allow_remote
                or parsed.scheme != "https"
                or parsed.hostname != route.hostname
                or port not in {None, 443}
                or parsed.path.rstrip("/") != route.prefix
            ):
                raise ReviewInputError(
                    "remote decisions require explicit permission and the provider's fixed HTTPS endpoint"
                )
            if not isinstance(self.api_key_env, str) or not re.fullmatch(
                r"[A-Z][A-Z0-9_]{0,63}", self.api_key_env
            ):
                raise ReviewInputError(
                    "remote decisions require an explicit credential variable"
                )
            if self.provider == "openrouter":
                from .providers.openrouter import OpenRouterRoutingPolicy

                try:
                    OpenRouterRoutingPolicy(
                        upstream_provider=self.upstream_provider or ""
                    )
                except (ValueError, TypeError) as exc:
                    raise ReviewInputError(
                        "decision OpenRouter requires explicit upstream routing"
                    ) from exc
            elif self.upstream_provider is not None:
                raise ReviewInputError(
                    "direct decision providers do not route to upstreams"
                )
            elif self.provider == "cloud-ollama" and (
                self.model.endswith((":cloud", "-cloud"))
            ):
                raise ReviewInputError(
                    "the direct Ollama decision API takes the model name, not a local daemon tag"
                )
        else:
            if (
                self.base_url is None
                or parsed.path == ""
                or self.upstream_provider is not None
            ):
                raise ReviewInputError(
                    "custom decision adapters require an explicit endpoint"
                )
            local = parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "::1"}
            if not local and (
                not self.allow_remote or parsed.scheme != "https" or not parsed.hostname
            ):
                raise ReviewInputError(
                    "custom remote decision adapters require explicit permission"
                )
            if self.api_key_env is not None and (
                not isinstance(self.api_key_env, str)
                or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", self.api_key_env)
            ):
                raise ReviewInputError("custom decision credential variable is invalid")

    @property
    def endpoint(self) -> str:
        if self.base_url is not None:
            return self.base_url
        if self.provider == "ollama":
            return "http://127.0.0.1:11434/api"
        if self.provider == "ollama-cli":
            return ""
        # The default object is disabled. Keep its historical inert endpoint.
        route = REMOTE_DECISION_ROUTES.get(
            self.provider or "", REMOTE_DECISION_ROUTES["openrouter"]
        )
        return f"https://{route.hostname}{route.prefix}"

    def to_dict(self) -> dict:
        # Used by plan/doctor, hosted plans, and several historical recovery
        # identities. Adding null/default members here would invalidate them.
        document = asdict(self)
        if self.verdict_mode is None:
            return {k: v for k, v in document.items() if k not in _EXCEPTION_FIELDS}
        if self.verdict_mode != "shadow":
            return {k: v for k, v in document.items() if k not in _SHADOW_BOUNDS}
        return document

    def legacy_configuration(self) -> DecisionConfiguration:
        """Policy for the real path in shadow: identical legacy shape and digest."""
        return DecisionConfiguration.from_dict(
            {k: v for k, v in self.to_dict().items() if k not in _EXCEPTION_FIELDS}
        )

    def shadow_configuration(self) -> DecisionConfiguration:
        """Limits for a *new* read-only tracker/deadline after real finalization.

        This does not fund work or transfer remaining time from the real review.
        The shadow's independent ceilings may tighten but never enlarge a route.
        """
        if self.verdict_mode != "shadow":
            raise ReviewInputError("an isolated shadow budget requires shadow mode")
        return replace(
            self,
            max_calls=min(self.max_calls, self.shadow_max_calls),
            max_input_bytes=min(self.max_input_bytes, self.shadow_max_input_bytes),
            max_output_bytes=min(self.max_output_bytes, self.shadow_max_output_bytes),
            timeout_ms=min(self.timeout_ms, self.shadow_timeout_ms),
        )

    def digest(self) -> str:
        return digest({"policy": "review-decision-v1", **self.to_dict()})

    @classmethod
    def from_dict(
        cls, value: object, *, review_budget: ResourceBudget | None = None
    ) -> DecisionConfiguration:
        """Validate settings and derive omitted limits from the configured review."""
        if value is None:
            return cls()
        if not isinstance(value, dict) or set(value) - set(cls.__dataclass_fields__):
            raise ReviewInputError("decision configuration contains unsupported fields")
        if value.get("verdict_mode") is None and _FETCH_BOUNDS.keys() & value.keys():
            raise ReviewInputError(
                "decision fetch limits require an explicit verdict_mode"
            )
        if (
            value.get("verdict_mode") != "shadow"
            and _SHADOW_BOUNDS.keys() & value.keys()
        ):
            raise ReviewInputError(
                "shadow decision limits require verdict_mode: shadow"
            )
        decision = cls(**value)
        if review_budget is None or not decision.enabled:
            return decision

        # The historical default (four calls out of eight) sets the share.
        # Both stages still spend from the same original review allowance.
        max_calls = decision.max_calls
        if "max_calls" not in value:
            max_calls = min(_MAX_CALLS, max(1, review_budget.max_provider_calls // 2))
        timeout_ms = decision.timeout_ms
        if "timeout_ms" not in value:
            funded_calls = max(1, min(max_calls, review_budget.max_provider_calls))
            timeout_ms = max(
                1,
                min(
                    review_budget.timeout_ms,
                    _MAX_TIMEOUT_MS,
                    _DEFAULT_TIMEOUT_MS * funded_calls // _DEFAULT_CALLS,
                ),
            )
        return replace(decision, max_calls=max_calls, timeout_ms=timeout_ms)
