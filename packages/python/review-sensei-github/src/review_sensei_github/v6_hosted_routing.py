"""Credential-free admission and immutable role selection for the v6 workflow."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from typing import TypedDict

from review_sensei.configuration import (
    BACKEND_DEFAULTS,
    ConfigurationError,
    ProductConfiguration,
    ResolvedInference,
    resolve_inference,
)
from review_sensei.decision_configuration import (
    REMOTE_DECISION_ROUTES,
    DecisionConfiguration,
)
from review_sensei.errors import ReviewInputError
from review_sensei.hosted import HostedPlan, resolve_hosted_execution
from review_sensei.llm_routing import (
    RouteLayer,
    RouteValue,
    options_apply_to_route,
    parse_limits,
    resolve_route,
    review_environment_layers,
    review_route_environment_names,
    stage_suffix,
    validate_stage_ids,
)
from review_sensei.providers.openai_compatible import (
    ALLOWLISTED_OPENAI_HOSTNAME,
    supports_first_party_chat_endpoint,
    validate_openai_compatible_endpoint,
)
from review_sensei.providers.registry import ProviderSettings
from review_sensei.stage_limits import LIMIT_FIELDS, StageLimits
from review_sensei.stages import Stage

from .v6_recovery_ledger import canonical_sha256

_REVIEW_ROLES = (
    "primary",
    "reply",
    "reassessment",
    "prior-verification",
    "evidence-verification",
)
_DECISION_ROLES = ("decision", "finding-equivalence", "decision-shadow")
_FIXED = (*_REVIEW_ROLES, *_DECISION_ROLES)
ROUTE_INPUTS = frozenset({"SENSEI_STAGE_ROUTES"}).union(
    *(review_route_environment_names(stage) for stage in _FIXED)
)
_GATEWAY_KEY = "OPENAI_COMPATIBLE_API_KEY"
WORKFLOW_CREDENTIALS = frozenset(
    {"OPENAI_API_KEY", _GATEWAY_KEY, "OLLAMA_API_KEY", "OPENROUTER_API_KEY"}
)
_LEGACY = frozenset({"REVIEWSENSEI_PROVIDER", "REVIEWSENSEI_MODEL"})
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,255}")


def _reject(code: str = "v6_invalid_hosted_route") -> ReviewInputError:
    return ReviewInputError("Invalid or unsupported hosted route", diagnostic=code)


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    if len(pairs) > 128 or len(dict(pairs)) != len(pairs):
        raise _reject()
    return dict(pairs)


def _label(raw: object) -> str:
    if (
        not isinstance(raw, str)
        or not _LABEL.fullmatch(raw)
        or "://" in raw
        or raw.startswith(("sk-", "github_pat_", "ghp_", "ghs_"))
    ):
        raise _reject()
    return raw


def _stage_map(raw: object) -> dict[str, dict[str, str]]:
    """Parse only non-secret fields in the shared tool/stage repository variable."""
    if not isinstance(raw, str) or len(raw) > 16_384:
        raise _reject()
    try:
        # Count the original input before trimming any multibyte whitespace.
        if len(raw.encode("utf-8")) > 16_384:
            raise _reject()
        if not raw.strip():
            return {}
        value = json.loads(raw, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise _reject() from None
    if not isinstance(value, dict) or set(value) - {"review", "qa", "manager", "code"}:
        raise _reject()
    selected: dict[str, dict[str, str]] = {}
    for tool, stages in value.items():
        if not isinstance(stages, dict) or len(stages) > 64:
            raise _reject()
        validate_stage_ids(stages)
        for role, fields in stages.items():
            if (
                not isinstance(fields, dict)
                or not fields
                or set(fields) - {"provider", "model", "reasoning", *LIMIT_FIELDS}
            ):
                raise _reject()
            # JSON numbers are ordinary data, never convert booleans, null or
            # arbitrary structures into strings at the stage-map boundary.
            if tool == "review":
                parse_limits(fields, source="SENSEI_STAGE_ROUTES", text=True)
            route = {
                key: _label(
                    str(item)
                    if key in LIMIT_FIELDS and type(item) in (float, int)
                    else item
                )
                for key, item in fields.items()
            }
            if tool == "review":
                selected[role] = route
    return selected


def _inputs(
    source: Mapping[str, str],
    configuration: ProductConfiguration,
    stages: Sequence[Stage],
) -> tuple[dict[str, str], set[str], dict[str, str], dict[str, str]]:
    # Read fixed names only. Never enumerate runner settings or unpack arbitrary
    # caller variables into the process environment.
    named = _stage_map(source.get("SENSEI_STAGE_ROUTES", ""))
    values: dict[str, str] = {}
    for key in ROUTE_INPUTS - {"SENSEI_STAGE_ROUTES"}:
        raw = source.get(key, "")
        if not isinstance(raw, str) or len(raw) > 256:
            raise _reject()
        if raw.strip():
            values[key] = _label(raw.strip())
    # The hosted provider is unprofiled. A named profile would be rejected
    # by bind_stage_providers, so refuse it before selecting any credential.
    if any(stage.provider_profile is not None for stage in stages):
        raise _reject("llm_route_incompatible")
    registered = {f"primary-{s.id}": s.name for s in stages if s.id is not None}
    if len(registered) != sum(s.id is not None for s in stages) or len(
        {s.name for s in stages}
    ) != len(stages):
        raise _reject("llm_route_invalid_stage")
    validate_stage_ids((*_FIXED, *registered))
    shared = configuration.shared_routes
    declared = set(shared.review_stages) if shared is not None else set()
    requested = declared | set(named)
    if requested - set(registered) - set(_FIXED):
        raise _reject("llm_route_invalid_stage")
    map_sources: dict[str, str] = {}
    for role, fields in named.items():
        for field, item in fields.items():
            key = f"SENSEI_REVIEW_{stage_suffix(role)}_{field.upper()}"
            if key in values and values[key] != item:
                raise _reject("llm_route_conflict")
            if field in LIMIT_FIELDS and key not in values:
                map_sources[key] = f"SENSEI_STAGE_ROUTES.review.{role}.{field}"
            values[key] = item
    for role in _FIXED:
        layer = review_environment_layers(values, role)[0]
        if role in _DECISION_ROLES and (
            layer.limits != StageLimits()
            or (shared is not None and shared.layers(role)[0].limits != StageLimits())
        ):
            raise _reject("llm_route_incompatible")
        if layer != RouteLayer():
            requested.add(role)
    return values, requested, registered, map_sources


@dataclass(frozen=True, slots=True)
class RoleBinding:
    role: str
    provider: str
    model: str
    endpoint: str
    credential: str | None
    upstream: str | None
    reasoning: str | None = None
    effort: str | None = None
    capability: str | None = None
    catalog_sha256: str | None = None
    limits: StageLimits = StageLimits()

    @classmethod
    def review(cls, role: str, selected: ResolvedInference) -> RoleBinding:
        return cls(
            role,
            selected.backend,
            _label(selected.model),
            selected.base_url,
            selected.credential_env if selected.credential_required else None,
            selected.upstream_provider,
            selected.reasoning,
            selected.reasoning_effort,
            selected.capability_profile,
            selected.capability_catalog_digest,
            selected.limits,
        )


class StageOptions(TypedDict, total=False):
    stage_models: dict[str, str]
    stage_efforts: dict[str, str | None]
    stage_limits: dict[str, StageLimits]


@dataclass(frozen=True)
class BoundHostedPlan(HostedPlan):
    """Only symbolic references and validated routes. No key material or environment."""

    roles: tuple[RoleBinding, ...] = ()
    named_stages: tuple[tuple[str, str], ...] = ()
    extended: bool = False

    def route(self, role: str) -> RoleBinding:
        for item in self.roles:
            if item.role == role:
                return item
        raise _reject("llm_route_invalid_stage")

    @property
    def routing_digest(self) -> str:
        return canonical_sha256(
            {
                "format": "reviewsensei.v6.hosted-routes/1",
                "roles": [asdict(item) for item in self.roles],
                "stages": [list(pair) for pair in self.named_stages],
            }
        )

    def settings_for(self, role: str, primary: ProviderSettings) -> ProviderSettings:
        if role not in _REVIEW_ROLES:
            raise _reject()
        selected = self.route(role)
        return replace(
            primary,
            model=selected.model,
            reasoning_effort=selected.effort,
            freeze_model=True,
        ).with_limits(selected.limits)

    def stage_options(self) -> StageOptions:
        if not self.named_stages:
            return {}
        options: StageOptions = {
            "stage_models": {
                name: self.route(role).model for role, name in self.named_stages
            },
            "stage_efforts": {
                name: self.route(role).effort for role, name in self.named_stages
            },
        }
        limits = {
            name: self.route(role).limits
            for role, name in self.named_stages
            if self.route(role).limits != self.route("primary").limits
        }
        if limits:
            options["stage_limits"] = limits
        return options


def workflow_plan_digest(plan: HostedPlan, *, policy_commit: str | None = None) -> str:
    # Unchanged legacy callers keep their original seven-field representation.
    identity: list[object] = [
        plan.backend,
        plan.model,
        plan.runner_kind,
        plan.base_url,
        plan.allow_custom_endpoint,
        plan.credential_env,
        plan.upstream_provider,
    ]
    if isinstance(plan, BoundHostedPlan) and plan.extended:
        identity.append(plan.routing_digest)
    if policy_commit is not None:
        identity.append({"trusted_policy_commit": policy_commit})
    return canonical_sha256(identity)


def verify_workflow_plan(
    plan: BoundHostedPlan,
    *,
    expected_plan_sha: str | None = None,
    journal_plan_sha: str | None = None,
) -> str:
    """Require the planner output for a pinned workflow and check every supplied identity."""
    revision = os.environ.get("V6_EXPECTED_POLICY_COMMIT")
    workflow = os.environ.get("V6_EXPECTED_PLAN_SHA")
    actual = workflow_plan_digest(plan, policy_commit=revision)
    # An empty direct argument is the legacy no-journal sentinel. It cannot
    # suppress comparison with an environment or a populated journal.
    expected = (workflow, expected_plan_sha or None, journal_plan_sha or None)
    if (revision is not None and not workflow) or any(
        value is not None and value != actual for value in expected
    ):
        raise ReviewInputError(
            "trusted inference plan changed", diagnostic="v6_workflow_plan_changed"
        )
    return actual


def _decision_route(
    configuration: ProductConfiguration,
    admitted: DecisionConfiguration,
    environ: Mapping[str, str],
    role: str,
) -> DecisionConfiguration:
    """An existing Decision grant fixes the protocol, origin, key and remote policy."""
    if not admitted.provider or not admitted.model:
        raise _reject()
    if (
        admitted.provider not in REMOTE_DECISION_ROUTES
        and admitted.provider != "ollama"
    ):
        raise _reject()
    backend = {"openai": "openai-compatible", "ollama": "local-ollama"}.get(
        admitted.provider, admitted.provider
    )
    shared = configuration.shared_routes
    layers = (
        *review_environment_layers(environ, role),
        *(shared.layers(role) if shared else ()),
        RouteLayer(
            RouteValue(backend, "configuration file", "decision.provider"),
            RouteValue(admitted.model, "configuration file", "decision.model"),
        ),
    )
    selected, model = resolve_route(layers, stage=role)
    if selected.value.casefold() not in {backend, admitted.provider}:
        raise _reject("llm_route_incompatible")
    # Chat fields cannot be reinterpreted as native Decision protocol fields.
    if any(
        (
            layer.reasoning is not None
            or backend in layer.provider_options
            or admitted.provider in layer.provider_options
        )
        and options_apply_to_route(
            layers, index, backend=selected.value.casefold(), model=model.value
        )
        for index, layer in enumerate(layers)
    ):
        raise _reject("llm_route_incompatible")
    if model.value != admitted.model and admitted.verdict_mode == "shadow":
        raise _reject("llm_route_incompatible")
    return replace(admitted, model=_label(model.value))


def _decision_binding(role: str, decision: DecisionConfiguration) -> RoleBinding:
    assert decision.provider and decision.model
    return RoleBinding(
        role,
        decision.provider,
        decision.model,
        decision.endpoint,
        decision.api_key_env,
        decision.upstream_provider,
    )


def bind_routes(
    configuration: ProductConfiguration,
    *,
    stages: Sequence[Stage],
    environ: Mapping[str, str],
    cli_provider: str | None = None,
    cli_model: str | None = None,
) -> BoundHostedPlan:
    """Check the entire registered route set before any credential is selected."""
    values, requested, registered, map_sources = _inputs(environ, configuration, stages)
    try:
        plan = _resolve_bindings(
            configuration, values, requested, registered, cli_provider, cli_model
        )
        if not map_sources:
            return plan
        # A stage-map value is normalized to the fixed resolver key above.
        # Preserve its original source in the bound plan and replay identity.
        roles = []
        for binding in plan.roles:
            sources = tuple(
                (field, map_sources.get(source, source))
                for field, source in binding.limits.sources
            )
            roles.append(
                replace(binding, limits=replace(binding.limits, sources=sources))
            )
        return replace(plan, roles=tuple(roles))
    except ReviewInputError as exc:
        if not values and configuration.shared_routes is None:
            raise
        # Core diagnostics may include the supplied model or provider. Never
        # carry caller values into hosted errors, artifacts or logs.
        if isinstance(exc, ConfigurationError):
            raise ConfigurationError(
                "Invalid hosted route configuration", diagnostic=exc.diagnostic
            ) from None
        raise _reject(exc.diagnostic or "v6_invalid_hosted_route") from None


def _resolve_bindings(
    configuration: ProductConfiguration,
    values: Mapping[str, str],
    requested: set[str],
    registered: Mapping[str, str],
    cli_provider: str | None,
    cli_model: str | None,
) -> BoundHostedPlan:
    plan, primary = resolve_hosted_execution(
        configuration, cli_provider=cli_provider, cli_model=cli_model, environ=values
    )
    expected_key = BACKEND_DEFAULTS[plan.backend].credential_env
    if plan.backend == "openai-compatible" and not supports_first_party_chat_endpoint(
        plan.base_url
    ):
        # Only the trusted native policy can bind a distinct HTTPS service.
        # Never treat another path or port on the OpenAI host as a gateway.
        host = validate_openai_compatible_endpoint(
            plan.base_url, allow_custom_endpoint=plan.allow_custom_endpoint
        )
        if (
            not plan.allow_custom_endpoint
            or host.rstrip(".") == ALLOWLISTED_OPENAI_HOSTNAME
        ):
            raise _reject("v6_invalid_provider_endpoint")
        expected_key = _GATEWAY_KEY
    if plan.credential_required and (
        plan.credential_env not in WORKFLOW_CREDENTIALS
        or plan.credential_env != expected_key
    ):
        raise _reject("v6_undeclared_provider_credential")
    if "decision-shadow" in requested or (
        not plan.decision.enabled
        and requested.intersection((*_DECISION_ROLES, "evidence-verification"))
    ):
        raise _reject("llm_route_incompatible")
    base = RoleBinding.review("primary", primary)
    inherited = RouteLayer(
        RouteValue(primary.backend, "primary", "admitted primary backend"),
        RouteValue(primary.model, "primary", "admitted primary model"),
        limits=primary.limits,
    )
    named = tuple(
        sorted((role, name) for role, name in registered.items() if role in requested)
    )
    bindings = [base]
    for role in (*_REVIEW_ROLES[1:], *(name for name, _ in named)):
        if role not in requested:
            bindings.append(
                replace(base, role=role, limits=base.limits.for_stage(role))
            )
            continue
        other = resolve_inference(
            configuration,
            cli_provider=cli_provider,
            cli_model=cli_model,
            environ=values,
            defer_credentials=True,
            stage=role,
            native_stage_route=inherited,
        )
        candidate = RoleBinding.review(role, other)
        if (
            candidate.provider != base.provider
            or candidate.endpoint != base.endpoint
            or candidate.credential != base.credential
            or candidate.upstream != base.upstream
            or other.runner_kind != primary.runner_kind
            or other.allow_custom_endpoint != primary.allow_custom_endpoint
        ):
            raise _reject("llm_route_incompatible")
        bindings.append(candidate)
    decision = plan.decision
    if decision.enabled:
        decision = _decision_route(configuration, decision, values, "decision")
        bindings.append(_decision_binding("decision", decision))
        equivalent = (
            _decision_route(configuration, decision, values, "finding-equivalence")
            if "finding-equivalence" in requested
            else decision
        )
        bindings.append(_decision_binding("finding-equivalence", equivalent))
        if decision.verdict_mode == "shadow":
            bindings.append(_decision_binding("decision-shadow", decision))
    return BoundHostedPlan(
        **vars(replace(plan, decision=decision)),
        roles=tuple(bindings),
        named_stages=named,
        extended=bool(
            configuration.shared_routes
            or decision.enabled
            or set(values) - _LEGACY
            or any(
                primary.limits.explicit(name)
                for name in LIMIT_FIELDS
                if name != "timeout_seconds"
            )
        ),
    )
