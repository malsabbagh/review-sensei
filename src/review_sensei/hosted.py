"""Hosted execution planning: trusted policy and runner requirements.

The reusable workflow resolves one read-only plan before it selects a runner or
injects a backend credential. The plan is the canonical configuration — the
repository-root ``.reviewsensei.yml`` at the trusted base-policy commit, the two
optional Actions overrides mapped to ``REVIEWSENSEI_PROVIDER`` and
``REVIEWSENSEI_MODEL``, and the documented packaged defaults — projected into
the non-secret values the Actions layer needs:

* the effective backend/model/endpoint/routing identity,
* the runner requirement (``hosted`` or ``local``) so backend and execution
  environment agree,
* the single named credential the selected adapter reads,
* the GitHub policy fields that decide whether a job runs at all.

Nothing here writes to a host: the command that renders the plan is invoked
explicitly by the workflow, which owns ``$GITHUB_OUTPUT``.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

from .configuration import (
    BACKEND_DEFAULTS,
    ConfigurationError,
    ProductConfiguration,
    Provenance,
    ResolvedInference,
    default_configuration,
    load_configuration,
    resolve_inference,
)
from .decision_configuration import REMOTE_DECISION_ROUTES, DecisionConfiguration
from .providers.native_cli import NATIVE_CLI_BACKENDS
from .providers.openai_compatible import (
    ALLOWLISTED_OPENAI_HOSTNAME,
    supports_first_party_chat_endpoint,
    validate_openai_compatible_endpoint,
)

HOSTED_GATEWAY_KEY = "OPENAI_COMPATIBLE_API_KEY"
RUNNER_KINDS = ("hosted", "local")
_OUTPUT_NAME = re.compile(r"^[a-z][a-z0-9_]*$")


@dataclass(frozen=True)
class HostedPolicy:
    """The trusted GitHub policy for one hosted plan."""

    automatic_reviews: bool
    writes: bool
    reviews: str
    mentions: bool
    learning: str
    artifacts: str
    operation_entry: str
    publication_inventory: str
    review_quality: str = "current"

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "automatic_reviews": self.automatic_reviews,
            "writes": self.writes,
            "reviews": self.reviews,
            "mentions": self.mentions,
            "learning": self.learning,
            "artifacts": self.artifacts,
            "operation_entry": self.operation_entry,
            "publication_inventory": self.publication_inventory,
        }
        if self.review_quality != "current":
            value["review_quality"] = self.review_quality
        return value


@dataclass(frozen=True)
class HostedPlan:
    """The effective, validated hosted configuration and its provenance."""

    backend: str
    model: str
    base_url: str
    allow_custom_endpoint: bool
    credential_env: str | None
    credential_required: bool
    credential_present: bool
    runner_kind: str
    inference_location: str
    upstream_provider: str | None
    timeout_seconds: float | None
    policy: HostedPolicy
    source: str | None
    provenance: Mapping[str, Provenance]
    decision: DecisionConfiguration = field(default_factory=DecisionConfiguration)

    def source_of(self, field_name: str) -> Provenance:
        return self.provenance[field_name]

    def to_dict(self) -> dict[str, object]:
        return {
            "decision": self.decision.to_dict(),
            "backend": self.backend,
            "model": self.model,
            "base_url": self.base_url,
            "allow_custom_endpoint": self.allow_custom_endpoint,
            "credential_env": self.credential_env,
            "credential_required": self.credential_required,
            "credential_present": self.credential_present,
            "runner_kind": self.runner_kind,
            "inference_location": self.inference_location,
            "upstream_provider": self.upstream_provider,
            "timeout_seconds": self.timeout_seconds,
            "policy": self.policy.to_dict(),
            "source": self.source,
            "provenance": {
                name: {"source": item.source, "detail": item.detail}
                for name, item in self.provenance.items()
            },
        }


def plan_hosted_execution(
    configuration: ProductConfiguration | None = None,
    *,
    cli_provider: str | None = None,
    cli_model: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> HostedPlan:
    """Resolve and validate the hosted plan from the trusted configuration.

    The complete backend/model/endpoint/credential-reference/routing
    combination is validated here, after the two optional overrides are applied,
    so a caller never selects a runner for one backend and then executes
    another.
    """

    plan, resolved = resolve_hosted_execution(
        configuration, cli_provider=cli_provider, cli_model=cli_model, environ=environ
    )
    # The older plan renderer cannot represent a qualified reasoning request.
    if resolved.reasoning_effort is not None:
        raise ConfigurationError(
            "llm_route_incompatible: hosted admission does not support reasoning route options",
            source=plan.source,
            diagnostic="llm_route_incompatible",
        )
    environment = os.environ if environ is None else environ
    key = plan.credential_env if plan.credential_required else None
    return replace(
        plan, credential_present=bool(key and environment.get(key, "").strip())
    )


def resolve_hosted_execution(
    configuration: ProductConfiguration | None = None,
    *,
    cli_provider: str | None = None,
    cli_model: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> tuple[HostedPlan, ResolvedInference]:
    """Validate the route and return its wire options before probing credentials."""
    configuration = (
        configuration if configuration is not None else default_configuration()
    )
    resolved = resolve_inference(
        configuration,
        cli_provider=cli_provider,
        cli_model=cli_model,
        environ=environ,
        defer_credentials=True,
    )
    if resolved.backend == "gemini" or (
        configuration.decision.enabled and configuration.decision.provider == "gemini"
    ):
        raise ConfigurationError(
            "Gemini is available in the core CLI; the hosted workflow has no Gemini credential route",
            source=configuration.source,
        )
    if resolved.backend in NATIVE_CLI_BACKENDS:
        raise ConfigurationError(
            "native external CLI review transports are standalone only",
            diagnostic="llm_route_incompatible",
        )
    if resolved.backend == "fixture":
        raise ConfigurationError(
            "backend 'fixture' is a local test backend and cannot be selected "
            f"for hosted execution; set inference.backend in "
            f"{configuration.source or '.reviewsensei.yml'} to one of "
            "local-ollama, cloud-ollama, openrouter, openai, or openai-compatible",
            source=configuration.source,
        )
    if resolved.backend == "ollama-cli":
        raise ConfigurationError(
            "Ollama CLI review is available only in standalone ReviewSensei",
            source=configuration.source,
            diagnostic="llm_route_incompatible",
        )
    policy = _hosted_policy(configuration)
    decision = configuration.decision
    if decision.enabled:
        if decision.provider == "ollama" and resolved.runner_kind != "local":
            raise ConfigurationError(
                "local decision inference requires the local hosted runner route"
            )
        validate_hosted_decision_credential(
            decision,
            backend=resolved.backend,
            base_url=resolved.base_url,
            credential_env=resolved.credential_env,
        )
    key = resolved.credential_env if resolved.credential_required else None
    # Preview and workflow execution must agree before either probes a key.
    expected_key = BACKEND_DEFAULTS[resolved.backend].credential_env
    if (
        resolved.backend == "openai-compatible"
        and not supports_first_party_chat_endpoint(resolved.base_url)
    ):
        # The validator returns the case-folded IDNA ASCII name. Ignore
        # the DNS root dot as well before selecting a gateway credential.
        ascii_host = validate_openai_compatible_endpoint(
            resolved.base_url, allow_custom_endpoint=resolved.allow_custom_endpoint
        )
        if (
            not resolved.allow_custom_endpoint
            or ascii_host.rstrip(".") == ALLOWLISTED_OPENAI_HOSTNAME
        ):
            raise ConfigurationError(
                "Hosted gateways require a distinct, explicitly trusted HTTPS endpoint",
                diagnostic="v6_invalid_provider_endpoint",
            )
        expected_key = HOSTED_GATEWAY_KEY
    if resolved.credential_required and key != expected_key:
        raise ConfigurationError(
            "Hosted credentials must match the selected endpoint's declared key",
            diagnostic="v6_undeclared_provider_credential",
        )
    configuration.validate_role_credentials(resolved.base_url, key)
    plan = _plan_from(resolved, policy, source=configuration.source)
    return replace(plan, decision=decision), resolved


def validate_hosted_decision_credential(
    decision: DecisionConfiguration,
    *,
    backend: str,
    base_url: str,
    credential_env: str | None,
) -> None:
    """Hosted review and remote decisions may reuse only the same origin's credential."""
    if decision.enabled and decision.provider == "ollama-cli":
        raise ConfigurationError(
            "Ollama CLI Decision is available only in standalone ReviewSensei",
            diagnostic="llm_route_incompatible",
        )
    route = REMOTE_DECISION_ROUTES.get(decision.provider or "")
    if not decision.enabled or route is None:
        return
    try:
        origin = urlsplit(base_url)
        valid = (
            (
                backend == route.review_backend
                or (decision.provider == "openai" and backend == "openai")
            )
            and decision.api_key_env == credential_env
            and origin.scheme == "https"
            and origin.hostname == route.hostname
            and origin.port in {None, 443}
            and "@" not in origin.netloc
        )
    except ValueError:
        valid = False
    if not valid:
        raise ConfigurationError(
            "hosted decision inference requires the explicitly named review credential "
            "on the same provider's HTTPS origin"
        )


def _hosted_policy(configuration: ProductConfiguration) -> HostedPolicy:
    github = configuration.github
    return HostedPolicy(
        automatic_reviews=github.automatic_reviews,
        writes=github.writes,
        reviews=github.reviews,
        mentions=github.mentions,
        learning=github.learning,
        artifacts=github.artifacts,
        operation_entry=github.operation_entry,
        publication_inventory=github.publication_inventory,
        review_quality=configuration.review.quality,
    )


def _plan_from(
    resolved: ResolvedInference,
    policy: HostedPolicy,
    *,
    source: str | None,
) -> HostedPlan:
    return HostedPlan(
        backend=resolved.backend,
        model=resolved.model,
        base_url=resolved.base_url,
        allow_custom_endpoint=resolved.allow_custom_endpoint,
        credential_env=resolved.credential_env,
        credential_required=resolved.credential_required,
        credential_present=resolved.credential_present,
        runner_kind=resolved.runner_kind,
        inference_location=resolved.inference_location,
        upstream_provider=resolved.upstream_provider,
        timeout_seconds=resolved.timeout_seconds,
        policy=policy,
        source=source,
        provenance=resolved.provenance,
    )


def hosted_plan_outputs(plan: HostedPlan) -> tuple[tuple[str, str], ...]:
    """Return the bounded plan as workflow-consumable output pairs.

    Only non-secret values are exported. A credential is named by its
    environment variable, never by its value.
    """

    def flag(value: bool) -> str:
        return "true" if value else "false"

    outputs = (
        ("backend", plan.backend),
        ("model", plan.model),
        ("base_url", plan.base_url),
        ("allow_custom_endpoint", flag(plan.allow_custom_endpoint)),
        ("runner_kind", plan.runner_kind),
        ("credential_env", plan.credential_env or ""),
        ("credential_required", flag(plan.credential_required)),
        ("inference_location", plan.inference_location),
        ("upstream_provider", plan.upstream_provider or ""),
        ("automatic_reviews", flag(plan.policy.automatic_reviews)),
        ("writes", flag(plan.policy.writes)),
        ("reviews", plan.policy.reviews),
        ("mentions", flag(plan.policy.mentions)),
        ("learning", plan.policy.learning),
        ("artifacts", plan.policy.artifacts),
        ("operation_entry", plan.policy.operation_entry),
        ("publication_inventory", plan.policy.publication_inventory),
        ("configuration_source", plan.source or ""),
    )
    return outputs


def render_github_outputs(outputs: Sequence[tuple[str, str]]) -> str:
    """Render output pairs in the Actions environment-file format.

    Every value uses a heredoc delimiter so a bounded value that happens to be
    empty, or to contain ``=``, is never reinterpreted. The workflow appends
    the result to its own ``$GITHUB_OUTPUT``; this module never reads that
    variable itself.
    """

    lines: list[str] = []
    for name, value in outputs:
        if _OUTPUT_NAME.fullmatch(name) is None:
            raise ConfigurationError(f"output name '{name}' is not supported")
        if "\r" in value:
            raise ConfigurationError(f"output '{name}' contains a carriage return")
        delimiter = f"RS_{name.upper()}"
        while delimiter in value:
            delimiter += "_EOF"
        lines.extend((f"{name}<<{delimiter}", value, delimiter))
    return "\n".join(lines) + "\n"


def write_github_outputs(path: Path, outputs: Sequence[tuple[str, str]]) -> None:
    """Append the rendered outputs to one explicit, caller-provided path.

    Environment files are append-only by contract: a step that truncates
    ``$GITHUB_OUTPUT`` would discard the outputs other steps already wrote.
    """

    with path.open("a", encoding="utf-8") as stream:
        stream.write(render_github_outputs(outputs))


def render_hosted_plan(plan: HostedPlan, *, as_json: bool) -> str:
    """Render the plan for a human reader or as one JSON document."""

    if as_json:
        return json.dumps(plan.to_dict(), indent=2) + "\n"
    credential = plan.credential_env or "none"
    if plan.credential_env:
        credential += (", required" if plan.credential_required else ", optional") + (
            ", present" if plan.credential_present else ", absent"
        )
    lines = [
        f"backend: {plan.backend} ({plan.source_of('backend').detail})",
        f"model: {plan.model} ({plan.source_of('model').detail})",
        f"endpoint: {plan.base_url} ({plan.source_of('base_url').detail})",
        f"custom endpoint permission: {_flag(plan.allow_custom_endpoint)}",
        f"runner requirement: {plan.runner_kind}",
        f"credential: {credential}",
    ]
    if plan.upstream_provider is not None:
        lines.append(f"upstream provider: {plan.upstream_provider}")
    if plan.timeout_seconds is not None:
        lines.append(f"timeout seconds: {plan.timeout_seconds:g}")
    lines.append(
        "github policy: "
        f"automatic_reviews={_flag(plan.policy.automatic_reviews)} "
        f"writes={_flag(plan.policy.writes)} reviews={plan.policy.reviews} "
        f"mentions={_flag(plan.policy.mentions)} learning={plan.policy.learning} "
        f"artifacts={plan.policy.artifacts}"
    )
    lines.append(f"configuration: {plan.source or 'none (packaged defaults)'}")
    lines.append("decision: " + json.dumps(plan.decision.to_dict(), sort_keys=True))
    return "\n".join(lines) + "\n"


def _flag(value: bool) -> str:
    return "true" if value else "false"


def load_and_plan_hosted(
    path: Path | None = None,
    *,
    cli_provider: str | None = None,
    cli_model: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> HostedPlan:
    """Load one configuration file and resolve the hosted plan from it."""

    return plan_hosted_execution(
        load_configuration(path),
        cli_provider=cli_provider,
        cli_model=cli_model,
        environ=environ,
    )
