"""Credential-free inspection of one proposed v6 role split (ADR 0157).

This module has no transport or secret resolver. Its declarations can describe
an assignment, never authorize a job. Actual v6 admission stays in hosted.py.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path

from review_sensei.configuration import (
    DEFAULT_CONFIG_FILENAME,
    MAX_CONFIG_BYTES,
    parse_configuration_text,
    resolve_inference,
)
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.errors import ReviewInputError
from review_sensei.validation import read_bounded_utf8

from .v6_recovery_ledger import canonical_sha256, canonical_sha256_bytes


class RoleSetupError(ReviewInputError):
    """Only fixed setup codes cross the CLI boundary."""


@dataclass(frozen=True)
class RoleRoute:
    role: str
    profile: str
    model: str
    origin: str
    path: str
    credential: str
    upstream: str | None = None
    runner: str = "hosted"


# Only these exact paths participate in the offline qualification. Adapter
# registration or an equivalent-looking URL does not extend this table.
REVIEW = RoleRoute(
    "review",
    "cloud-ollama",
    "deepseek-v4.1-flash:cloud",
    "https://ollama.com",
    "/api/generate",
    "OLLAMA_API_KEY",
)
SHARED = RoleRoute(
    "decision",
    "cloud-ollama",
    "clef",
    "https://ollama.com",
    "/v1/systemone",
    "OLLAMA_API_KEY",
)
ISOLATED = RoleRoute(
    "decision",
    "openrouter",
    "typesafe/jev-1.13",
    "https://openrouter.ai",
    "/api/v1/systemone",
    "OPENROUTER_API_KEY",
    "typesafe",
)


@dataclass(frozen=True)
class StageReference:
    """Non-secret, policy-bound assignment for exactly one stage."""

    role: str
    origin: str
    credential: str
    policy_sha256: str
    configuration_sha256: str


@dataclass(frozen=True)
class RoleInspection:
    policy_sha256: str
    decision: DecisionConfiguration
    roles: tuple[RoleRoute, ...]

    def reference(self, role: RoleRoute) -> StageReference:
        if role not in self.roles:
            raise RoleSetupError("v6_role_not_planned")
        fingerprint = canonical_sha256(
            {
                "route": asdict(role),
                "policy_sha256": self.policy_sha256,
                "decision": self.decision.digest() if role.role == "decision" else None,
            }
        )
        return StageReference(
            role.role, role.origin, role.credential, self.policy_sha256, fingerprint
        )

    def check_assignments(
        self,
        assignments: Mapping[str, StageReference],
        *,
        current_policy_sha256: str,
        available_names: frozenset[str],
    ) -> None:
        """Compare the whole assignment before either stage may look up its key.

        This checks names, declared availability and identities only. Nothing
        here authenticates a binding or authorizes delivery of a secret.
        """
        if current_policy_sha256 != self.policy_sha256:
            raise RoleSetupError("v6_role_policy_stale")
        for role in self.roles:
            if assignments.get(role.role) != self.reference(role):
                raise RoleSetupError(f"v6_{role.role}_credential_binding_required")
            if role.credential not in available_names:
                raise RoleSetupError(f"v6_{role.role}_credential_unavailable")
        if len(assignments) != len(self.roles):
            raise RoleSetupError("v6_unexpected_role_binding")

    def report(self) -> dict[str, object]:
        roles = {}
        for role in self.roles:
            roles[role.role] = {
                **asdict(role),
                "configuration_sha256": self.reference(role).configuration_sha256,
                "allowed_data": (
                    "bounded_review_prompt"
                    if role.role == "review"
                    else "bounded_choice_questions_and_evidence"
                ),
                "selected_effort": None,
                "observed_model": None,
                "observed_effort": None,
                "identity": "unknown",
                "usage": {"calls": 0, "input_tokens": None, "output_tokens": None},
            }
        return {
            "schema": "v6-hosted-role-inspection/1",
            "policy_sha256": self.policy_sha256,
            "roles": roles,
            "decision_enabled": self.decision.enabled,
            "decision_digest": self.decision.digest(),
            "status": "held" if ISOLATED in self.roles else "inspection_only",
            "diagnostic": (
                "v6_isolated_decision_unqualified"
                if ISOLATED in self.roles
                else "v6_same_origin"
                if self.decision.enabled
                else "v6_decision_disabled"
            ),
            "live_authorized": False,
            "authorized_effects": [],
        }


def inspect_hosted_roles(policy_root: Path, expected_sha256: str) -> RoleInspection:
    """Read and parse the same bounded policy bytes without ambient overrides."""
    path = policy_root / DEFAULT_CONFIG_FILENAME
    if (
        policy_root.is_symlink()
        or not policy_root.is_dir()
        or path.is_symlink()
        or not path.is_file()
    ):
        raise RoleSetupError("v6_role_policy_unavailable")
    text = read_bounded_utf8(path, maximum=MAX_CONFIG_BYTES, label="role policy")
    observed = canonical_sha256_bytes(text.encode())
    if observed != expected_sha256:
        raise RoleSetupError("v6_role_policy_stale")
    config = parse_configuration_text(text, root=policy_root)
    review = resolve_inference(config, environ={}, defer_credentials=True)
    if (
        review.backend != REVIEW.profile
        or review.model != REVIEW.model
        or review.base_url + "/generate" != REVIEW.origin + REVIEW.path
        or review.runner_kind != REVIEW.runner
        or review.credential_env != REVIEW.credential
        or not review.credential_required
        or review.upstream_provider is not None
        or review.allow_custom_endpoint
        or config.advanced.endpoint.base_url is not None
    ):
        raise RoleSetupError("v6_review_route_unqualified")
    decision = config.decision
    if not decision.enabled:
        return RoleInspection(observed, decision, (REVIEW,))
    route = {r.profile: r for r in (SHARED, ISOLATED)}.get(decision.provider or "")
    if route is None:
        raise RoleSetupError("v6_decision_route_unqualified")
    if decision.api_key_env != route.credential:
        raise RoleSetupError("v6_decision_credential_binding_required")
    if (
        decision.model != route.model
        or decision.base_url is not None
        or decision.endpoint + "/systemone" != route.origin + route.path
        or decision.upstream_provider != route.upstream
        or not decision.allow_remote
    ):
        raise RoleSetupError("v6_decision_route_unqualified")
    config.validate_role_credentials(review.base_url, review.credential_env)
    return RoleInspection(observed, decision, (REVIEW, route))
