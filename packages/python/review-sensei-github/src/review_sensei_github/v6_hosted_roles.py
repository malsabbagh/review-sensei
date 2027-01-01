"""Credential-free inspection of one proposed v6 role split (ADR 0157).

This module has no transport or secret resolver. Its declarations can describe
an assignment, never authorize a job. Actual v6 admission stays in hosted.py.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from contextlib import ExitStack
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
        assigned = set(assignments)
        if assigned - {role.role for role in self.roles}:
            raise RoleSetupError("v6_unexpected_role_binding")
        for role in self.roles:
            if role.role not in assigned or assignments[role.role] != self.reference(
                role
            ):
                raise RoleSetupError(f"v6_{role.role}_credential_binding_required")
            if role.credential not in available_names:
                raise RoleSetupError(f"v6_{role.role}_credential_unavailable")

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


_POLICY_OPENAT = (
    os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.stat in os.supports_follow_symlinks
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
)


def _portable_policy_stat(path: Path) -> os.stat_result:
    """Check from the anchor down, including Windows directory junctions."""
    for component in (*reversed(path.parents), path):
        info = component.lstat()
        is_reparse = bool(
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        )
        if (
            stat.S_ISLNK(info.st_mode)
            or is_reparse
            or (component != path and not stat.S_ISDIR(info.st_mode))
        ):
            raise OSError
    return info


def _read_policy(root: Path, *, filename: str = DEFAULT_CONFIG_FILENAME) -> bytes:
    if filename not in {DEFAULT_CONFIG_FILENAME, ".sensei.yml"}:
        raise RoleSetupError("v6_role_policy_unavailable")
    return _read_bounded_file(root.absolute() / filename, MAX_CONFIG_BYTES)


def _read_bounded_file(path: Path, limit: int) -> bytes:
    """Open one regular file without trusting a previous path check."""
    try:
        if ".." in path.parts or path.drive.startswith("\\\\"):
            raise OSError
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with ExitStack() as parents:
            directory = None
            if _POLICY_OPENAT:
                flags |= os.O_NOFOLLOW
                for part in path.parts[:-1]:
                    directory = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
                    parents.callback(os.close, directory)
                before = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            else:
                before = _portable_policy_stat(path)
            if not stat.S_ISREG(before.st_mode):
                raise OSError
            fd = os.open(
                path.name if directory is not None else path, flags, dir_fd=directory
            )
            with os.fdopen(fd, "rb") as stream:
                if not os.path.samestat(before, os.fstat(fd)):
                    raise OSError
                data = stream.read(limit + 1)
                if not _POLICY_OPENAT and not os.path.samestat(
                    before, _portable_policy_stat(path)
                ):
                    raise OSError
    except (OSError, ValueError):
        raise RoleSetupError("v6_role_policy_unavailable") from None
    if len(data) > limit:
        raise RoleSetupError("v6_role_policy_invalid")
    return data


def inspect_hosted_roles(policy_root: Path, expected_sha256: str) -> RoleInspection:
    """Read and parse the same bounded policy bytes without ambient overrides."""
    shared = policy_root / ".sensei.yml"
    if shared.exists() or shared.is_symlink():
        # This separate, single-file inspection protocol cannot attest a second input.
        raise RoleSetupError("v6_role_overrides_forbidden")
    data = _read_policy(policy_root)
    observed = canonical_sha256_bytes(data)
    if observed != expected_sha256:
        raise RoleSetupError("v6_role_policy_stale")
    # Parse only this snapshot. Inspection never loads root-relative sources.
    config = parse_configuration_text(data.decode("utf-8"), root=policy_root)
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
    # Profile, model and upstream mismatches share one bounded diagnostic.
    # Installing another adapter cannot expand this reviewed matrix.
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
