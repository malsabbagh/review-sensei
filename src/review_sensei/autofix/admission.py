"""Pure inputs for one operator-enrolled, bounded repair.

Only the trusted adapter constructs a current finding. A marker, free-form
finding body or result selected by the requesting comment is insufficient.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import NoReturn

from ..errors import ReviewInputError
from ..outbound_privacy import require_outbound_clean
from ..sanitization import sanitize_autofix_context
from .contract import REQUEST, Document, digest, operation_key, validate_request


def refuse(reason: str) -> NoReturn:
    diagnostic = "autofix_" + reason
    raise ReviewInputError(diagnostic, diagnostic=diagnostic)


def finding_prefix(label: str) -> str:
    if type(label) is not str or not re.fullmatch(
        r"(?ai:RS-[a-f0-9]{6,64}|[a-f0-9]{64})", label
    ):
        refuse("invalid_finding")
    return label.lower().removeprefix("rs-")


@dataclass(frozen=True)
class RepairScope:
    """Approved by the operator outside the PR. Never inferred from prose."""

    repository: str
    repository_id: int
    pull_request: int
    head_sha: str
    review_id: int
    result_sha256: str
    finding_id: str
    path: str
    reads: tuple[str, ...]
    behavior: str
    oracle_sha256: str
    expires_at: int
    # The reviewed projection and the complete Git diff can differ. Bind both.
    diff_sha256: str
    policy_commit_sha: str
    policy_file_sha256: str
    review_policy_sha256: str
    review_configuration_sha256: str
    enabled: bool = False
    mode: str = "propose"

    def validate(self, *, now: int) -> None:
        if self.enabled is not True or self.mode not in (
            "propose",
            "explicit",
            "apply",
        ):
            refuse("disabled")
        if (
            not re.fullmatch(
                r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}", self.repository
            )
            or self.repository.split("/")[1] in {".", ".."}
            or any(
                type(n) is not int or n <= 0
                for n in (
                    self.repository_id,
                    self.pull_request,
                    self.review_id,
                    self.expires_at,
                )
            )
            or any(
                not re.fullmatch("[a-f0-9]{40}", oid)
                for oid in (self.head_sha, self.policy_commit_sha)
            )
            or any(
                not re.fullmatch("[a-f0-9]{64}", oid)
                for oid in (
                    self.result_sha256,
                    self.finding_id,
                    self.oracle_sha256,
                    self.diff_sha256,
                    self.policy_file_sha256,
                    self.review_policy_sha256,
                    self.review_configuration_sha256,
                )
            )
        ):
            refuse("invalid_enrollment")
        if self.expires_at <= now:
            refuse("expired")
        if not self.behavior.strip() or not self.path:
            refuse("needs_planning_define_expected_behavior_and_path")
        if (
            type(self.reads) is not tuple
            or len(self.reads) > 32
            or self.path in self.reads
            or len(set(self.reads)) != len(self.reads)
        ):
            refuse("invalid_scope")

    def policy_digest(self) -> str:
        """Bind the validated enrollment, including enabled state, mode,
        behavior, allowed files, oracle and diff. Expiry is checked separately.
        A new digest does not grant permission to repeat an existing operation.
        """
        policy = asdict(self)
        policy["reads"] = sorted(self.reads)
        del policy["expires_at"]
        return digest(policy)


@dataclass(frozen=True)
class CodeIdentity:
    provider: str
    model: str
    configuration_sha256: str


@dataclass(frozen=True)
class Admission:
    scope: RepairScope
    head_ref: str
    base_sha: str
    merge_base_sha: str
    tree_sha: str
    evidence_sha256: str
    actor_id: int
    source_id: int | None
    source_sha256: str
    files: tuple[tuple[str, str, str], ...]

    def request(self, route: CodeIdentity, *, now: int) -> Document:
        selected = self.scope
        selected.validate(now=now)
        if [f[0] for f in self.files] != sorted([selected.path, *selected.reads]):
            refuse("scope_changed")
        request = {
            "schema": REQUEST,
            "repository": selected.repository,
            "repository_id": selected.repository_id,
            "pull_request": selected.pull_request,
            "head_repository_id": selected.repository_id,
            "head_ref": self.head_ref,
            "base_sha": self.base_sha,
            "merge_base_sha": self.merge_base_sha,
            "head_sha": selected.head_sha,
            "tree_sha": self.tree_sha,
            "review_id": selected.review_id,
            "result_sha256": selected.result_sha256,
            "finding_id": selected.finding_id,
            "evidence_sha256": self.evidence_sha256,
            "diff_sha256": selected.diff_sha256,
            "actor_id": self.actor_id,
            "source_kind": "cli" if self.source_id is None else "issue_comment",
            "source_id": self.source_id,
            "source_sha256": self.source_sha256,
            "policy_sha256": selected.policy_digest(),
            "oracle_sha256": selected.oracle_sha256,
            "behavior": selected.behavior,
            "files": [
                {
                    "path": path,
                    "access": "write" if path == selected.path else "read",
                    "mode": mode,
                    "blob_sha": blob,
                }
                for path, mode, blob in self.files
            ],
            "provider": route.provider,
            "model": route.model,
            "configuration_sha256": route.configuration_sha256,
            "effects": ["propose"],
            "expires_at": selected.expires_at,
        }
        request["operation_key"] = operation_key(request)
        sanitized, provenance = sanitize_autofix_context(request)
        if provenance.outcome != "clean":
            sanitized["operation_key"] = operation_key(sanitized)
            request = sanitized
        validate_request(request, now=now)
        require_outbound_clean(request, surface="autofix_handoff")
        return request
