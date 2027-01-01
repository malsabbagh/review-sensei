"""Bounded run outcomes and publication-only recovery artifacts.

The review engine intentionally keeps this module provider-neutral.  It is a
small wire contract for callers that need to distinguish a skipped run from a
partial or failed run without retaining prompts, responses, or source text.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
import unicodedata
import uuid
from _thread import LockType
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Lock
from typing import Mapping

from .broker_diagnostics import outcome_broker_diagnostic
from .errors import ReviewInputError
from .outbound_privacy import privacy_run, require_outbound_clean
from .schemas import validate_public_document
from .stage_limits import MAX_STAGE_RETRIES, StageLimits
from .validation import (
    DEFAULT_REVIEW_LIMITS,
    DEFAULT_TOTAL_WORK_MAX_PROVIDER_CALLS,
    TOTAL_WORK_MAX_PROVIDER_CALLS_CEILING,
    ReviewLimits,
    utf8_size,
)

RUN_STATUSES = frozenset(
    {
        "reviewed",
        "partial",
        "skipped_stale",
        "skipped_policy",
        "provider_failed",
        "budget_exhausted",
        "publication_failed",
        "already_published",
        "action_required",
    }
)
_SNAPSHOT = re.compile(r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$")
MAX_RECOVERY_RESULT_BYTES = DEFAULT_REVIEW_LIMITS.max_result_bytes
MAX_RECOVERY_RESULT_DEPTH = 32
MAX_RECOVERY_RESULT_KEY_LENGTH = 256
MAX_STAGE_SUMMARY_ENTRIES = 64
MAX_STAGE_SUMMARY_KEY_LENGTH = 128
MAX_STAGE_SUMMARY_VALUE_LENGTH = 128
DEFAULT_RESOURCE_BUDGET_MAX_PROVIDER_CALLS = DEFAULT_TOTAL_WORK_MAX_PROVIDER_CALLS
DEFAULT_RESOURCE_BUDGET_MAX_RETRY_ATTEMPTS = MAX_STAGE_RETRIES
MAX_PRIMARY_OUTPUT_RETRIES = 3
DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS = 600_000
DEFAULT_RESOURCE_BUDGET_MAX_PROMPT_BYTES = 1_048_576
DEFAULT_RESOURCE_BUDGET_MAX_OUTPUT_BYTES = 1_048_576
RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING = TOTAL_WORK_MAX_PROVIDER_CALLS_CEILING
RESOURCE_BUDGET_TIMEOUT_MS_CEILING = 1_800_000
DEFAULT_RECOVERY_TTL_SECONDS = 6 * 60 * 60
MAX_RECOVERY_TTL_SECONDS = 24 * 60 * 60
PUBLIC_SCHEMA_VERSION = "1.0"
FAILURE_RUN_STATUSES = frozenset(
    {"provider_failed", "budget_exhausted", "publication_failed", "action_required"}
)
CHECK_PUBLICATION_DIAGNOSTICS = frozenset(
    {
        "check_permission",
        "check_capability_unavailable",
        "check_access_denied",
        "check_temporarily_unavailable",
        "check_publication_failed",
    }
)
PUBLIC_DIAGNOSTICS = frozenset(
    {
        "broker_rejected",
        "broker_temporarily_unavailable",
        "already_published",
        "approval_withheld",
        "app_authored",
        "cancelled",
        *CHECK_PUBLICATION_DIAGNOSTICS,
        "coverage-incomplete",
        "coverage-partial",
        "baseline_capacity_exceeded",
        "deadline_exceeded",
        "durable_baseline_recovery_required",
        "durable_finding_inventory_recovery_required",
        "draft_pr",
        "failed-attempt-budget-exhausted",
        "fork_not_allowed",
        "human_adjudication_open",
        "incomplete-coverage",
        "invalid_provider_output",
        "no-progress",
        "no_validated_result",
        "output_budget",
        "partial_coverage",
        "paused",
        "pr_not_open",
        "prompt_budget",
        "provider_call_limit",
        "provider_failed",
        "publication_ambiguous",
        "publication_failed",
        "publication_recovery_required",
        "qualification_unverified",
        "recovery_artifact_expired",
        "recovery_artifact_identity_mismatch",
        "recovery_artifact_incomplete",
        "recovery_artifact_missing",
        "recovery_artifact_stale",
        "recovery_artifact_tampered",
        "recovery_learning_prs_refused",
        "required_fixes_open",
        "review_incomplete",
        "review_threads_incomplete",
        "sanitization_unavailable",
        "secret_redacted",
        "skipped_pr_state",
        "skipped_repository_mismatch",
        "skipped_stale_base",
        "skipped_stale_head",
        "stage_failed",
        "transport_retry_exhausted",
        "unreviewed-head",
        "writes_disabled",
    }
)
_ACTIONS_SUMMARY_TITLES = {
    "reviewed": "Review completed",
    "partial": "Review completed with partial coverage",
    "skipped_stale": "Review skipped because the pull request is stale",
    "skipped_policy": "Review skipped by policy",
    "provider_failed": "Review failed during provider execution",
    "budget_exhausted": "Review stopped after exhausting a resource budget",
    "publication_failed": "Review publication failed",
    "already_published": "Review already published for this head",
    "action_required": "Review requires action",
}


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _aware_now(now: datetime | None = None) -> datetime:
    """Return an aware UTC timestamp, normalizing naive inputs when provided."""

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        return current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc)


def _parse_aware_datetime(value: str, *, label: str) -> datetime:
    normalized = value.replace("Z", "+00:00").replace("z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ReviewInputError(f"{label} is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ReviewInputError(f"{label} must include a timezone")
    return parsed


def _is_public_text(value: str) -> bool:
    return value.isprintable() and not any(
        unicodedata.category(character).startswith("C")
        or unicodedata.category(character) == "Cn"
        for character in value
    )


def _validate_stage_summary(stage_summary: Mapping[str, str]) -> None:
    if not isinstance(stage_summary, Mapping):
        raise ReviewInputError("run outcome stage_summary must be a mapping")
    if len(stage_summary) > MAX_STAGE_SUMMARY_ENTRIES:
        raise ReviewInputError("run outcome stage_summary has too many entries")
    for key, value in stage_summary.items():
        if (
            not isinstance(key, str)
            or not key
            or len(key) > MAX_STAGE_SUMMARY_KEY_LENGTH
            or not _is_public_text(key)
        ):
            raise ReviewInputError("run outcome stage_summary key is invalid")
        if (
            not isinstance(value, str)
            or not value
            or len(value) > MAX_STAGE_SUMMARY_VALUE_LENGTH
            or not _is_public_text(value)
        ):
            raise ReviewInputError("run outcome stage_summary value is invalid")


def _validate_recovery_window(*, created_at: str, expires_at: str) -> None:
    created = _parse_aware_datetime(created_at, label="recovery artifact created_at")
    expiry = _parse_aware_datetime(expires_at, label="recovery artifact expires_at")
    if expiry <= created:
        raise ReviewInputError("recovery artifact expires_at must be after created_at")


def _validate_recovery_identity(
    *,
    repository: str,
    pull_request_number: int,
    base_sha: str,
    head_sha: str,
) -> None:
    if (
        not isinstance(repository, str)
        or not repository.strip()
        or len(repository) > 256
    ):
        raise ReviewInputError("recovery artifact repository is invalid")
    if (
        isinstance(pull_request_number, bool)
        or not isinstance(pull_request_number, int)
        or pull_request_number < 1
    ):
        raise ReviewInputError("recovery artifact pull_request_number is invalid")
    if not isinstance(base_sha, str) or not _SNAPSHOT.fullmatch(base_sha):
        raise ReviewInputError("recovery artifact base_sha is invalid")
    if not isinstance(head_sha, str) or not _SNAPSHOT.fullmatch(head_sha):
        raise ReviewInputError("recovery artifact head_sha is invalid")


def _json_value_depth(value: object, *, limit: int = MAX_RECOVERY_RESULT_DEPTH) -> int:
    if limit < 1:
        raise ReviewInputError(
            "recovery artifact result exceeds the configured depth limit"
        )
    if isinstance(value, Mapping):
        if not value:
            return 1
        child_depths: list[int] = []
        for key, item in value.items():
            if (
                not isinstance(key, str)
                or not key
                or len(key) > MAX_RECOVERY_RESULT_KEY_LENGTH
            ):
                raise ReviewInputError("recovery artifact result key is invalid")
            child_depths.append(_json_value_depth(item, limit=limit - 1))
        return 1 + max(child_depths)
    if isinstance(value, (list, tuple)):
        if not value:
            return 1
        return 1 + max(_json_value_depth(item, limit=limit - 1) for item in value)
    return 1


def _canonical_recovery_result(result: Mapping[str, object]) -> str:
    """Validate and serialize a complete review result before hashing it.

    Recovery artifacts intentionally retain only publisher-validated
    ``review-result`` documents.  Partial or interrupted provider output must
    be normalized upstream before persistence; this helper does not accept a
    looser envelope.
    """

    if not isinstance(result, Mapping):
        raise ReviewInputError("recovery artifact result must be an object")
    document = dict(result)
    if document.get("provider_completion") == "unqualified":
        raise ReviewInputError(
            "recovery artifact requires qualified provider completion"
        )
    _json_value_depth(document)
    try:
        canonical = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            check_circular=True,
        )
    except RecursionError as exc:
        raise ReviewInputError(
            "recovery artifact result exceeds the configured depth limit"
        ) from exc
    except (TypeError, ValueError) as exc:
        raise ReviewInputError(
            "recovery artifact result is not JSON-serializable"
        ) from exc
    if len(canonical.encode("utf-8")) > MAX_RECOVERY_RESULT_BYTES:
        raise ReviewInputError(
            "recovery artifact result exceeds the configured size limit"
        )
    validate_public_document(document, "review-result")
    return canonical


@dataclass(frozen=True)
class ResourceBudget:
    """Declarative wire contract for one run's resource ceilings.

    Embedders publish these bounds alongside ``RunOutcome`` so callers can
    reason about budget exhaustion consistently.  ``ReviewService.run``
    enforces the ceilings: transport retries stay distinct from structural
    correction, primary output retries use ``primary_output_retry_limit``, and
    deadline admission is checked before and after each provider call. In-flight
    provider calls are not interrupted.

    Defaults are public ceilings, except that ``max_provider_calls`` (default
    8) and ``timeout_ms`` (default 600 seconds) may be raised to 64 calls and
    1,800 seconds.  Direct construction validates
    field types only; ``create(limits=...)`` is the fail-closed entry point that
    enforces both the public profile and the active ``ReviewLimits`` profile.
    Published result size is governed separately by ``ReviewLimits.max_result_bytes``.
    """

    max_provider_calls: int = DEFAULT_RESOURCE_BUDGET_MAX_PROVIDER_CALLS
    max_retry_attempts: int = DEFAULT_RESOURCE_BUDGET_MAX_RETRY_ATTEMPTS
    timeout_ms: int = DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS
    max_prompt_bytes: int = DEFAULT_RESOURCE_BUDGET_MAX_PROMPT_BYTES
    max_output_bytes: int = DEFAULT_RESOURCE_BUDGET_MAX_OUTPUT_BYTES

    def __post_init__(self) -> None:
        for name in (
            "max_provider_calls",
            "max_retry_attempts",
            "timeout_ms",
            "max_prompt_bytes",
            "max_output_bytes",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ReviewInputError(f"{name} must be a non-negative integer")

    @property
    def primary_output_retry_limit(self) -> int:
        """Permit three primary corrections while preserving tighter retry policies."""
        if self.max_retry_attempts < DEFAULT_RESOURCE_BUDGET_MAX_RETRY_ATTEMPTS:
            return self.max_retry_attempts
        return MAX_PRIMARY_OUTPUT_RETRIES

    def validate_against_limits(
        self, limits: ReviewLimits = DEFAULT_REVIEW_LIMITS
    ) -> None:
        for name in (
            "max_provider_calls",
            "max_retry_attempts",
            "timeout_ms",
            "max_prompt_bytes",
            "max_output_bytes",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ReviewInputError(f"{name} must be a non-negative integer")
        ceilings = {
            "max_provider_calls": RESOURCE_BUDGET_MAX_PROVIDER_CALLS_CEILING,
            "max_retry_attempts": DEFAULT_RESOURCE_BUDGET_MAX_RETRY_ATTEMPTS,
            "timeout_ms": RESOURCE_BUDGET_TIMEOUT_MS_CEILING,
            "max_prompt_bytes": limits.max_prompt_bytes,
            "max_output_bytes": limits.max_provider_response_bytes,
        }
        for name, ceiling in ceilings.items():
            if getattr(self, name) > ceiling:
                raise ReviewInputError(f"{name} exceeds the configured ceiling")

    @classmethod
    def create(
        cls,
        *,
        limits: ReviewLimits = DEFAULT_REVIEW_LIMITS,
        max_provider_calls: int = DEFAULT_RESOURCE_BUDGET_MAX_PROVIDER_CALLS,
        max_retry_attempts: int = DEFAULT_RESOURCE_BUDGET_MAX_RETRY_ATTEMPTS,
        timeout_ms: int = DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS,
        max_prompt_bytes: int = DEFAULT_RESOURCE_BUDGET_MAX_PROMPT_BYTES,
        max_output_bytes: int = DEFAULT_RESOURCE_BUDGET_MAX_OUTPUT_BYTES,
    ) -> "ResourceBudget":
        budget = cls(
            max_provider_calls=max_provider_calls,
            max_retry_attempts=max_retry_attempts,
            timeout_ms=timeout_ms,
            max_prompt_bytes=max_prompt_bytes,
            max_output_bytes=max_output_bytes,
        )
        budget.validate_against_limits(limits)
        return budget

    @classmethod
    def for_limits(
        cls, limits: ReviewLimits = DEFAULT_REVIEW_LIMITS
    ) -> "ResourceBudget":
        """Return the public budget profile clamped to ``limits``."""

        return cls.create(
            limits=limits,
            max_prompt_bytes=min(
                DEFAULT_RESOURCE_BUDGET_MAX_PROMPT_BYTES, limits.max_prompt_bytes
            ),
            max_output_bytes=min(
                DEFAULT_RESOURCE_BUDGET_MAX_OUTPUT_BYTES,
                limits.max_provider_response_bytes,
            ),
        )


@dataclass(frozen=True)
class RunOutcome:
    """Bounded run summary for one review attempt.

    ``stage_summary`` keys and values must be printable Unicode strings without
    control characters at runtime.  The public JSON schema enforces structural
    bounds only; runtime validation in ``__post_init__`` is authoritative for
    character content.
    """

    status: str
    repository: str | None = None
    pull_request_number: int | None = None
    base_sha: str | None = None
    head_sha: str | None = None
    stage_summary: Mapping[str, str] = field(default_factory=dict)
    provider_calls: int = 0
    retry_attempts: int = 0
    structural_retries: int = 0
    prompt_bytes: int = 0
    response_bytes: int = 0
    elapsed_ms: int = 0
    diagnostic: str | None = None
    provider_completion: str | None = None

    def __post_init__(self) -> None:
        if self.status not in RUN_STATUSES:
            raise ReviewInputError("run outcome status is unsupported")
        if self.repository is not None and (
            not isinstance(self.repository, str)
            or not self.repository.strip()
            or len(self.repository) > 256
        ):
            raise ReviewInputError("run outcome repository is invalid")
        if self.pull_request_number is not None and (
            isinstance(self.pull_request_number, bool)
            or not isinstance(self.pull_request_number, int)
            or self.pull_request_number < 1
        ):
            raise ReviewInputError("run outcome pull_request_number is invalid")
        for name in (
            "provider_calls",
            "retry_attempts",
            "structural_retries",
            "prompt_bytes",
            "response_bytes",
            "elapsed_ms",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ReviewInputError(f"run outcome {name} must be non-negative")
        if self.base_sha is not None and not _SNAPSHOT.fullmatch(self.base_sha):
            raise ReviewInputError(
                "run outcome base_sha must be a commit or snapshot digest"
            )
        if self.head_sha is not None and not _SNAPSHOT.fullmatch(self.head_sha):
            raise ReviewInputError(
                "run outcome head_sha must be a commit or snapshot digest"
            )
        if self.diagnostic is not None and (
            not isinstance(self.diagnostic, str) or len(self.diagnostic) > 512
        ):
            raise ReviewInputError("run outcome diagnostic is too long")
        if self.provider_completion not in (None, "unqualified"):
            raise ReviewInputError("run outcome provider completion is unsupported")
        _validate_stage_summary(self.stage_summary)

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "schema_version": PUBLIC_SCHEMA_VERSION,
            "status": self.status,
            "repository": self.repository,
            "pull_request_number": self.pull_request_number,
            "base_sha": self.base_sha,
            "head_sha": self.head_sha,
            "stage_summary": dict(self.stage_summary),
            "provider_calls": self.provider_calls,
            "retry_attempts": self.retry_attempts,
            "structural_retries": self.structural_retries,
            "prompt_bytes": self.prompt_bytes,
            "response_bytes": self.response_bytes,
            "elapsed_ms": self.elapsed_ms,
            "diagnostic": self.diagnostic,
        }
        if self.provider_completion is not None:
            value["provider_completion"] = self.provider_completion
        validate_public_document(value, "run-outcome")
        return value


@dataclass(frozen=True)
class RecoveryArtifact:
    """Identity-bound, opt-in artifact for publication-only recovery.

    The embedded ``result`` must already be a complete, schema-valid
    ``review-result`` document.  Partial run payloads belong in ``RunOutcome``,
    not in a recovery artifact.
    """

    repository: str
    pull_request_number: int
    base_sha: str
    head_sha: str
    result: Mapping[str, object]
    created_at: str
    expires_at: str
    result_sha256: str

    def __post_init__(self) -> None:
        _validate_recovery_identity(
            repository=self.repository,
            pull_request_number=self.pull_request_number,
            base_sha=self.base_sha,
            head_sha=self.head_sha,
        )
        if not isinstance(self.created_at, str) or not self.created_at.strip():
            raise ReviewInputError("recovery artifact created_at is invalid")
        if not isinstance(self.expires_at, str) or not self.expires_at.strip():
            raise ReviewInputError("recovery artifact expires_at is invalid")
        if not isinstance(self.result_sha256, str) or not re.fullmatch(
            r"^[a-f0-9]{64}$", self.result_sha256
        ):
            raise ReviewInputError("recovery artifact result_sha256 is invalid")
        _validate_recovery_window(
            created_at=self.created_at, expires_at=self.expires_at
        )
        canonical = _canonical_recovery_result(self.result)
        if _digest(canonical) != self.result_sha256:
            raise ReviewInputError("recovery artifact integrity check failed")
        object.__setattr__(self, "result", json.loads(canonical))

    @classmethod
    def create(
        cls,
        *,
        repository: str,
        pull_request_number: int,
        base_sha: str,
        head_sha: str,
        result: Mapping[str, object],
        expires_at: str,
        created_at: str | None = None,
        now: datetime | None = None,
    ) -> "RecoveryArtifact":
        _validate_recovery_identity(
            repository=repository,
            pull_request_number=pull_request_number,
            base_sha=base_sha,
            head_sha=head_sha,
        )
        if created_at is not None:
            _parse_aware_datetime(created_at, label="recovery artifact created_at")
        _parse_aware_datetime(expires_at, label="recovery artifact expires_at")
        if created_at is None:
            created = _aware_now(now).replace(microsecond=0).isoformat()
        else:
            created = created_at
        _validate_recovery_window(created_at=created, expires_at=expires_at)
        canonical = _canonical_recovery_result(result)
        return cls(
            repository,
            pull_request_number,
            base_sha,
            head_sha,
            json.loads(canonical),
            created,
            expires_at,
            _digest(canonical),
        )

    def validate(
        self,
        *,
        repository: str,
        pull_request_number: int,
        base_sha: str,
        head_sha: str,
        now: datetime | None = None,
    ) -> None:
        if (
            self.repository,
            self.pull_request_number,
            self.base_sha,
            self.head_sha,
        ) != (repository, pull_request_number, base_sha, head_sha):
            raise ReviewInputError(
                "recovery artifact identity does not match current review",
                diagnostic="recovery_artifact_identity_mismatch",
            )
        canonical = _canonical_recovery_result(self.result)
        if _digest(canonical) != self.result_sha256:
            raise ReviewInputError(
                "recovery artifact integrity check failed",
                diagnostic="recovery_artifact_tampered",
            )
        expiry = _parse_aware_datetime(
            self.expires_at, label="recovery artifact expiry"
        )
        if expiry <= _aware_now(now):
            raise ReviewInputError(
                "recovery artifact has expired",
                diagnostic="recovery_artifact_expired",
            )

    def to_dict(self) -> dict[str, object]:
        _canonical_recovery_result(self.result)
        value = {
            "schema_version": PUBLIC_SCHEMA_VERSION,
            "repository": self.repository,
            "pull_request_number": self.pull_request_number,
            "base_sha": self.base_sha,
            "head_sha": self.head_sha,
            "result": dict(self.result),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "result_sha256": self.result_sha256,
        }
        validate_public_document(value, "recovery-artifact")
        return value


def sanitize_diagnostic(value: str | None) -> str | None:
    """Return a closed diagnostic token, never caller or provider text."""

    if value is None:
        return None
    if value in PUBLIC_DIAGNOSTICS:
        return value
    return "secret_redacted"


def run_outcome_exit_code(status: str) -> int:
    """Return the CLI exit status for one structured run outcome."""

    return 1 if status in FAILURE_RUN_STATUSES else 0


# The local review exit contract is separate from the operational host
# contract above: 0 means the review completed with no required fixes, 1 means
# it completed with required fixes remaining, and 2 means it could not complete
# or needs a human decision.
REVIEW_EXIT_CLEAN = 0
REVIEW_EXIT_REQUIRED_FIXES = 1
REVIEW_EXIT_INCOMPLETE = 2
COMPLETED_REVIEW_STATUSES = frozenset({"reviewed"})
_REVIEW_EXIT_REASONS = {
    "partial": "coverage-partial",
    "skipped_stale": "change-superseded",
    "skipped_policy": "skipped-by-policy",
    "provider_failed": "provider-failed",
    "budget_exhausted": "resource-budget-exhausted",
    "publication_failed": "publication-failed",
    "already_published": "already-published",
    "action_required": "human-intervention-required",
}


def review_exit_code(
    *,
    status: str,
    required_fixes: bool,
    required_decisions: bool = False,
) -> int:
    """Return the documented local review exit code for one run outcome.

    Only a run that produced a review document can exit 0 or 1; every other
    status means this invocation produced no review for its caller. When a
    completed review still has findings requiring a human decision, exit 2
    takes precedence over exit 1 and exit 0.
    """

    if status not in COMPLETED_REVIEW_STATUSES:
        return REVIEW_EXIT_INCOMPLETE
    if required_decisions:
        return REVIEW_EXIT_INCOMPLETE
    return REVIEW_EXIT_REQUIRED_FIXES if required_fixes else REVIEW_EXIT_CLEAN


def review_exit_reason(
    *,
    status: str,
    diagnostic: str | None = None,
    required_decisions: bool = False,
) -> str | None:
    """Return the structured reason for a non-completing review exit.

    The reason is a closed token: the published run-outcome diagnostic when the
    outcome carries one, otherwise the documented reason for the run status.
    """

    if status in COMPLETED_REVIEW_STATUSES:
        return "human-intervention-required" if required_decisions else None
    token = sanitize_diagnostic(diagnostic)
    if token is not None and token != "secret_redacted":
        return token
    return _REVIEW_EXIT_REASONS.get(status, "review-incomplete")


def render_actions_summary(outcome: RunOutcome) -> str:
    """Return a human-readable Actions summary without source or secrets."""

    title = _ACTIONS_SUMMARY_TITLES.get(outcome.status, "Review run finished")
    broker = outcome_broker_diagnostic(outcome.diagnostic, outcome.stage_summary)
    if broker is not None:
        return (
            "## Broker request could not complete\n"
            f"- status: `{outcome.status}`\n"
            f"- diagnostic: `{outcome.diagnostic}`\n"
            f"- {broker.message()}\n"
        )
    lines = [
        f"## {title}",
        f"- status: `{outcome.status}`",
        f"- provider_calls: {outcome.provider_calls}",
        f"- retry_attempts: {outcome.retry_attempts}",
        f"- structural_retries: {outcome.structural_retries}",
        f"- prompt_bytes: {outcome.prompt_bytes}",
        f"- response_bytes: {outcome.response_bytes}",
        f"- elapsed_ms: {outcome.elapsed_ms}",
    ]
    if outcome.pull_request_number is not None:
        lines.append(f"- pull_request: {outcome.pull_request_number}")
    if outcome.diagnostic:
        lines.append(f"- diagnostic: `{sanitize_diagnostic(outcome.diagnostic)}`")
    if outcome.diagnostic in CHECK_PUBLICATION_DIAGNOSTICS:
        lines.append("- warning: Check publication could not be confirmed.")
    if outcome.stage_summary:
        lines.append("- stages:")
        for name, status in outcome.stage_summary.items():
            lines.append(f"  - `{name}`: {status}")
    return "\n".join(lines) + "\n"


def emit_host_outcome(outcome: RunOutcome, *, output_path: Path | None = None) -> None:
    """Emit sanitized stderr diagnostics, JSON and optional Actions summaries.

    Baseline reason fields use a closed vocabulary on every emitted surface.
    Successful outcomes without diagnostics remain quiet on stderr.
    """

    stages = dict(outcome.stage_summary)
    if "baseline_recovery" in stages or "baseline_refresh" in stages:
        from .baseline import BASELINE_RECOVERY_REASONS, RECOVERABLE_FALLBACK_REASONS

        for stage_field, allowed in (
            ("baseline_recovery", BASELINE_RECOVERY_REASONS),
            ("baseline_refresh", RECOVERABLE_FALLBACK_REASONS),
        ):
            if stage_field in stages and stages[stage_field] not in allowed:
                stages[stage_field] = "unverifiable-scope"
    outcome = replace(
        outcome,
        diagnostic=sanitize_diagnostic(outcome.diagnostic),
        stage_summary=stages,
    )
    if privacy_run() is not None:
        require_outbound_clean(outcome.to_dict(), surface="review_outcome")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            require_outbound_clean(
                render_actions_summary(outcome), surface="actions_summary"
            )
    if outcome.diagnostic is not None:
        reason = stages.get("baseline_recovery")
        print(
            "review-sensei: "
            + (
                "warning: check publication could not be confirmed: "
                if outcome.diagnostic in CHECK_PUBLICATION_DIAGNOSTICS
                else ""
            )
            + f"{outcome.status}: {outcome.diagnostic}"
            + (f": {reason}" if reason is not None else ""),
            file=sys.stderr,
        )
    if outcome.provider_completion == "unqualified":
        print(
            "review-sensei: Provider completion is unqualified. "
            "The transport omitted its stop reason.",
            file=sys.stderr,
        )
    document = json.dumps(outcome.to_dict(), indent=2) + "\n"
    if output_path is not None:
        output_path.write_text(document, encoding="utf-8")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as handle:
            handle.write(render_actions_summary(outcome))
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with Path(github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"outcome_status={outcome.status}\n")
            if outcome.diagnostic is not None:
                handle.write(f"outcome_diagnostic={outcome.diagnostic}\n")


def recovery_expires_at(
    *,
    ttl_seconds: int = DEFAULT_RECOVERY_TTL_SECONDS,
    now: datetime | None = None,
) -> str:
    """Return an aware ISO-8601 expiry no later than the public TTL ceiling."""

    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise ReviewInputError("recovery ttl_seconds must be an integer")
    if ttl_seconds < 1 or ttl_seconds > MAX_RECOVERY_TTL_SECONDS:
        raise ReviewInputError("recovery ttl_seconds exceeds the configured ceiling")
    created = _aware_now(now).replace(microsecond=0)
    return (created + timedelta(seconds=ttl_seconds)).isoformat()


def outcome_for_skip_reason(
    skip_reason: str | None,
    *,
    repository: str | None = None,
    pull_request_number: int | None = None,
    base_sha: str | None = None,
    head_sha: str | None = None,
) -> RunOutcome:
    """Return a skip outcome for an ineligible execution plan."""

    status = (
        "skipped_stale" if skip_reason and "stale" in skip_reason else "skipped_policy"
    )
    diagnostic = sanitize_diagnostic(skip_reason) if skip_reason else "skipped_pr_state"
    return RunOutcome(
        status,
        repository=repository,
        pull_request_number=pull_request_number,
        base_sha=base_sha,
        head_sha=head_sha,
        diagnostic=diagnostic,
    )


@dataclass
class ResourceBudgetTracker:
    """Mutable admission counters for one ``ResourceBudget`` envelope."""

    budget: ResourceBudget
    monotonic: Callable[[], float] = time.monotonic
    sleeper: Callable[[float], None] = time.sleep
    started: float = field(init=False)
    execution_identity: str = field(
        default_factory=lambda: uuid.uuid4().hex, init=False
    )
    provider_calls: int = 0
    transport_retries: int = 0
    structural_retries: int = 0
    prompt_bytes: int = 0
    response_bytes: int = 0

    # A caller continuing unified discovery in the same execution can carry the
    # original per-stage planner allowances forward independently of dispatches.
    # The legacy prompt counter remains available to callers and old receipts.
    request_body_bytes: int | None = field(default=None, init=False)
    remaining_discovery_chunks: dict[str, int] | None = None
    request_window_bytes: int | None = field(default=None, init=False)
    dispatch_lock: LockType = field(
        default_factory=Lock, init=False, repr=False, compare=False
    )
    discovery_expansion_used: bool = field(default=False, init=False)
    discovery_subdivision_remaining: int | None = field(default=None, init=False)
    # Unresolved response allowances share the same lifetime as observed bytes.
    response_bytes_reserved: int = field(default=0, init=False)
    unqualified_review_outputs: int = field(default=0, init=False)
    # Hosts opt in only after binding this mode into the original operation.
    # Actual Decision API transport is counted but is not an LLM-cap debit.
    count_decision_api_against_call_limit: bool = field(default=True, init=False)
    decision_api_calls: int = field(default=0, init=False)

    def record_review_output(self, provider: object) -> None:
        if getattr(provider, "provider_completion", None) == "unqualified":
            with self.dispatch_lock:
                self.unqualified_review_outputs += 1

    @property
    def metered_provider_calls(self) -> int:
        return self.provider_calls - (
            0 if self.count_decision_api_against_call_limit else self.decision_api_calls
        )

    def __post_init__(self) -> None:
        self.started = self.monotonic()

    def elapsed_ms(self) -> int:
        return max(0, int((self.monotonic() - self.started) * 1000))

    def remaining_seconds(self) -> float:
        # Keep fractional milliseconds for transport admission. Rounding elapsed
        # time down would grant a request more than the original allowance.
        elapsed = max(0.0, self.monotonic() - self.started)
        return max(0.0, self.budget.timeout_ms / 1000 - elapsed)

    def input_window(self, ceiling: int | None = None) -> int:
        """Only narrow the review-wide input window, never replenish a budget."""
        limit = self.budget.max_prompt_bytes
        if self.request_window_bytes is not None:
            limit = min(limit, self.request_window_bytes)
        return min(limit, ceiling) if ceiling is not None else limit

    @property
    def discovery_call_limit(self) -> int:
        """Number of calls admitted to this discovery allocation, including prior charges."""
        return self.budget.max_provider_calls

    def admit_call(self, prompt: str) -> str | None:
        """Return a diagnostic token when a provider call cannot start."""

        return self._admit_call(
            prompt,
            call_limit_reached=self.metered_provider_calls
            >= self.budget.max_provider_calls,
        )

    def admit_decision_api_call(self, prompt: str) -> str | None:
        if self.count_decision_api_against_call_limit:
            return self.admit_call(prompt)
        return self._admit_call(prompt, call_limit_reached=False)

    def _admit_call(self, prompt: str, *, call_limit_reached: bool) -> str | None:
        if self.elapsed_ms() >= self.budget.timeout_ms:
            return "deadline_exceeded"
        if call_limit_reached:
            return "provider_call_limit"
        size = utf8_size(prompt, label="review prompt")
        if size > self.budget.max_prompt_bytes:
            return "prompt_budget"
        return None

    # Meter actual sends under dispatch_lock. The parent tracker and original
    # deadline remain authoritative even when a stage requests a larger budget.
    stage_usage: dict[str, tuple[int, int]] = field(default_factory=dict, init=False)

    _unattributed_stage_calls: int = field(default=0, init=False)
    _unattributed_stage_retries: int = field(default=0, init=False)

    def retain_unattributed_spend(self) -> None:
        """Older aggregate receipts cannot grant a fresh per-stage allowance.

        Treat unassigned spend as a possible charge against each stage. Never
        manufacture attributed receipts or debit the aggregate a second time.
        """
        self._unattributed_stage_calls = max(
            self._unattributed_stage_calls,
            self.metered_provider_calls
            - sum(row[0] for row in self.stage_usage.values()),
        )
        self._unattributed_stage_retries = max(
            self._unattributed_stage_retries,
            self.transport_retries
            + self.structural_retries
            - sum(row[1] for row in self.stage_usage.values()),
        )

    def admit_stage(self, limits: StageLimits, *, retry: bool = False) -> str | None:
        calls, retries = self.stage_usage.get(limits.scope, (0, 0))
        calls += self._unattributed_stage_calls
        retries += self._unattributed_stage_retries
        if limits.max_calls is not None and calls >= limits.max_calls:
            return "provider_call_limit"
        if retry and limits.max_retries is not None and retries >= limits.max_retries:
            return "transport_retry_exhausted"
        return None

    def charge_stage(self, limits: StageLimits, *, retry: bool = False) -> None:
        if limits.metered:
            calls, retries = self.stage_usage.get(limits.scope, (0, 0))
            self.stage_usage[limits.scope] = (calls + 1, retries + int(retry))

    def record_prompt_attempt(self, prompt: str) -> None:
        self.prompt_bytes += utf8_size(prompt, label="review prompt")

    def record_provider_call(self) -> None:
        self.provider_calls += 1

    def record_response(self, response_text: str) -> None:
        if response_text:
            self.response_bytes += utf8_size(response_text, label="provider response")

    def record_call(self, prompt: str, response_text: str = "") -> None:
        self.record_prompt_attempt(prompt)
        self.record_provider_call()
        self.record_response(response_text)

    @property
    def charged_input_bytes(self) -> int:
        return (
            self.prompt_bytes
            if self.request_body_bytes is None
            else self.request_body_bytes
        )

    def record_packed_request(self, source_bytes: int, body_bytes: int | None) -> None:
        if body_bytes is not None or self.request_body_bytes is not None:
            self.request_body_bytes = self.charged_input_bytes + (
                source_bytes if body_bytes is None else body_bytes
            )
        self.prompt_bytes += source_bytes
        self.record_provider_call()

    def admit_transport_retry(self, retry_after_seconds: float | None) -> str | None:
        if self.transport_retries >= self.budget.max_retry_attempts:
            return "transport_retry_exhausted"
        if self.elapsed_ms() >= self.budget.timeout_ms:
            return "deadline_exceeded"
        wait = 0.0 if retry_after_seconds is None else float(retry_after_seconds)
        # A retry still needs positive time after the backoff.
        if wait >= self.remaining_seconds():
            return "deadline_exceeded"
        if self.metered_provider_calls >= self.discovery_call_limit:
            return "provider_call_limit"
        return None

    def sleep_transport_retry(self, retry_after_seconds: float | None) -> None:
        wait = (
            0.0
            if not retry_after_seconds
            else min(float(retry_after_seconds), self.remaining_seconds())
        )
        if wait > 0:
            self.sleeper(wait)
        self.transport_retries += 1
