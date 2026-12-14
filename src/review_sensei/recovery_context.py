"""Bounded, content-addressed original recovery-context retention and handoff (G17).

This module censuses and authenticates the minimum non-sensitive digests and
bindings required to recover publication or continuation in a fresh process
without re-running model inference, while strictly excluding raw prompts,
unified diffs, provider outputs, and credentials per ``docs/data-handling.md``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from itertools import islice
from pathlib import Path
from typing import Any

from .api_work import (
    ACCOUNTING_VERSION,
    LEGACY_ACCOUNTING_VERSION,
    PARTITIONED_ACTION_ACCOUNTING_VERSION,
)
from .errors import ReviewInputError
from .outcomes import DEFAULT_RECOVERY_TTL_SECONDS, MAX_RECOVERY_TTL_SECONDS
from .session import (
    MAX_SESSION_COMMENT_BYTES as MAX_SESSION_COMMENT_BYTES,
)
from .session import (
    MAX_SESSION_RECORD_BYTES as MAX_SESSION_RECORD_BYTES,
)

_MAX_SAFE_TEXT_LENGTH = 200
_MAX_SAFE_STEPS = 8
_MAX_COUNTER_VALUE = 9_007_199_254_740_991
_MAX_VALIDATED_STRING_LENGTH = 1_024
_SECRET_LIKE_RE = re.compile(
    r"(?:"
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{8,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{8,}"
    r"|\bsk-[A-Za-z0-9_-]{8,}"
    r"|\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}"
    r"|-----BEGIN [A-Z0-9 ]*KEY-----"
    r"|PRIVATE[\s_-]*KEY"
    r"|(?:api[_-]?key|secret|password|access[_-]?token)\s*[:=]"
    r"|https?://[^\s/@]+:[^\s/@]+@"
    r"|diff --git "
    r"|@@ -\d+"
    r")",
    re.IGNORECASE,
)
_CLASSIFIER_OUTCOMES = frozenset(
    {
        "supported_read_only_observation",
        "eligible_recovery_awaiting_authorization",
        "missing_evidence",
        "provenance_mismatch",
        "unsupported_legacy_state",
        "explicit_human_decision_required",
    }
)
_RECOVERY_ACTIONS = frozenset(
    {
        "no_action_needed",
        "replay_retained_result",
        "review_remaining",
        "verify_convergence",
        "supply_original_context_or_rescan",
        "rescan_under_pinned_provenance",
        "reconcile_owned_readback_then_hold_or_dispose",
        "controlled_reenrollment",
    }
)
_RECOVERY_COMMANDS = frozenset(
    {
        "none",
        "@reviewsensei verify",
        "@reviewsensei review remaining",
        "@reviewsensei rescan",
        "supply-original-recovery-context",
        "reconcile-owned-readback",
        "controlled-reenroll",
    }
)


def _reject_secret_or_control(value: str, *, field: str) -> None:
    if len(value) > _MAX_VALIDATED_STRING_LENGTH:
        raise ReviewInputError(f"{field} exceeds maximum bounded length")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ReviewInputError(f"{field} contains control characters")
    if _SECRET_LIKE_RE.search(value) is not None:
        raise ReviewInputError(f"{field} contains secret-like or raw-diff content")


def _exact_false_authority(value: object, *, field: str = "authority") -> bool:
    if value is not False:
        raise ReviewInputError(f"{field} must be exactly False; diagnostics grant none")
    return False


def _exact_bool(value: object, *, field: str) -> bool:
    if type(value) is not bool:
        raise ReviewInputError(f"{field} must be a boolean")
    return value


def _non_negative_int(value: object, *, field: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_COUNTER_VALUE:
        raise ReviewInputError(f"{field} must be a bounded non-negative integer")
    return value


def _closed_choice(value: object, choices: frozenset[str], *, field: str) -> str:
    if not isinstance(value, str):
        raise ReviewInputError(f"{field} must be one of {sorted(choices)}")
    _reject_secret_or_control(value, field=field)
    if value not in choices:
        raise ReviewInputError(f"{field} must be one of {sorted(choices)}")
    return value


def _require_mapping_keys(
    data: object, *, required: frozenset[str], optional: frozenset[str], label: str
) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise ReviewInputError(f"{label} must be a JSON object")
    keys = set(data.keys())
    missing = required - keys
    extra = keys - required - optional
    if missing:
        raise ReviewInputError(f"{label} missing required fields: {sorted(missing)}")
    if extra:
        raise ReviewInputError(f"{label} has unexpected fields: {sorted(extra)}")
    return data


@dataclass(frozen=True)
class RecoveryPrescription:
    """Deterministic, bounded recovery path attached to every outcome."""

    action: str
    command: str
    requires_fresh_inference: bool
    steps: tuple[str, ...]
    preserves_obligations: bool = True
    preserves_reservations: bool = True
    preserves_unknown_charges: bool = True
    authority: bool = False

    def __post_init__(self) -> None:
        _exact_false_authority(self.authority, field="authority")
        if self.preserves_obligations is not True:
            raise ReviewInputError("preserves_obligations must be True")
        if self.preserves_reservations is not True:
            raise ReviewInputError("preserves_reservations must be True")
        if self.preserves_unknown_charges is not True:
            raise ReviewInputError("preserves_unknown_charges must be True")
        object.__setattr__(
            self,
            "action",
            _closed_choice(self.action, _RECOVERY_ACTIONS, field="recovery.action"),
        )
        object.__setattr__(
            self,
            "command",
            _closed_choice(self.command, _RECOVERY_COMMANDS, field="recovery.command"),
        )
        object.__setattr__(
            self,
            "requires_fresh_inference",
            _exact_bool(
                self.requires_fresh_inference, field="recovery.requires_fresh_inference"
            ),
        )
        if isinstance(self.steps, (str, bytes)) or not isinstance(self.steps, Sequence):
            raise ReviewInputError("recovery.steps must be a sequence of step strings")
        normalized_steps = tuple(self.steps)
        if not 1 <= len(normalized_steps) <= _MAX_SAFE_STEPS:
            raise ReviewInputError("recovery.steps must contain 1..8 bounded steps")
        for idx, step in enumerate(normalized_steps):
            if (
                not isinstance(step, str)
                or not step.strip()
                or len(step) > _MAX_SAFE_TEXT_LENGTH
            ):
                raise ReviewInputError(f"recovery.steps[{idx}] must be bounded text")
            _reject_secret_or_control(step, field=f"recovery.steps[{idx}]")
        object.__setattr__(self, "steps", normalized_steps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "command": self.command,
            "requires_fresh_inference": self.requires_fresh_inference,
            "preserves_obligations": True,
            "preserves_reservations": True,
            "preserves_unknown_charges": True,
            "steps": list(self.steps),
            "authority": False,
        }

    @classmethod
    def from_dict(cls, data: object) -> RecoveryPrescription:
        mapping = _require_mapping_keys(
            data,
            required=frozenset(
                {
                    "action",
                    "command",
                    "requires_fresh_inference",
                    "preserves_obligations",
                    "preserves_reservations",
                    "preserves_unknown_charges",
                    "steps",
                    "authority",
                }
            ),
            optional=frozenset(),
            label="recovery",
        )
        return cls(
            action=mapping["action"],
            command=mapping["command"],
            requires_fresh_inference=mapping["requires_fresh_inference"],
            steps=tuple(mapping["steps"])
            if isinstance(mapping["steps"], list)
            else mapping["steps"],
            preserves_obligations=mapping["preserves_obligations"],
            preserves_reservations=mapping["preserves_reservations"],
            preserves_unknown_charges=mapping["preserves_unknown_charges"],
            authority=mapping["authority"],
        )


def prescribe_recovery(
    classifier_outcome: str,
    *,
    has_retained_result: bool = False,
    has_partial_coverage: bool = False,
    has_uncertain_dispatches: bool = False,
    ledger_expired: bool = False,
    only_convergence_pending: bool = False,
) -> RecoveryPrescription:
    """Select a deterministic, bounded recovery path for any classified state."""

    outcome = _closed_choice(
        classifier_outcome, _CLASSIFIER_OUTCOMES, field="classifier_outcome"
    )
    if has_uncertain_dispatches:
        return RecoveryPrescription(
            action="reconcile_owned_readback_then_hold_or_dispose",
            command="reconcile-owned-readback",
            requires_fresh_inference=False,
            steps=(
                "Perform exact owned readback for every uncertain dispatch first.",
                "Keep unknown usage charges and reservations held without blind retry.",
                "After readback confirms or bounds effects, run @reviewsensei verify or explicit human disposition.",
            ),
        )
    if ledger_expired:
        return RecoveryPrescription(
            action="controlled_reenrollment",
            command="controlled-reenroll",
            requires_fresh_inference=False,
            steps=(
                "Verify marker expiry and absence of active quarantine holds.",
                "Execute operator-authorized controlled reenrollment preserving prior obligations.",
                "Follow with @reviewsensei rescan or @reviewsensei verify on current head.",
            ),
        )
    if outcome == "eligible_recovery_awaiting_authorization":
        if only_convergence_pending:
            return RecoveryPrescription(
                action="verify_convergence",
                command="@reviewsensei verify",
                requires_fresh_inference=False,
                steps=(
                    "Reconcile thread/check convergence via @reviewsensei verify with zero model inference.",
                    "Preserve existing finding dispositions and original request accounting.",
                ),
            )
        if has_partial_coverage:
            return RecoveryPrescription(
                action="review_remaining",
                command="@reviewsensei review remaining",
                requires_fresh_inference=True,
                steps=(
                    "Reuse retained coverage prefix on the matching head/base/policy snapshot.",
                    "Run @reviewsensei review remaining for uncovered candidates within original budget.",
                ),
            )
        if has_retained_result:
            return RecoveryPrescription(
                action="replay_retained_result",
                command="supply-original-recovery-context",
                requires_fresh_inference=False,
                steps=(
                    "Supply the authenticated retained result and original recovery context bundle.",
                    "Replay publication/finalization in a fresh process with zero fresh model inference.",
                ),
            )
    if outcome == "provenance_mismatch":
        return RecoveryPrescription(
            action="rescan_under_pinned_provenance",
            command="@reviewsensei rescan",
            requires_fresh_inference=True,
            steps=(
                "Do not rebind old results across mismatched workflow, package, broker, or policy provenance.",
                "Confirm predecessor accounting is terminal or reconciled without erasing obligations.",
                "Run @reviewsensei rescan under the pinned workflow commit and frozen policy commit.",
            ),
        )
    if outcome == "missing_evidence":
        return RecoveryPrescription(
            action="supply_original_context_or_rescan",
            command="supply-original-recovery-context",
            requires_fresh_inference=False,
            steps=(
                "Do not reconstruct missing provenance or admission inputs from current live state.",
                "Supply the authenticated original recovery-context bundle for zero-inference replay if retained.",
                "Otherwise, once predecessor holds are settled, run @reviewsensei rescan on the current head.",
            ),
        )
    if outcome in {"unsupported_legacy_state", "explicit_human_decision_required"}:
        return RecoveryPrescription(
            action="reconcile_owned_readback_then_hold_or_dispose",
            command="reconcile-owned-readback",
            requires_fresh_inference=False,
            steps=(
                "Preserve legacy/unknown state and all prior finding obligations intact.",
                "Record an explicit maintainer disposition or run @reviewsensei rescan after authorized settlement.",
            ),
        )
    if only_convergence_pending:
        return RecoveryPrescription(
            action="verify_convergence",
            command="@reviewsensei verify",
            requires_fresh_inference=False,
            steps=(
                "Observation complete; run @reviewsensei verify if convergence recheck is needed.",
            ),
        )
    return RecoveryPrescription(
        action="no_action_needed",
        command="none",
        requires_fresh_inference=False,
        steps=(
            "Read-only provenance observation recorded; no recovery mutation required.",
        ),
    )


RECOVERY_CONTEXT_SCHEMA_VERSION = "original-recovery-context-v1"
RECOVERY_HANDOFF_ENVELOPE_VERSION = "original-recovery-handoff-v1"
MAX_RECOVERY_CONTEXT_BUNDLE_BYTES = 8_192
MAX_RECOVERY_HANDOFF_FILES = 8
MAX_RECOVERY_HANDOFF_TOTAL_BYTES = 65_536
MAX_RECOVERY_ANCESTOR_DEPTH = 32
MAX_RECOVERY_RESULT_PARTS = 32
# Session root JSON is bounded by MAX_SESSION_RECORD_BYTES (32,768), distinct
# from the rendered GitHub comment framing ceiling (MAX_SESSION_COMMENT_BYTES = 65,536).
MAX_SESSION_ROOT_BYTES = MAX_SESSION_RECORD_BYTES
MAX_DECODED_RESULT_BYTES = 2 * 1024 * 1024

SUPPORTED_WRITER_ACCOUNTING_VERSIONS = frozenset(
    {LEGACY_ACCOUNTING_VERSION, ACCOUNTING_VERSION}
)
PLACEMENT_MODES = frozenset(
    {
        "complete",
        "bounded",
        "advisory",
        "merge_focused",
        "merge-focused",
        "strict",
        "legacy",
    }
)
RUNTIME_ONLY_FIELD_LABELS = frozenset(
    {
        "stage_provider_routing",
        "legacy_cache_key",
        "overwritten_verification_baseline",
        "custom_stages",
        "cli_overrides",
        "carried_eligibility_holds",
    }
)
OBSERVATION_ONLY_REFUSAL_CODE = "observation_only_not_authority"
UNSUPPORTED_V3_WRITER_REFUSAL_CODE = "unsupported_v3_writer"

REFUSAL_CODES = frozenset(
    {
        "absent_context",
        "truncated_or_corrupt_context",
        "tampered_authentication_or_digest",
        "expired_context",
        "overwritten_baseline_or_context",
        "snapshot_or_transaction_mismatch",
        "circular_ancestor_evidence",
        "ancestor_depth_exceeded",
        "root_capacity_exceeded",
        "budget_exhausted_before_effect",
        UNSUPPORTED_V3_WRITER_REFUSAL_CODE,
        OBSERVATION_ONLY_REFUSAL_CODE,
    }
)


class RecoveryRefusalError(ReviewInputError):
    """Structured ReviewInputError carrying a closed-vocabulary refusal_code."""

    def __init__(self, message: str, *, refusal_code: str) -> None:
        if refusal_code not in REFUSAL_CODES:
            raise ReviewInputError(f"invalid refusal_code: {refusal_code}")
        self.refusal_code = refusal_code
        super().__init__(message)


_HEX40_RE = re.compile(r"^[a-f0-9]{40}$")
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_SAFE_REPO_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,160}$")


def canonical_recovery_digest(value: object) -> str:
    """Compute a deterministic SHA-256 digest over canonical JSON bytes."""

    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _hex40(value: object, *, field: str) -> str:
    if not isinstance(value, str):
        raise ReviewInputError(f"{field} must be a 40-char lowercase Git SHA")
    _reject_secret_or_control(value, field=field)
    if _HEX40_RE.fullmatch(value) is None:
        raise ReviewInputError(f"{field} must be a 40-char lowercase Git SHA")
    return value


def _hex64(value: object, *, field: str) -> str:
    if not isinstance(value, str):
        raise ReviewInputError(f"{field} must be a 64-char lowercase SHA-256")
    _reject_secret_or_control(value, field=field)
    if _HEX64_RE.fullmatch(value) is None:
        raise ReviewInputError(f"{field} must be a 64-char lowercase SHA-256")
    return value


def _positive_int(value: object, *, field: str) -> int:
    if type(value) is not int or not 1 <= value <= (1 << 53) - 1:
        raise ReviewInputError(f"{field} must be a positive integer")
    return value


def _safe_token(value: object, *, field: str) -> str:
    if not isinstance(value, str):
        raise ReviewInputError(f"{field} must be a non-empty bounded identifier")
    _reject_secret_or_control(value, field=field)
    if _SAFE_TOKEN_RE.fullmatch(value) is None or ".." in value or "//" in value:
        raise ReviewInputError(f"{field} must be a non-empty bounded identifier")
    return value


def classify_recovery_input_origins(
    *,
    has_stage_provider_routing: bool = False,
    has_legacy_cache_key: bool = False,
    has_overwritten_verification_baseline: bool = False,
    has_custom_stages: bool = False,
    has_cli_overrides: bool = False,
    has_carried_eligibility_holds: bool = False,
) -> tuple[bool, tuple[str, ...]]:
    """Separate default-reconstructible context from runtime-only inputs."""

    flags = (
        ("stage_provider_routing", has_stage_provider_routing),
        ("legacy_cache_key", has_legacy_cache_key),
        ("overwritten_verification_baseline", has_overwritten_verification_baseline),
        ("custom_stages", has_custom_stages),
        ("cli_overrides", has_cli_overrides),
        ("carried_eligibility_holds", has_carried_eligibility_holds),
    )
    runtime_only: list[str] = []
    for label, flag in flags:
        checked = _exact_bool(flag, field=label)
        if checked:
            runtime_only.append(label)
    ordered = tuple(sorted(runtime_only))
    return (len(ordered) == 0, ordered)


def ensure_supported_writer_accounting(
    candidate: object, *, allow_v3_writer: bool = False
) -> None:
    """Refuse reader-only caller-requests-v3 documents on writer enrollment paths."""

    if allow_v3_writer or not isinstance(candidate, Mapping):
        return
    if (
        candidate.get("accounting_version") == PARTITIONED_ACTION_ACCOUNTING_VERSION
        or candidate.get("version") == PARTITIONED_ACTION_ACCOUNTING_VERSION
        or candidate.get("schema_version") == PARTITIONED_ACTION_ACCOUNTING_VERSION
    ):
        raise RecoveryRefusalError(
            "unsupported_v3_writer: caller-requests-v3 is reader-only and cannot enroll recovery writes",
            refusal_code=UNSUPPORTED_V3_WRITER_REFUSAL_CODE,
        )


def ensure_not_observation_only_evidence(
    candidate: object, *, check_writer_enrollment: bool = True
) -> None:
    """Refuse read-only #431/#436 observations when passed as recovery context.

    Observation-only checks always run first and raise
    ``observation_only_not_authority``. When ``check_writer_enrollment=True``
    (default for writer/recovery bundle enrollment), ``caller-requests-v3``
    documents also raise ``unsupported_v3_writer``; read-side callers pass
    ``check_writer_enrollment=False`` so valid v3 reader observations are never
    misclassified as writer refusals.
    """

    if candidate is None:
        return
    if hasattr(candidate, "anchor_document") and hasattr(candidate, "ancestors"):
        raise RecoveryRefusalError(
            "observation_only_not_authority: ancestry observation confers no recovery authority",
            refusal_code=OBSERVATION_ONLY_REFUSAL_CODE,
        )
    if hasattr(candidate, "root_document") and hasattr(candidate, "result_document"):
        raise RecoveryRefusalError(
            "observation_only_not_authority: archived action result observation confers no recovery authority",
            refusal_code=OBSERVATION_ONLY_REFUSAL_CODE,
        )
    if (
        isinstance(candidate, Mapping)
        and candidate.get("schema_version") == "caller-action-result-v1"
    ):
        raise RecoveryRefusalError(
            "observation_only_not_authority: read-only action result is not original recovery context",
            refusal_code=OBSERVATION_ONLY_REFUSAL_CODE,
        )
    if check_writer_enrollment:
        ensure_supported_writer_accounting(candidate)


@dataclass(frozen=True)
class OriginalRecoveryContextBundle:
    """Minimum sanitized digest census for zero-inference fresh-process recovery."""

    repository: str
    repository_id: int | None
    pull_request: int
    base_ref: str
    base_sha: str
    head_sha: str
    policy_commit: str
    transaction_id: str
    generation: int
    reservation_id: str
    accepted_result_sha256: str
    configuration_digest: str
    evidence_digest: str
    convergence_policy_digest: str
    work_policy_digest: str
    decision_policy_digest: str
    provider_identity: str
    selected_context_digest: str
    learnings_digest: str
    baseline_digest: str | None
    diff_sha256: str
    placement_mode: str
    accounting_version: str = ACCOUNTING_VERSION
    producer: str = "local-cli"
    run_id: int = 1
    attempt: int = 1
    reconstructible_from_defaults: bool = True
    runtime_only_fields: tuple[str, ...] = ()
    authority: bool = False

    def __post_init__(self) -> None:
        _exact_false_authority(self.authority, field="authority")
        if not isinstance(self.repository, str):
            raise ReviewInputError("repository must be 'owner/repo'")
        _reject_secret_or_control(self.repository, field="repository")
        if _SAFE_REPO_RE.fullmatch(self.repository) is None or ".." in self.repository:
            raise ReviewInputError("repository must be 'owner/repo'")
        if self.repository_id is not None:
            _positive_int(self.repository_id, field="repository_id")
        _positive_int(self.pull_request, field="pull_request")
        if not isinstance(self.base_ref, str):
            raise ReviewInputError("base_ref must be a safe branch ref")
        _reject_secret_or_control(self.base_ref, field="base_ref")
        if (
            _SAFE_REF_RE.fullmatch(self.base_ref) is None
            or ".." in self.base_ref
            or "//" in self.base_ref
        ):
            raise ReviewInputError("base_ref must be a safe branch ref")
        _hex40(self.base_sha, field="base_sha")
        _hex40(self.head_sha, field="head_sha")
        _hex40(self.policy_commit, field="policy_commit")
        _hex64(self.transaction_id, field="transaction_id")
        _non_negative_int(self.generation, field="generation")
        _safe_token(self.reservation_id, field="reservation_id")
        for digest_attr in (
            "accepted_result_sha256",
            "configuration_digest",
            "evidence_digest",
            "convergence_policy_digest",
            "work_policy_digest",
            "decision_policy_digest",
            "selected_context_digest",
            "learnings_digest",
            "diff_sha256",
        ):
            _hex64(getattr(self, digest_attr), field=digest_attr)
        if self.baseline_digest is not None:
            _hex64(self.baseline_digest, field="baseline_digest")
        _safe_token(self.provider_identity, field="provider_identity")
        if self.placement_mode not in PLACEMENT_MODES:
            raise ReviewInputError(
                f"placement_mode must be one of {sorted(PLACEMENT_MODES)}"
            )
        if self.accounting_version == PARTITIONED_ACTION_ACCOUNTING_VERSION:
            raise RecoveryRefusalError(
                "unsupported_v3_writer: caller-requests-v3 is reader-only and cannot enroll recovery writes",
                refusal_code=UNSUPPORTED_V3_WRITER_REFUSAL_CODE,
            )
        if self.accounting_version not in SUPPORTED_WRITER_ACCOUNTING_VERSIONS:
            raise ReviewInputError("unsupported accounting_version for recovery bundle")
        _safe_token(self.producer, field="producer")
        _positive_int(self.run_id, field="run_id")
        if type(self.attempt) is not int or self.attempt not in {1, 2}:
            raise ReviewInputError("attempt must be 1 or 2")
        _exact_bool(
            self.reconstructible_from_defaults, field="reconstructible_from_defaults"
        )
        if isinstance(self.runtime_only_fields, (str, bytes)) or not isinstance(
            self.runtime_only_fields, Sequence
        ):
            raise ReviewInputError("runtime_only_fields must be a sequence")
        normalized_runtime = tuple(sorted(set(self.runtime_only_fields)))
        if len(normalized_runtime) != len(tuple(self.runtime_only_fields)):
            raise ReviewInputError("runtime_only_fields must not contain duplicates")
        for label in normalized_runtime:
            if label not in RUNTIME_ONLY_FIELD_LABELS:
                raise ReviewInputError(f"unknown runtime_only_fields label: {label}")
        if self.reconstructible_from_defaults and normalized_runtime:
            raise ReviewInputError(
                "reconstructible_from_defaults cannot be True when runtime_only_fields is non-empty"
            )
        object.__setattr__(self, "runtime_only_fields", normalized_runtime)
        if len(_canonical_bytes(self.to_dict())) > MAX_RECOVERY_CONTEXT_BUNDLE_BYTES:
            raise ReviewInputError("recovery context bundle exceeds 8,192-byte ceiling")

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": RECOVERY_CONTEXT_SCHEMA_VERSION,
            "repository": self.repository,
            "repository_id": self.repository_id,
            "pull_request": self.pull_request,
            "base_ref": self.base_ref,
            "base_sha": self.base_sha,
            "head_sha": self.head_sha,
            "policy_commit": self.policy_commit,
            "transaction_id": self.transaction_id,
            "generation": self.generation,
            "reservation_id": self.reservation_id,
            "accepted_result_sha256": self.accepted_result_sha256,
            "configuration_digest": self.configuration_digest,
            "evidence_digest": self.evidence_digest,
            "convergence_policy_digest": self.convergence_policy_digest,
            "work_policy_digest": self.work_policy_digest,
            "decision_policy_digest": self.decision_policy_digest,
            "provider_identity": self.provider_identity,
            "selected_context_digest": self.selected_context_digest,
            "learnings_digest": self.learnings_digest,
            "baseline_digest": self.baseline_digest,
            "diff_sha256": self.diff_sha256,
            "placement_mode": self.placement_mode,
            "accounting_version": self.accounting_version,
            "producer": self.producer,
            "run_id": self.run_id,
            "attempt": self.attempt,
            "reconstructible_from_defaults": self.reconstructible_from_defaults,
            "runtime_only_fields": list(self.runtime_only_fields),
            "contains_raw_diff_or_prompt": False,
            "authority": False,
        }

    @property
    def bundle_sha256(self) -> str:
        return hashlib.sha256(_canonical_bytes(self._body_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        payload = self._body_dict()
        payload["bundle_sha256"] = self.bundle_sha256
        return payload

    @classmethod
    def from_dict(cls, data: object) -> OriginalRecoveryContextBundle:
        ensure_not_observation_only_evidence(data)
        if not isinstance(data, Mapping):
            raise ReviewInputError("recovery context bundle must be a JSON object")
        required = set(cls.__dataclass_fields__.keys()) | {
            "schema_version",
            "contains_raw_diff_or_prompt",
        }
        optional = {"bundle_sha256"}
        keys = set(data.keys())
        if required - keys:
            raise ReviewInputError(
                f"recovery context bundle missing fields: {sorted(required - keys)}"
            )
        if keys - required - optional:
            raise ReviewInputError(
                f"recovery context bundle has unexpected fields: {sorted(keys - required - optional)}"
            )
        if data["schema_version"] != RECOVERY_CONTEXT_SCHEMA_VERSION:
            raise ReviewInputError("unsupported recovery context schema_version")
        if data["contains_raw_diff_or_prompt"] is not False:
            raise ReviewInputError("contains_raw_diff_or_prompt must be False")
        _exact_false_authority(data["authority"], field="authority")
        runtime_raw = data["runtime_only_fields"]
        if not isinstance(runtime_raw, list):
            raise ReviewInputError("runtime_only_fields must be a JSON array")
        bundle = cls(
            repository=data["repository"],
            repository_id=data["repository_id"],
            pull_request=data["pull_request"],
            base_ref=data["base_ref"],
            base_sha=data["base_sha"],
            head_sha=data["head_sha"],
            policy_commit=data["policy_commit"],
            transaction_id=data["transaction_id"],
            generation=data["generation"],
            reservation_id=data["reservation_id"],
            accepted_result_sha256=data["accepted_result_sha256"],
            configuration_digest=data["configuration_digest"],
            evidence_digest=data["evidence_digest"],
            convergence_policy_digest=data["convergence_policy_digest"],
            work_policy_digest=data["work_policy_digest"],
            decision_policy_digest=data["decision_policy_digest"],
            provider_identity=data["provider_identity"],
            selected_context_digest=data["selected_context_digest"],
            learnings_digest=data["learnings_digest"],
            baseline_digest=data["baseline_digest"],
            diff_sha256=data["diff_sha256"],
            placement_mode=data["placement_mode"],
            accounting_version=data["accounting_version"],
            producer=data["producer"],
            run_id=data["run_id"],
            attempt=data["attempt"],
            reconstructible_from_defaults=data["reconstructible_from_defaults"],
            runtime_only_fields=tuple(runtime_raw),
            authority=False,
        )
        if "bundle_sha256" in data:
            expected = _hex64(data["bundle_sha256"], field="bundle_sha256")
            if expected != bundle.bundle_sha256:
                raise RecoveryRefusalError(
                    "tampered_authentication_or_digest: bundle_sha256 mismatch",
                    refusal_code="tampered_authentication_or_digest",
                )
        return bundle


def build_bundle_from_context_documents(
    *,
    transaction: Any,
    configuration_context: Mapping[str, Any],
    admission_context: Mapping[str, Any],
    decision_policy_digest: str,
    diff_sha256: str,
    policy_commit: str,
    evidence_context: Mapping[str, Any] | None = None,
    base_ref: str = "main",
    repository_id: int | None = None,
    placement_mode: str = "complete",
    accounting_version: str = ACCOUNTING_VERSION,
    producer: str = "local-cli",
    run_id: int = 1,
    attempt: int = 1,
    reconstructible_from_defaults: bool = True,
    runtime_only_fields: Sequence[str] = (),
) -> OriginalRecoveryContextBundle:
    """Build a sanitized recovery bundle from original context documents without raw diffs."""

    ensure_not_observation_only_evidence(configuration_context)
    ensure_not_observation_only_evidence(admission_context)
    if evidence_context is not None:
        ensure_not_observation_only_evidence(evidence_context)
    if not isinstance(configuration_context, Mapping) or not isinstance(
        admission_context, Mapping
    ):
        raise ReviewInputError("configuration and admission contexts must be mappings")
    if "diff" in admission_context or "prompt" in admission_context:
        raise ReviewInputError(
            "raw diff or prompt content is forbidden in recovery context inputs"
        )
    if getattr(transaction, "result_sha256", None) is None:
        raise ReviewInputError("transaction must bind an accepted result_sha256")

    from .models import ReviewTransaction

    computed_config_digest = ReviewTransaction.compute_configuration_digest(
        dict(configuration_context)
    )
    resolved_evidence: Mapping[str, Any]
    if evidence_context is not None:
        resolved_evidence = evidence_context
    elif isinstance(admission_context.get("evidence"), Mapping):
        resolved_evidence = admission_context["evidence"]
    else:
        resolved_evidence = {"evidence_policy": "legacy", "snapshot_sha256": None}
    computed_evidence_digest = ReviewTransaction.compute_evidence_digest(
        dict(resolved_evidence)
    )
    if computed_config_digest != transaction.configuration_digest:
        raise RecoveryRefusalError(
            "configuration_context digest does not match committed transaction",
            refusal_code="snapshot_or_transaction_mismatch",
        )
    if computed_evidence_digest != transaction.evidence_digest:
        raise RecoveryRefusalError(
            "admission_context evidence digest does not match committed transaction",
            refusal_code="snapshot_or_transaction_mismatch",
        )

    raw_provider = configuration_context.get("provider")
    if isinstance(raw_provider, Mapping):
        provider = str(raw_provider.get("name") or "unknown")
    else:
        provider = str(raw_provider or "unknown")
    model = str(configuration_context.get("model") or "default")

    orchestration = configuration_context.get("orchestration")
    raw_work_digest = configuration_context.get("work_policy_digest")
    if raw_work_digest is None and isinstance(orchestration, Mapping):
        raw_work_digest = orchestration.get("work_policy_digest")
    if isinstance(raw_work_digest, str) and _HEX64_RE.fullmatch(raw_work_digest):
        work_policy_digest = raw_work_digest
    else:
        work_policy_digest = canonical_recovery_digest(orchestration)

    current_key = admission_context.get("current_key")
    if (
        isinstance(current_key, Mapping)
        and isinstance(current_key.get("context_digest"), str)
        and _HEX64_RE.fullmatch(current_key["context_digest"])
    ):
        selected_context_digest = canonical_recovery_digest(current_key)
    elif (
        "active_category_ids" in admission_context
        or "lens_contexts" in admission_context
    ):
        selected_context_digest = canonical_recovery_digest(
            {
                "active_category_ids": admission_context.get("active_category_ids", []),
                "lens_contexts": admission_context.get("lens_contexts", []),
            }
        )
    else:
        selected_context_digest = canonical_recovery_digest(current_key)

    if (
        isinstance(current_key, Mapping)
        and isinstance(current_key.get("learning_digest"), str)
        and _HEX64_RE.fullmatch(current_key["learning_digest"])
    ):
        learnings_digest = current_key["learning_digest"]
    elif (
        isinstance(current_key, Mapping)
        and isinstance(current_key.get("learnings_digest"), str)
        and _HEX64_RE.fullmatch(current_key["learnings_digest"])
    ):
        learnings_digest = current_key["learnings_digest"]
    elif "learnings" in admission_context:
        learnings_digest = canonical_recovery_digest(
            admission_context.get("learnings", [])
        )
    else:
        learnings_digest = canonical_recovery_digest([])

    baseline_raw = admission_context.get("baseline")
    baseline_digest = (
        canonical_recovery_digest(baseline_raw) if baseline_raw is not None else None
    )
    return OriginalRecoveryContextBundle(
        repository=transaction.repository,
        repository_id=repository_id,
        pull_request=transaction.pull_request,
        base_ref=base_ref,
        base_sha=transaction.base_sha,
        head_sha=transaction.head_sha,
        policy_commit=policy_commit,
        transaction_id=transaction.transaction_id,
        generation=transaction.generation,
        reservation_id=transaction.reservation_id,
        accepted_result_sha256=transaction.result_sha256,
        configuration_digest=computed_config_digest,
        evidence_digest=computed_evidence_digest,
        convergence_policy_digest=transaction.policy_digest,
        work_policy_digest=work_policy_digest,
        decision_policy_digest=decision_policy_digest,
        provider_identity=f"{provider}:{model}",
        selected_context_digest=selected_context_digest,
        learnings_digest=learnings_digest,
        baseline_digest=baseline_digest,
        diff_sha256=diff_sha256,
        placement_mode=placement_mode,
        accounting_version=accounting_version,
        producer=producer,
        run_id=run_id,
        attempt=attempt,
        reconstructible_from_defaults=reconstructible_from_defaults,
        runtime_only_fields=tuple(runtime_only_fields),
        authority=False,
    )


@dataclass(frozen=True)
class RecoveryBudgetPricing:
    """Pre-effect request, root, and ancestor-chain pricing under original budget."""

    startup_read_requests: int
    ancestor_read_requests: int
    result_part_read_requests: int
    publication_write_requests: int
    readback_requests: int
    protected_tail_requests: int
    prior_committed_requests: int
    original_api_limit: int
    current_root_bytes: int
    intermediate_root_bytes: int
    total_decoded_bytes: int
    current_comment_bytes: int = 0

    @property
    def required_new_requests(self) -> int:
        return (
            self.startup_read_requests
            + self.ancestor_read_requests
            + self.result_part_read_requests
            + self.publication_write_requests
            + self.readback_requests
            + self.protected_tail_requests
        )

    @property
    def total_projected_requests(self) -> int:
        return self.prior_committed_requests + self.required_new_requests

    @property
    def remaining_headroom_requests(self) -> int:
        return self.original_api_limit - self.total_projected_requests

    def fits(self) -> bool:
        return (
            self.total_projected_requests <= self.original_api_limit
            and self.result_part_read_requests <= MAX_RECOVERY_RESULT_PARTS
            and self.current_root_bytes <= MAX_SESSION_RECORD_BYTES
            and self.intermediate_root_bytes <= MAX_SESSION_RECORD_BYTES
            and self.current_comment_bytes <= MAX_SESSION_COMMENT_BYTES
            and self.total_decoded_bytes <= MAX_DECODED_RESULT_BYTES
        )


@dataclass(frozen=True)
class RecoveryContextDecision:
    """Outcome of validating original recovery context before admitting effects."""

    admitted: bool
    bundle: OriginalRecoveryContextBundle | None
    refusal_code: str | None
    missing_or_invalid: tuple[str, ...]
    pricing: RecoveryBudgetPricing | None
    recovery: RecoveryPrescription
    authority: bool = False

    def __post_init__(self) -> None:
        _exact_false_authority(self.authority, field="authority")
        _exact_bool(self.admitted, field="admitted")
        if self.admitted:
            if self.bundle is None or self.refusal_code is not None:
                raise ReviewInputError(
                    "admitted recovery decision requires bundle and null refusal_code"
                )
        else:
            if self.refusal_code not in REFUSAL_CODES:
                raise ReviewInputError(f"invalid refusal_code: {self.refusal_code}")


def _refusal_decision(
    code: str,
    details: Sequence[str],
    *,
    pricing: RecoveryBudgetPricing | None = None,
    ledger_expired: bool = False,
) -> RecoveryContextDecision:
    if ledger_expired:
        prescription = prescribe_recovery("missing_evidence", ledger_expired=True)
    elif code in {
        "absent_context",
        "truncated_or_corrupt_context",
        "tampered_authentication_or_digest",
        "expired_context",
        "overwritten_baseline_or_context",
        "observation_only_not_authority",
    }:
        prescription = prescribe_recovery("missing_evidence")
    elif code == "snapshot_or_transaction_mismatch":
        prescription = prescribe_recovery("provenance_mismatch")
    elif code in {"ancestor_depth_exceeded", "circular_ancestor_evidence"}:
        prescription = prescribe_recovery("explicit_human_decision_required")
    else:
        prescription = prescribe_recovery("unsupported_legacy_state")
    return RecoveryContextDecision(
        admitted=False,
        bundle=None,
        refusal_code=code,
        missing_or_invalid=tuple(details),
        pricing=pricing,
        recovery=prescription,
        authority=False,
    )


def price_recovery_context_admission(
    bundle: OriginalRecoveryContextBundle,
    *,
    current_run_id: int,
    current_root_sha256: str | None = None,
    ancestor_record_sha256s: Sequence[str] = (),
    ancestor_run_ids: Sequence[int] = (),
    current_root_bytes: int = 4_096,
    intermediate_root_bytes: int = 4_096,
    current_comment_bytes: int = 0,
    result_part_count: int = 1,
    total_decoded_bytes: int = 16_384,
    startup_read_requests: int = 4,
    publication_write_requests: int = 4,
    readback_requests: int = 2,
    protected_tail_requests: int = 6,
    original_api_limit: int = 512,
    already_consumed_requests: int = 0,
    unknown_usage_requests: int = 0,
    active_reserved_requests: int = 0,
) -> RecoveryContextDecision:
    """Validate ancestor cycles, storage bounds, and request pricing pre-effect."""

    _positive_int(current_run_id, field="current_run_id")
    _positive_int(original_api_limit, field="original_api_limit")
    for field_name, num in (
        ("current_root_bytes", current_root_bytes),
        ("intermediate_root_bytes", intermediate_root_bytes),
        ("current_comment_bytes", current_comment_bytes),
        ("result_part_count", result_part_count),
        ("total_decoded_bytes", total_decoded_bytes),
        ("startup_read_requests", startup_read_requests),
        ("publication_write_requests", publication_write_requests),
        ("readback_requests", readback_requests),
        ("protected_tail_requests", protected_tail_requests),
        ("already_consumed_requests", already_consumed_requests),
        ("unknown_usage_requests", unknown_usage_requests),
        ("active_reserved_requests", active_reserved_requests),
    ):
        _non_negative_int(num, field=field_name)

    pricing = RecoveryBudgetPricing(
        startup_read_requests=startup_read_requests,
        ancestor_read_requests=len(ancestor_record_sha256s),
        result_part_read_requests=result_part_count,
        publication_write_requests=publication_write_requests,
        readback_requests=readback_requests,
        protected_tail_requests=protected_tail_requests,
        prior_committed_requests=(
            already_consumed_requests
            + unknown_usage_requests
            + active_reserved_requests
        ),
        original_api_limit=original_api_limit,
        current_root_bytes=current_root_bytes,
        intermediate_root_bytes=intermediate_root_bytes,
        total_decoded_bytes=total_decoded_bytes,
        current_comment_bytes=current_comment_bytes,
    )

    seen_hashes: set[str] = set()
    if current_root_sha256 is not None:
        seen_hashes.add(_hex64(current_root_sha256, field="current_root_sha256"))

    if (
        len(ancestor_record_sha256s) > MAX_RECOVERY_ANCESTOR_DEPTH
        or len(ancestor_run_ids) > MAX_RECOVERY_ANCESTOR_DEPTH
    ):
        return _refusal_decision(
            "ancestor_depth_exceeded",
            ("ancestor_depth_exceeds_32",),
            pricing=pricing,
        )

    for anc_hash in ancestor_record_sha256s:
        validated_hash = _hex64(anc_hash, field="ancestor_record_sha256")
        if validated_hash in seen_hashes:
            return _refusal_decision(
                "circular_ancestor_evidence",
                ("ancestor_record_sha256_cycle",),
                pricing=pricing,
            )
        seen_hashes.add(validated_hash)

    seen_runs: set[int] = {current_run_id}
    for anc_run in ancestor_run_ids:
        validated_run = _positive_int(anc_run, field="ancestor_run_id")
        if validated_run in seen_runs:
            return _refusal_decision(
                "circular_ancestor_evidence",
                ("ancestor_run_id_cycle",),
                pricing=pricing,
            )
        seen_runs.add(validated_run)

    if (
        result_part_count > MAX_RECOVERY_RESULT_PARTS
        or current_root_bytes > MAX_SESSION_RECORD_BYTES
        or intermediate_root_bytes > MAX_SESSION_RECORD_BYTES
        or current_comment_bytes > MAX_SESSION_COMMENT_BYTES
        or total_decoded_bytes > MAX_DECODED_RESULT_BYTES
    ):
        return _refusal_decision(
            "root_capacity_exceeded",
            ("root_or_part_storage_ceiling_exceeded",),
            pricing=pricing,
        )

    if pricing.total_projected_requests > original_api_limit:
        return _refusal_decision(
            "budget_exhausted_before_effect",
            ("projected_physical_requests_exceed_original_api_limit",),
            pricing=pricing,
        )

    return RecoveryContextDecision(
        admitted=True,
        bundle=bundle,
        refusal_code=None,
        missing_or_invalid=(),
        pricing=pricing,
        recovery=prescribe_recovery(
            "eligible_recovery_awaiting_authorization",
            has_retained_result=True,
        ),
        authority=False,
    )


def _require_private_store_platform() -> None:
    if os.name != "posix":
        raise ReviewInputError(
            "private recovery context storage is unsupported on this platform; "
            "POSIX ownership and mode enforcement are required"
        )


def _read_private_file(path: Path, *, maximum: int, label: str) -> bytes:
    """Validate the opened POSIX object, not a stale pathname observation.

    Nonblocking open prevents a replaced FIFO/device from hanging recovery;
    only a private, owned regular file may be read. O_NOFOLLOW closes the final
    component symlink race without changing permissions or repairing evidence.
    """
    _require_private_store_platform()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_uid != os.getuid()
            or opened.st_mode & 0o077
        ):
            raise ReviewInputError(f"recovery context {label} must be private")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            return stream.read(maximum + 1)
    finally:
        os.close(descriptor)


class RecoveryContextStore:
    """Private, HMAC-authenticated handoff store for original recovery bundles."""

    def __init__(
        self,
        directory: Path,
        *,
        key: bytes,
        ttl_seconds: int = DEFAULT_RECOVERY_TTL_SECONDS,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        if (
            not isinstance(key, bytes)
            or len(key) < 32
            or type(ttl_seconds) is not int
            or not 1 <= ttl_seconds <= MAX_RECOVERY_TTL_SECONDS
        ):
            raise ReviewInputError(
                "recovery context handoff key (>=32 bytes) or TTL is invalid"
            )
        self.directory = Path(directory)
        self._key = key
        self.ttl_seconds = ttl_seconds
        self.now = now or (lambda: datetime.now(timezone.utc))

    def _signature(self, document: Mapping[str, Any]) -> str:
        return hmac.new(
            self._key,
            b"reviewsensei:original-recovery-context:v1\x00"
            + _canonical_bytes(document),
            hashlib.sha256,
        ).hexdigest()

    def _validate_directory(self) -> None:
        _require_private_store_platform()
        if self.directory.is_symlink():
            raise ReviewInputError("recovery context directory must not be a symlink")
        if self.directory.exists() and os.name == "posix":
            stat_info = self.directory.stat()
            if stat_info.st_uid != os.getuid() or stat_info.st_mode & 0o077:
                raise ReviewInputError("recovery context directory must be private")

    def save(self, bundle: OriginalRecoveryContextBundle) -> Path:
        if not isinstance(bundle, OriginalRecoveryContextBundle):
            raise ReviewInputError("bundle must be an OriginalRecoveryContextBundle")
        self._validate_directory()
        now = self.now()
        if now.tzinfo is None:
            raise ReviewInputError("recovery context clock must be timezone-aware")
        expires = now + timedelta(seconds=self.ttl_seconds)
        document = {
            "envelope_version": RECOVERY_HANDOFF_ENVELOPE_VERSION,
            "saved_at": now.isoformat(),
            "expires_at": expires.isoformat(),
            "bundle": bundle.to_dict(),
        }
        envelope = {
            "document": document,
            "authentication": self._signature(document),
        }
        encoded = _canonical_bytes(envelope)
        if len(encoded) > MAX_RECOVERY_CONTEXT_BUNDLE_BYTES:
            raise ReviewInputError("recovery context handoff envelope exceeds size cap")

        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = self.directory / f"{bundle.transaction_id}.json"
        if target.is_symlink():
            raise ReviewInputError("recovery context target must not be a symlink")

        existing_count = 1
        existing_bytes = len(encoded)
        for index, entry in enumerate(self.directory.iterdir()):
            if index >= 32:
                raise ReviewInputError("recovery context directory entry cap exceeded")
            if entry == target:
                continue
            if entry.suffix == ".json":
                if entry.is_symlink() or not entry.is_file():
                    raise ReviewInputError(
                        "recovery context directory entry is invalid"
                    )
                existing_count += 1
                existing_bytes += entry.stat().st_size
            if (
                existing_count > MAX_RECOVERY_HANDOFF_FILES
                or existing_bytes > MAX_RECOVERY_HANDOFF_TOTAL_BYTES
            ):
                raise ReviewInputError(
                    "recovery context handoff aggregate storage budget exhausted"
                )

        fd, temp_name = tempfile.mkstemp(prefix=".rcx-", dir=self.directory)
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            temp_path.replace(target)
        finally:
            temp_path.unlink(missing_ok=True)
        return target

    def load_for_fresh_process(
        self,
        transaction_id: str,
        *,
        expected_repository: str,
        expected_pull_request: int,
        expected_base_sha: str,
        expected_head_sha: str,
        expected_policy_commit: str,
        expected_result_sha256: str,
        expected_baseline_digest: str | None = None,
        verify_baseline_match: bool = False,
        current_run_id: int = 1,
        current_root_sha256: str | None = None,
        ancestor_record_sha256s: Sequence[str] = (),
        ancestor_run_ids: Sequence[int] = (),
        current_root_bytes: int = 4_096,
        intermediate_root_bytes: int = 4_096,
        current_comment_bytes: int = 0,
        result_part_count: int = 1,
        total_decoded_bytes: int = 16_384,
        original_api_limit: int = 512,
        already_consumed_requests: int = 0,
        unknown_usage_requests: int = 0,
        active_reserved_requests: int = 0,
        ledger_expired: bool = False,
    ) -> RecoveryContextDecision:
        """Load, authenticate, and price original recovery context in a fresh process."""

        _hex64(transaction_id, field="transaction_id")
        self._validate_directory()
        path = self.directory / f"{transaction_id}.json"
        if not path.exists():
            return _refusal_decision(
                "absent_context",
                ("original_recovery_context_bundle",),
                ledger_expired=ledger_expired,
            )
        if path.is_symlink():
            return _refusal_decision(
                "tampered_authentication_or_digest", ("symlink_handoff_rejected",)
            )
        try:
            raw = _read_private_file(
                path, maximum=MAX_RECOVERY_CONTEXT_BUNDLE_BYTES, label="handoff file"
            )
            if not raw or len(raw) > MAX_RECOVERY_CONTEXT_BUNDLE_BYTES:
                return _refusal_decision(
                    "truncated_or_corrupt_context", ("invalid_envelope_size",)
                )
            envelope = json.loads(raw.decode("utf-8", errors="strict"))
        except ReviewInputError:
            return _refusal_decision(
                "tampered_authentication_or_digest", ("non_private_handoff_rejected",)
            )
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            return _refusal_decision(
                "truncated_or_corrupt_context", ("truncated_or_invalid_json",)
            )

        if (
            not isinstance(envelope, Mapping)
            or set(envelope.keys()) != {"document", "authentication"}
            or not isinstance(envelope.get("authentication"), str)
            or _HEX64_RE.fullmatch(envelope["authentication"]) is None
            or not isinstance(envelope.get("document"), Mapping)
        ):
            return _refusal_decision(
                "truncated_or_corrupt_context", ("malformed_handoff_envelope",)
            )

        document = envelope["document"]
        try:
            expected_sig = self._signature(document)
        except (ValueError, UnicodeError, RecursionError):
            return _refusal_decision(
                "truncated_or_corrupt_context", ("malformed_handoff_document",)
            )
        if not hmac.compare_digest(envelope["authentication"], expected_sig):
            return _refusal_decision(
                "tampered_authentication_or_digest", ("hmac_signature_mismatch",)
            )

        if (
            set(document.keys())
            != {
                "envelope_version",
                "saved_at",
                "expires_at",
                "bundle",
            }
            or document.get("envelope_version") != RECOVERY_HANDOFF_ENVELOPE_VERSION
        ):
            return _refusal_decision(
                "truncated_or_corrupt_context", ("unsupported_envelope_version",)
            )

        try:
            saved_at = datetime.fromisoformat(str(document["saved_at"]))
            expires_at = datetime.fromisoformat(str(document["expires_at"]))
        except ValueError:
            return _refusal_decision(
                "truncated_or_corrupt_context", ("invalid_timestamp",)
            )

        now = self.now()
        if (
            saved_at.tzinfo is None
            or expires_at.tzinfo is None
            or now.tzinfo is None
            or not saved_at <= now < expires_at
            or not 0
            < (expires_at - saved_at).total_seconds()
            <= MAX_RECOVERY_TTL_SECONDS
        ):
            return _refusal_decision(
                "expired_context",
                ("recovery_context_ttl_expired",),
                ledger_expired=ledger_expired,
            )

        try:
            bundle = OriginalRecoveryContextBundle.from_dict(document["bundle"])
        except RecoveryRefusalError as exc:
            detail_map = {
                UNSUPPORTED_V3_WRITER_REFUSAL_CODE: "caller-requests-v3",
                OBSERVATION_ONLY_REFUSAL_CODE: "read_only_observation",
                "tampered_authentication_or_digest": "bundle_sha256_mismatch",
            }
            return _refusal_decision(
                exc.refusal_code,
                (detail_map.get(exc.refusal_code, "invalid_bundle_fields"),),
            )
        except ReviewInputError:
            return _refusal_decision(
                "truncated_or_corrupt_context", ("invalid_bundle_fields",)
            )

        mismatches: list[str] = []
        if bundle.transaction_id != transaction_id:
            mismatches.append("transaction_id")
        if bundle.repository != expected_repository:
            mismatches.append("repository")
        if bundle.pull_request != expected_pull_request:
            mismatches.append("pull_request")
        if bundle.base_sha != expected_base_sha:
            mismatches.append("base_sha")
        if bundle.head_sha != expected_head_sha:
            mismatches.append("head_sha")
        if bundle.policy_commit != expected_policy_commit:
            mismatches.append("policy_commit")
        if bundle.accepted_result_sha256 != expected_result_sha256:
            mismatches.append("accepted_result_sha256")
        if mismatches:
            return _refusal_decision(
                "snapshot_or_transaction_mismatch", tuple(mismatches)
            )

        if verify_baseline_match and bundle.baseline_digest != expected_baseline_digest:
            return _refusal_decision(
                "overwritten_baseline_or_context", ("baseline_digest_overwritten",)
            )

        return price_recovery_context_admission(
            bundle,
            current_run_id=current_run_id,
            current_root_sha256=current_root_sha256,
            ancestor_record_sha256s=ancestor_record_sha256s,
            ancestor_run_ids=ancestor_run_ids,
            current_root_bytes=current_root_bytes,
            intermediate_root_bytes=intermediate_root_bytes,
            current_comment_bytes=current_comment_bytes,
            result_part_count=result_part_count,
            total_decoded_bytes=total_decoded_bytes,
            original_api_limit=original_api_limit,
            already_consumed_requests=already_consumed_requests,
            unknown_usage_requests=unknown_usage_requests,
            active_reserved_requests=active_reserved_requests,
        )

    def prune_expired(self) -> tuple[Path, ...]:
        """Unlink only authenticated, bounded-TTL expired handoff envelopes.

        Unrelated malformed/unreadable files are preserved and skipped. Their
        untrusted timestamps never authorize deletion; selected loads refuse.
        """

        self._validate_directory()
        if not self.directory.exists():
            return ()
        now = self.now()
        if now.tzinfo is None:
            raise ReviewInputError("recovery context clock must be timezone-aware")
        removed: list[Path] = []
        try:
            with os.scandir(self.directory) as scan:
                entries = [self.directory / entry.name for entry in islice(scan, 33)]
        except OSError:
            raise ReviewInputError(
                "recovery context directory is unavailable"
            ) from None
        if len(entries) > 32:
            raise ReviewInputError("recovery context directory entry cap exceeded")
        for entry in sorted(entries):
            if entry.suffix != ".json":
                continue
            try:
                if entry.is_symlink() or not entry.is_file():
                    raise ReviewInputError(
                        "recovery context directory entry is invalid"
                    )
                raw = _read_private_file(
                    entry,
                    maximum=MAX_RECOVERY_CONTEXT_BUNDLE_BYTES,
                    label="handoff file",
                )
                if not raw or len(raw) > MAX_RECOVERY_CONTEXT_BUNDLE_BYTES:
                    continue
                envelope = json.loads(raw.decode("utf-8", errors="strict"))
            except (
                OSError,
                ReviewInputError,
                UnicodeDecodeError,
                ValueError,
                RecursionError,
            ):
                continue
            if (
                not isinstance(envelope, Mapping)
                or set(envelope.keys()) != {"document", "authentication"}
                or not isinstance(envelope.get("authentication"), str)
                or _HEX64_RE.fullmatch(envelope["authentication"]) is None
                or not isinstance(envelope.get("document"), Mapping)
            ):
                continue
            document = envelope["document"]
            try:
                if not hmac.compare_digest(
                    envelope["authentication"], self._signature(document)
                ):
                    continue
                if (
                    set(document)
                    != {"envelope_version", "saved_at", "expires_at", "bundle"}
                    or document["envelope_version"] != RECOVERY_HANDOFF_ENVELOPE_VERSION
                ):
                    continue
                saved_at = datetime.fromisoformat(str(document["saved_at"]))
                expires_at = datetime.fromisoformat(str(document["expires_at"]))
            except (ValueError, UnicodeError, RecursionError):
                continue
            if (
                saved_at.tzinfo is not None
                and expires_at.tzinfo is not None
                and 0
                < (expires_at - saved_at).total_seconds()
                <= MAX_RECOVERY_TTL_SECONDS
                and now >= expires_at
            ):
                try:
                    entry.unlink(missing_ok=True)
                except OSError:
                    raise ReviewInputError(
                        "expired recovery context could not be removed"
                    ) from None
                removed.append(entry)
        return tuple(removed)


def resolve_recovery_context_store(
    directory: Path | None,
    key_file: Path | None,
    *,
    artifacts_policy: str,
    ttl_seconds: int = DEFAULT_RECOVERY_TTL_SECONDS,
    now: Callable[[], datetime] | None = None,
) -> RecoveryContextStore | None:
    """Resolve an opt-in RecoveryContextStore under private key and diagnostics policy.

    Returns ``None`` when unconfigured (both ``directory`` and ``key_file`` are
    ``None``), writing nothing by default per ``docs/data-handling.md``.
    """

    if directory is None and key_file is None:
        return None
    if directory is None or key_file is None or artifacts_policy != "diagnostics":
        raise ReviewInputError(
            "recovery context store requires paired directory and key file paths "
            "and explicit diagnostics artifact policy"
        )
    _require_private_store_platform()
    key_path = Path(key_file)
    try:
        if key_path.is_symlink() or (
            os.name == "posix"
            and (
                key_path.stat().st_mode & 0o077 or key_path.stat().st_uid != os.getuid()
            )
        ):
            raise ReviewInputError("recovery context key file must be private")
        key = _read_private_file(key_path, maximum=4096, label="key file")
        if not 32 <= len(key) <= 4096:
            raise ValueError("key size")
    except ReviewInputError:
        raise
    except (OSError, ValueError):
        raise ReviewInputError(
            "recovery context key file is unavailable or invalid"
        ) from None
    return RecoveryContextStore(
        Path(directory),
        key=key,
        ttl_seconds=ttl_seconds,
        now=now,
    )
