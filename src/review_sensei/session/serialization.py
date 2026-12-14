"""Session ledger subpackage module."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Mapping, Sequence, cast

from ..bounded_evidence import (
    INLINE_ENCODING,
    PARTITION_ENCODING,
    canonical_bytes,
    read_inline_evidence,
    validate_manifest,
)
from ..errors import ReviewInputError

PUBLIC_SCHEMA_VERSION = "1.0"
SESSION_LEDGER_ENV = "REVIEWSENSEI_SESSION_LEDGER"
DEFAULT_SESSION_TTL = timedelta(days=30)
# Keep a small lower bound when migrating an untrusted legacy expiry that is
# still in the future, so a writable v0.1 file cannot force an immediate reset.
MIN_SESSION_TTL = timedelta(minutes=1)
MAX_SESSION_TTL = timedelta(days=90)
# ADR 0066 compares 8 and 12 KiB against canonical checkpoint fixtures.
# Twelve KiB admits the 64-path repository-style fixture with duplicate path
# evidence, where eight does not. Keep the former 8 KiB record allowance for
# surrounding state; allocate less history for larger retained/escaped fields.
MAX_CONVERGENCE_HISTORY_BYTES = 12_288
# New caller accounting and retained rescan receipts share this root with
# decisions/history. Qualification covers the bounded 20-decision composition.
# This does not enlarge evidence parts, retention, or physical request limits.
MAX_SESSION_RECORD_BYTES = 32_768
MAX_ASSESSMENT_QUEUE_ROOT_BYTES = 8192
MAX_ASSESSMENT_QUEUE_SUMMARY_BYTES = 1024
MAX_CONVERGENCE_PROGRESS_ENTRIES = 3
SESSION_SHA256_PATTERN = r"^[a-f0-9]{64}$"
# This is a deliberately coarse structural ceiling, independent of the byte
# budgets above.  The publisher's review limits bound the real number of
# admitted findings; this envelope bound keeps an untrusted marker from
# driving an allocation without coupling the ledger to provider-specific
# limits or to the serialized record size.
MAX_DURABLE_BLOCKER_COUNT = 4_096
# Continuation grants are obsolete: no code path issues, consults, or consumes
# one.  Records written while the protocol existed still carry them, and an
# upgrade must keep that history and its integrity digest instead of failing
# the load, so the retained envelope stays bounded and readable.
MAX_STORED_CONTINUATION_GRANTS = 4
# GitHub comments include a bounded intro, JSON fence, and marker around the
# serialized record. Keep that framing allowance named and tied to the record
# bound so the two adapters cannot drift independently.
MAX_SESSION_COMMENT_BYTES = MAX_SESSION_RECORD_BYTES * 2
MAX_GENERATION = 2_147_483_647
RESERVATION_SLOTS = frozenset({"initial", "verification", "failed-attempt"})
_RESERVATION_ID_RE = re.compile(r"^[a-f0-9]{8,64}$")
_REPOSITORY_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$"
)
_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_SHA256 = re.compile(SESSION_SHA256_PATTERN)
LOAD_STATUSES = frozenset(
    {"ok", "missing", "expired", "integrity-failed", "conflict", "migrated"}
)


class SessionLoadReason(str, Enum):
    """Stable reasons for a hosted session document load failure."""

    INTEGRITY_FAILED = "integrity-failed"
    CONFLICT = "conflict"


class SessionLoadError(ReviewInputError):
    """Typed load failure used by adapters instead of parsing error text."""

    def __init__(self, reason: SessionLoadReason, message: str) -> None:
        if not isinstance(reason, SessionLoadReason):
            raise ReviewInputError("session load reason is invalid")
        self.reason = reason
        super().__init__(message)


def _require_bool(value: object, *, label: str) -> None:
    if not isinstance(value, bool):
        raise ReviewInputError(f"{label} must be a boolean")


def _operator_paused(value: object) -> bool:
    _require_bool(value, label="operator_paused")
    return bool(value)


MAX_STORED_DISPOSITIONS = 4
MAX_DISPOSITIONS_PER_HEAD = 32
MAX_UNHEADED_DISPOSITIONS = 4
# Four maximum-size dispositions are about 9845 canonical bytes once non-ASCII
# reasons and actors are escaped. The bound stays above that historical record
# so an existing four-item ledger still loads. Shorter decisions can use the
# rest of the budget, up to the per-head and item caps.
MAX_DISPOSITION_BYTES = 10240
MAX_DISPOSITION_ITEMS = 256
MAX_DISPOSITION_REASON_BYTES = 512
MAX_DISPOSITION_ACTOR_BYTES = 256
_DISPOSITION_FINGERPRINT_RE = re.compile(r"^[a-f0-9]{16,64}$")
_DISPOSITION_HEAD_RE = re.compile(r"^[a-f0-9]{40,64}$")
_DISPOSITION_ACTIONS = frozenset(
    {"dismiss", "defer", "accept-risk", "accept-coverage-uncertainty"}
)
_DISPOSITION_RESOLUTION_KINDS = frozenset(
    {
        "disputed",
        "deferred",
        "accepted_unresolved",
        "coverage_uncertainty_accepted",
    }
)
_DISPOSITION_TARGET_KINDS = frozenset({"finding", "coverage_uncertainty"})
_DIGEST_SHAPES = frozenset({"current", "operator-paused", "legacy"})
_CONVERGENCE_HISTORY_STATES = frozenset(
    {"completed", "invalidated", "recovery-required"}
)


def _stored_continuation_grants(value: object) -> tuple[dict[str, object], ...]:
    """Retain bounded, obsolete continuation-grant history verbatim.

    The grant protocol is gone: nothing issues, consults, or consumes a
    continuation grant.  A record written while it existed still carries one,
    and the re-serialized payload must stay byte-identical or its stored
    digest would no longer verify, so the history is kept as inert data.  The
    ``session-record`` schema owns the item shape; this helper only bounds the
    envelope and refuses anything that is not a plain string-keyed object.
    """

    if value is None:
        raise ReviewInputError("continuation grants must be an array")
    if (
        not isinstance(value, (list, tuple))
        or len(value) > MAX_STORED_CONTINUATION_GRANTS
    ):
        raise ReviewInputError("continuation grants exceed the configured bound")
    grants: list[dict[str, object]] = []
    for item in value:
        if not isinstance(item, Mapping) or any(
            not isinstance(key, str) for key in item
        ):
            raise ReviewInputError("continuation grant is invalid")
        grants.append(dict(item))
    return tuple(grants)


def _stored_assessment_queue(value: object) -> dict[str, object] | None:
    """Validate only C's dedicated root/summary, never queue payload semantics."""
    if value is None:
        return None
    normalized = json.loads(canonical_bytes(value))
    _facade().validate_public_document(normalized, "assessment-queue-root")
    if len(canonical_bytes(normalized)) > _facade().MAX_ASSESSMENT_QUEUE_ROOT_BYTES:
        raise ReviewInputError(
            "assessment queue root exceeds actual bounded allocation"
        )
    state_manifest = normalized["state_manifest"]
    if (
        isinstance(state_manifest, dict)
        and state_manifest.get("encoding") == INLINE_ENCODING
    ):
        read_inline_evidence(state_manifest, expected_binding=state_manifest["binding"])
        binding = cast(dict[str, object], state_manifest["binding"])
    else:
        manifest = validate_manifest(state_manifest)
        binding = cast(dict[str, object], manifest["binding"])
    if (
        binding["purpose"] != "queue"
        or binding["generation"] != normalized["inventory_generation"]
    ):
        raise ReviewInputError(
            "assessment queue inventory/domain binding does not match"
        )
    active = normalized["active_operation"]
    if active is not None:
        deadline = _parse_aware_datetime(
            active["deadline_at"], label="assessment deadline"
        )
        expires = _parse_aware_datetime(active["expires_at"], label="assessment expiry")
        if (
            deadline.utcoffset() != timedelta(0)
            or expires.utcoffset() != timedelta(0)
            or expires < deadline
        ):
            raise ReviewInputError(
                "assessment queue deadline/expiry must be ordered UTC instants"
            )
        if active["response_bytes"] + active["response_bytes_reserved"] > 1_048_576:
            raise ReviewInputError(
                "assessment actual and reserved response bytes exceed original ceiling"
            )
    summary = dict(normalized)
    summary["state_manifest"] = {}
    if len(canonical_bytes(summary)) > MAX_ASSESSMENT_QUEUE_SUMMARY_BYTES:
        raise ReviewInputError("assessment queue summary exceeds growth reserve")
    return normalized


def _stored_api_accounting(value: object) -> dict[str, object] | None:
    if value is None:
        return None
    from ..api_work import ApiRunAccounting

    return ApiRunAccounting.from_document(value).to_document()


def _copied_convergence_history(
    value: object,
) -> dict[str, object] | None:
    """Copy the bounded JSON envelope; this is not semantic validation."""

    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ReviewInputError("session convergence history is invalid")
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        normalized = json.loads(encoded.decode("utf-8"))
    except (TypeError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReviewInputError("session convergence history is invalid") from exc
    if len(encoded) > MAX_CONVERGENCE_HISTORY_BYTES:
        raise ReviewInputError(
            "session convergence history exceeds the configured bound"
        )
    if not isinstance(normalized, dict):
        raise ReviewInputError("session convergence history is invalid")
    return cast(dict[str, object], normalized)


def _stored_convergence_history(
    value: object,
) -> dict[str, object] | None:
    """Return one closed, bounded history envelope safe for durable storage."""
    normalized = _copied_convergence_history(value)
    if normalized is None:
        return None
    allowed = {"state", "baseline", "progress", "provenance"}
    if set(normalized) - allowed or not {"state", "progress", "provenance"}.issubset(
        normalized
    ):
        raise ReviewInputError("session convergence history has unknown fields")
    state = normalized.get("state")
    if state not in _CONVERGENCE_HISTORY_STATES:
        raise ReviewInputError("session convergence history state is invalid")
    baseline = normalized.get("baseline")
    if baseline is not None:
        # Keep the in-process constructor as strict as the public schema.  A
        # record can be constructed without an untrusted-document round trip,
        # so schema validation alone cannot protect this boundary.
        from ..baseline import baseline_from_history_document

        if (
            isinstance(baseline, dict)
            and baseline.get("encoding") == PARTITION_ENCODING
        ):
            validate_manifest(baseline)
        else:
            baseline_from_history_document(baseline)
    progress = normalized.get("progress")
    if (
        not isinstance(progress, list)
        or len(progress) > MAX_CONVERGENCE_PROGRESS_ENTRIES
    ):
        raise ReviewInputError("session history progress is invalid")
    for item in progress:
        if not isinstance(item, Mapping) or set(item) not in {
            frozenset({"event", "generation"}),
            frozenset({"event", "generation", "blocker_set_sha256", "blocker_count"}),
            frozenset(
                {
                    "event",
                    "generation",
                    "blocker_set_sha256",
                    "blocker_count",
                    "transaction_id",
                }
            ),
        }:
            raise ReviewInputError("session history progress item is invalid")
        if item.get("event") not in {"completed", "invalidated", "recovery-required"}:
            raise ReviewInputError("session history progress event is invalid")
        _require_bounded_int(
            item.get("generation"),
            label="session history progress generation",
            minimum=0,
            maximum=MAX_GENERATION,
        )
        if "blocker_set_sha256" in item:
            if item.get("event") != "completed":
                raise ReviewInputError("session history blocker set event is invalid")
            digest = item.get("blocker_set_sha256")
            if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
                raise ReviewInputError("session history blocker set digest is invalid")
            _require_bounded_int(
                item.get("blocker_count"),
                label="session history blocker count",
                minimum=0,
                maximum=MAX_DURABLE_BLOCKER_COUNT,
            )
            if "transaction_id" in item:
                transaction_id = item.get("transaction_id")
                if not isinstance(transaction_id, str) or not _SHA256.fullmatch(
                    transaction_id
                ):
                    raise ReviewInputError(
                        "session history blocker transaction id is invalid"
                    )
    provenance = normalized.get("provenance")
    if not isinstance(provenance, Mapping) or set(provenance) != {"ledger_digest"}:
        raise ReviewInputError("session history provenance is invalid")
    digest = provenance.get("ledger_digest")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ReviewInputError("session history ledger_digest is invalid")
    return cast(dict[str, object], normalized)


def blocker_set_digest(fingerprints: Sequence[str]) -> tuple[str, int]:
    """Return the digest and cardinality of admitted blocker fingerprints.

    ``fingerprints`` is a sequence of canonical finding-lifecycle identities:
    lowercase SHA-256 strings, not paths, prose, or provider output.  The
    strict input contract keeps persisted progress markers comparable across
    runtimes and prevents alternate encodings from creating false progress.
    """

    values = tuple(fingerprints)
    if any(
        not isinstance(value, str) or not _SHA256.fullmatch(value) for value in values
    ):
        raise ReviewInputError("blocker fingerprint is invalid")
    canonical = tuple(sorted(set(values)))
    return (
        hashlib.sha256(
            json.dumps(canonical, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        len(canonical),
    )


def convergence_progress_blocker_markers(
    history: Mapping[str, object] | None,
) -> tuple[tuple[str, int, str | None], ...]:
    """Return complete blocker markers, rejecting malformed metadata.

    Legacy lifecycle-only entries remain intentionally ignored, but an entry
    that starts claiming blocker metadata must be complete and well-typed.
    Failing closed here prevents a malformed in-memory or bypassed history
    from being converted into an empty window, which the no-progress detector
    treats as verified progress.
    """

    if not isinstance(history, Mapping):
        return ()
    if "progress" not in history:
        return ()
    progress = history.get("progress")
    if not isinstance(progress, list):
        raise ReviewInputError("session convergence progress is invalid")
    if len(progress) > MAX_CONVERGENCE_PROGRESS_ENTRIES:
        raise ReviewInputError(
            "session convergence progress exceeds the configured bound"
        )
    result: list[tuple[str, int, str | None]] = []
    for item in progress:
        if not isinstance(item, Mapping):
            raise ReviewInputError("session convergence progress item is invalid")
        has_digest = "blocker_set_sha256" in item
        has_count = "blocker_count" in item
        if not has_digest and not has_count:
            continue
        if not has_digest or not has_count:
            raise ReviewInputError("session convergence blocker marker is incomplete")
        if item.get("event") != "completed":
            raise ReviewInputError("session convergence blocker event is invalid")
        digest = item.get("blocker_set_sha256")
        count = item.get("blocker_count")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ReviewInputError("session convergence blocker digest is invalid")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ReviewInputError("session convergence blocker count is invalid")
        if count > MAX_DURABLE_BLOCKER_COUNT:
            raise ReviewInputError(
                "session convergence blocker count exceeds the configured bound"
            )
        transaction_id: str | None = None
        if "transaction_id" in item:
            transaction_id = item.get("transaction_id")
            if not isinstance(transaction_id, str) or not _SHA256.fullmatch(
                transaction_id
            ):
                raise ReviewInputError(
                    "session convergence blocker transaction id is invalid"
                )
        result.append((digest, count, transaction_id))
    return tuple(result)


def convergence_progress_blocker_sets(
    history: Mapping[str, object] | None,
) -> tuple[tuple[str, int], ...]:
    """Return complete blocker identities without dropping their order."""

    return tuple(
        (digest, count)
        for digest, count, _transaction_id in convergence_progress_blocker_markers(
            history
        )
    )


def _validate_convergence_history_baseline(
    value: Mapping[str, object] | None,
) -> None:
    """Enforce the state/baseline presence rule on an integrity-checked record.

    The rule runs after ``record_sha256`` verification so a tampered envelope
    still reports the integrity failure, while a forged-but-consistent
    document cannot smuggle a baseline through a non-completed state.
    """

    if value is None:
        return
    state = value.get("state")
    baseline = value.get("baseline")
    if state == "completed" and not isinstance(baseline, Mapping):
        raise ReviewInputError("completed session history requires a baseline")
    if state != "completed" and "baseline" in value:
        # The persisted history is closed: only a completed review may carry a
        # baseline, mirroring the public schema's presence rule so an
        # invalidated or recovery-required state cannot smuggle one through.
        raise ReviewInputError(
            "session history baseline is only valid for a completed state"
        )


def disposition_array_bytes(items: object) -> int:
    """Canonical JSON size of a dispositions array."""

    return len(
        json.dumps(
            list(items),  # type: ignore[call-overload]
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )


def _stored_dispositions(
    value: object,
    *,
    snapshot: bool = False,
) -> tuple[dict[str, object], ...]:
    """Validate and copy persisted human finding dispositions."""

    if value is None:
        raise ReviewInputError("session dispositions must be an array")
    if not isinstance(value, (list, tuple)):
        raise ReviewInputError("session dispositions must be an array")
    if len(value) > (MAX_DURABLE_BLOCKER_COUNT if snapshot else MAX_DISPOSITION_ITEMS):
        raise ReviewInputError("session dispositions exceed the configured bound")
    normalized: list[dict[str, object]] = []
    allowed = {
        "fingerprint",
        "action",
        "reason",
        "actor",
        "head_sha",
        "expires_at",
        "actor_role",
        "finding_reference",
        "recorded_at",
        "policy_digest",
        "provenance",
        "resolution_kind",
        "target_kind",
        "incomplete_coverage",
    }
    for item in value:
        if not isinstance(item, Mapping) or set(item) - allowed:
            raise ReviewInputError("session disposition is invalid")
        fingerprint = item.get("fingerprint")
        if not isinstance(
            fingerprint, str
        ) or not _DISPOSITION_FINGERPRINT_RE.fullmatch(fingerprint):
            raise ReviewInputError("session disposition fingerprint is invalid")
        action = item.get("action")
        if not isinstance(action, str) or action not in _DISPOSITION_ACTIONS:
            raise ReviewInputError("session disposition action is invalid")
        reason = item.get("reason")
        if (
            not isinstance(reason, str)
            or not reason.strip()
            or len(reason.encode("utf-8")) > MAX_DISPOSITION_REASON_BYTES
            or not reason.isprintable()
        ):
            raise ReviewInputError("session disposition reason is invalid")
        actor = item.get("actor")
        if (
            not isinstance(actor, str)
            or not actor.strip()
            or len(actor.encode("utf-8")) > MAX_DISPOSITION_ACTOR_BYTES
            or not actor.isprintable()
        ):
            raise ReviewInputError("session disposition actor is invalid")
        head_sha = item.get("head_sha")
        if head_sha is not None and (
            not isinstance(head_sha, str)
            or not _DISPOSITION_HEAD_RE.fullmatch(head_sha)
        ):
            raise ReviewInputError("session disposition head_sha is invalid")
        expires_at = item.get("expires_at")
        if expires_at is not None:
            if not isinstance(expires_at, str):
                raise ReviewInputError("session disposition expires_at is invalid")
            _parse_aware_datetime(expires_at, label="session disposition expires_at")
        entry: dict[str, object] = {
            "fingerprint": fingerprint,
            "action": action,
            "reason": reason.strip(),
            "actor": actor,
            "head_sha": head_sha,
            "expires_at": expires_at,
        }
        actor_role = item.get("actor_role")
        if actor_role is not None:
            if (
                not isinstance(actor_role, str)
                or not actor_role.strip()
                or len(actor_role.encode("utf-8")) > 64
                or not actor_role.isprintable()
            ):
                raise ReviewInputError("session disposition actor_role is invalid")
            entry["actor_role"] = actor_role.strip()
        finding_reference = item.get("finding_reference")
        if finding_reference is not None:
            if not isinstance(finding_reference, str) or not re.fullmatch(
                r"^(?:RS-)?[A-Fa-f0-9]{6,64}$", finding_reference
            ):
                raise ReviewInputError(
                    "session disposition finding_reference is invalid"
                )
            entry["finding_reference"] = finding_reference
        recorded_at = item.get("recorded_at")
        if recorded_at is not None:
            if not isinstance(recorded_at, str):
                raise ReviewInputError("session disposition recorded_at is invalid")
            _parse_aware_datetime(recorded_at, label="session disposition recorded_at")
            entry["recorded_at"] = recorded_at
        policy_digest = item.get("policy_digest")
        if policy_digest is not None:
            if not isinstance(policy_digest, str) or not _SHA256.fullmatch(
                policy_digest
            ):
                raise ReviewInputError("session disposition policy_digest is invalid")
            entry["policy_digest"] = policy_digest
        provenance = item.get("provenance")
        if provenance is not None:
            if (
                not isinstance(provenance, str)
                or not provenance.strip()
                or len(provenance.encode("utf-8")) > 256
                or not provenance.isprintable()
            ):
                raise ReviewInputError("session disposition provenance is invalid")
            entry["provenance"] = provenance.strip()
        resolution_kind = item.get("resolution_kind")
        if resolution_kind is not None:
            if (
                not isinstance(resolution_kind, str)
                or resolution_kind not in _DISPOSITION_RESOLUTION_KINDS
            ):
                raise ReviewInputError("session disposition resolution_kind is invalid")
            entry["resolution_kind"] = resolution_kind
        target_kind = item.get("target_kind")
        if target_kind is not None:
            if (
                not isinstance(target_kind, str)
                or target_kind not in _DISPOSITION_TARGET_KINDS
            ):
                raise ReviewInputError("session disposition target_kind is invalid")
            entry["target_kind"] = target_kind
        if "incomplete_coverage" in item and item["incomplete_coverage"] is not None:
            raw_coverage = item["incomplete_coverage"]
            if not isinstance(raw_coverage, (list, tuple)) or len(raw_coverage) > 256:
                raise ReviewInputError(
                    "session disposition incomplete_coverage is invalid"
                )
            coverage_items: list[str] = []
            for cov in raw_coverage:
                if (
                    not isinstance(cov, str)
                    or not cov.strip()
                    or len(cov.encode("utf-8")) > 256
                    or not cov.isprintable()
                ):
                    raise ReviewInputError(
                        "session disposition incomplete_coverage is invalid"
                    )
                coverage_items.append(cov.strip())
            entry["incomplete_coverage"] = coverage_items
        normalized.append(entry)
    if not snapshot and disposition_array_bytes(normalized) > MAX_DISPOSITION_BYTES:
        raise ReviewInputError("session dispositions exceed the configured bound")
    seen: set[tuple[str, str | None]] = set()
    per_head: dict[str, int] = {}
    unheaded = 0
    for item in normalized:
        fingerprint = item["fingerprint"]
        head_sha = item["head_sha"]
        assert isinstance(fingerprint, str)
        key = (fingerprint, head_sha if isinstance(head_sha, str) else None)
        if key in seen:
            raise ReviewInputError("session disposition is duplicated")
        seen.add(key)
        if key[1] is None:
            unheaded += 1
        else:
            per_head[key[1]] = per_head.get(key[1], 0) + 1
    if unheaded > MAX_UNHEADED_DISPOSITIONS or (
        not snapshot
        and any(count > MAX_DISPOSITIONS_PER_HEAD for count in per_head.values())
    ):
        raise ReviewInputError("session dispositions exceed the configured bound")
    return tuple(normalized)


def _require_bounded_int(
    value: object, *, label: str, minimum: int, maximum: int
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ReviewInputError(f"{label} must be an integer")
    if value < minimum or value > maximum:
        raise ReviewInputError(f"{label} is out of bounds")
    return value


def _aware_now(now: datetime | None = None) -> datetime:
    current = now or _facade().datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        return current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc)


def _parse_aware_datetime(value: object, *, label: str) -> datetime:
    if not isinstance(value, str) or not _DATETIME_RE.fullmatch(value):
        raise ReviewInputError(f"{label} is invalid")
    normalized = value.replace("Z", "+00:00").replace("z", "+00:00")
    try:
        parsed = _facade().datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ReviewInputError(f"{label} is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ReviewInputError(f"{label} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _format_datetime(value: datetime) -> str:
    return (
        _facade()
        ._aware_now(value)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _digest_payload(payload: Mapping[str, object]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _reservation_id(value: object, *, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _RESERVATION_ID_RE.fullmatch(value) is None:
        raise ReviewInputError(f"{label} is invalid")
    return value


def migrate_session_document(value: Mapping[str, object]) -> dict[str, object]:
    """Rewrite a bounded legacy session document into v1 field names.

    The only supported legacy shape is ``schema_version="0.1"`` with
    ``pull_request_number`` and no integrity digest. Unknown versions fail
    closed. Callers rehash after migration; GitHub-backed loads never migrate.
    """

    if not isinstance(value, Mapping):
        raise ReviewInputError("session record is invalid")
    version = value.get("schema_version")
    if version == "1.0":
        return dict(value)
    if version != "0.1":
        raise ReviewInputError("session record schema_version is unsupported")
    if "record_sha256" in value:
        raise ReviewInputError("legacy session record must not include record_sha256")
    created_at = value.get("created_at")
    if not isinstance(created_at, str) or not created_at.strip():
        raise ReviewInputError("legacy session record requires created_at")
    pull_request = value.get("pull_request", value.get("pull_request_number"))
    migrated = {
        "schema_version": PUBLIC_SCHEMA_VERSION,
        "repository": value.get("repository"),
        "pull_request": pull_request,
        "repository_id": value.get("repository_id"),
        "completed_initial_reviews": value.get("completed_initial_reviews", 0),
        "completed_verification_rounds": value.get("completed_verification_rounds", 0),
        "failed_attempts": value.get("failed_attempts", 0),
        "generation": value.get("generation", 0),
        "reservation_id": value.get("reservation_id"),
        "reserved_slot": value.get("reserved_slot"),
        "last_committed_reservation_id": value.get("last_committed_reservation_id"),
        "created_at": created_at,
        "updated_at": value.get("updated_at", value.get("created_at")),
        "expires_at": value.get("expires_at"),
        "operator_paused": False,
        "dispositions": value.get("dispositions", []),
    }
    forbidden = set(value) - {
        "schema_version",
        "repository",
        "pull_request",
        "pull_request_number",
        "repository_id",
        "completed_initial_reviews",
        "completed_verification_rounds",
        "failed_attempts",
        "generation",
        "reservation_id",
        "reserved_slot",
        "last_committed_reservation_id",
        "created_at",
        "updated_at",
        "expires_at",
        "dispositions",
    }
    if forbidden:
        raise ReviewInputError("legacy session record has unknown fields")
    return migrated


def _stored_reservation_owner(value: object) -> Mapping[str, object] | None:
    """Bounded broker-authenticated ownership, omitted for older records."""
    if value is None:
        return None
    if not isinstance(value, Mapping) or set(value) != {"run_id", "head_sha"}:
        raise ReviewInputError("session reservation owner is invalid")
    run_id, head_sha = value["run_id"], value["head_sha"]
    if (
        not isinstance(run_id, str)
        or re.fullmatch(r"[1-9][0-9]{0,18}", run_id) is None
        or not isinstance(head_sha, str)
        or re.fullmatch(r"[a-f0-9]{40}", head_sha) is None
    ):
        raise ReviewInputError("session reservation owner is invalid")
    return dict(value)


def _facade() -> Any:
    assert __package__ is not None
    return sys.modules[__package__]


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
