"""Session ledger subpackage module."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import InitVar, dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Callable, Mapping, Sequence, cast

from ..bounded_evidence import (
    PARTITION_ENCODING,
    EvidenceReadBudget,
    canonical_bytes,
    validate_manifest,
)
from ..convergence import (
    DIAGNOSTIC_ROUND_CEILING,
    MAX_FAILED_ATTEMPTS,
    RoundSessionState,
)
from ..errors import ReviewInputError
from ..models import ReviewTransaction
from .serialization import (
    _DIGEST_SHAPES,
    _DISPOSITION_HEAD_RE,
    _REPOSITORY_RE,
    DEFAULT_SESSION_TTL,
    MAX_ASSESSMENT_QUEUE_SUMMARY_BYTES,
    MAX_CONVERGENCE_HISTORY_BYTES,
    MAX_GENERATION,
    MAX_SESSION_TTL,
    PUBLIC_SCHEMA_VERSION,
    RESERVATION_SLOTS,
    _copied_convergence_history,
    _digest_payload,
    _facade,
    _format_datetime,
    _operator_paused,
    _parse_aware_datetime,
    _require_bool,
    _require_bounded_int,
    _reservation_id,
    _stored_api_accounting,
    _stored_assessment_queue,
    _stored_continuation_grants,
    _stored_convergence_history,
    _stored_dispositions,
    _stored_reservation_owner,
    _validate_convergence_history_baseline,
)

if TYPE_CHECKING:
    from ..baseline import ReviewBaseline


@dataclass(frozen=True)
class SessionIdentity:
    """PR-wide ledger identity. Head SHA is not part of the key."""

    repository: str
    pull_request: int
    repository_id: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.repository, str) or not _REPOSITORY_RE.fullmatch(
            self.repository
        ):
            raise ReviewInputError("session repository is invalid")
        _require_bounded_int(
            self.pull_request, label="pull_request", minimum=1, maximum=2_147_483_647
        )
        if self.repository_id is not None:
            _require_bounded_int(
                self.repository_id,
                label="repository_id",
                minimum=1,
                maximum=2_147_483_647,
            )


@dataclass(frozen=True)
class SessionRecord:
    """Bounded durable counters for one pull-request session."""

    repository: str
    pull_request: int
    repository_id: int | None
    completed_initial_reviews: int
    completed_verification_rounds: int
    failed_attempts: int
    generation: int
    reservation_id: str | None
    reserved_slot: str | None
    last_committed_reservation_id: str | None
    created_at: str
    updated_at: str
    expires_at: str
    record_sha256: str
    operator_paused: bool = False
    failed_attempts_head_sha: str | None = None
    dispositions: tuple[Mapping[str, object], ...] = ()
    continuation_grants: tuple[Mapping[str, object], ...] = ()
    transaction: ReviewTransaction | None = None
    convergence_history: Mapping[str, object] | None = None
    reservation_owner: Mapping[str, object] | None = None
    rescan_state: Mapping[str, object] | None = None
    assessment_queue: Mapping[str, object] | None = None
    disposition_snapshot: Mapping[str, object] | None = None
    api_run_accounting: Mapping[str, object] | None = None
    historical_assessments: Mapping[str, object] | None = None
    quarantine_lineage: Mapping[str, object] | None = None
    publication_staging: Mapping[str, object] | None = None
    finding_lifecycle: Mapping[str, object] | None = None
    trust_enrollment: Mapping[str, object] | None = None
    # The shape is selected only while loading an existing untrusted document;
    # it is not part of the public record or its equality contract.
    _digest_shape_input: InitVar[str] = "current"
    _digest_shape: str = field(default="current", init=False, repr=False, compare=False)

    def __post_init__(self, _digest_shape_input: str) -> None:
        object.__setattr__(self, "_digest_shape", _digest_shape_input)
        SessionIdentity(
            repository=self.repository,
            pull_request=self.pull_request,
            repository_id=self.repository_id,
        )
        for label in (
            "completed_initial_reviews",
            "completed_verification_rounds",
        ):
            _require_bounded_int(
                getattr(self, label),
                label=label,
                minimum=0,
                maximum=DIAGNOSTIC_ROUND_CEILING,
            )
        _require_bounded_int(
            self.failed_attempts,
            label="failed_attempts",
            minimum=0,
            maximum=MAX_FAILED_ATTEMPTS,
        )
        if (
            self.failed_attempts_head_sha is not None
            and not _DISPOSITION_HEAD_RE.fullmatch(self.failed_attempts_head_sha)
        ):
            raise ReviewInputError("failed_attempts_head_sha is invalid")
        _require_bounded_int(
            self.generation, label="generation", minimum=0, maximum=MAX_GENERATION
        )
        object.__setattr__(
            self,
            "reservation_id",
            _reservation_id(self.reservation_id, label="reservation_id"),
        )
        object.__setattr__(
            self,
            "last_committed_reservation_id",
            _reservation_id(
                self.last_committed_reservation_id,
                label="last_committed_reservation_id",
            ),
        )
        if (
            self.reservation_id is not None
            and self.reservation_id == self.last_committed_reservation_id
        ):
            raise ReviewInputError(
                "reservation_id and last_committed_reservation_id must differ"
            )
        if (
            self.reserved_slot is not None
            and self.reserved_slot not in RESERVATION_SLOTS
        ):
            raise ReviewInputError("reserved_slot is invalid")
        if (self.reservation_id is None) != (self.reserved_slot is None):
            raise ReviewInputError("reservation_id and reserved_slot must be paired")
        object.__setattr__(
            self, "reservation_owner", _stored_reservation_owner(self.reservation_owner)
        )
        if self.reservation_owner is not None:
            if self.reservation_id is None or self._digest_shape != "current":
                raise ReviewInputError(
                    "reservation owner requires a current held reservation"
                )
            if (
                self.transaction is not None
                and self.transaction.head_sha != self.reservation_owner["head_sha"]
            ):
                raise ReviewInputError(
                    "reservation owner head does not match transaction"
                )
        created = _parse_aware_datetime(self.created_at, label="created_at")
        updated = _parse_aware_datetime(self.updated_at, label="updated_at")
        expires = _parse_aware_datetime(self.expires_at, label="expires_at")
        if updated < created:
            raise ReviewInputError("session updated_at precedes created_at")
        if expires <= created:
            raise ReviewInputError("session expires_at must be after created_at")
        if expires - created > MAX_SESSION_TTL:
            raise ReviewInputError("session ttl exceeds the configured bound")
        _require_bool(self.operator_paused, label="operator_paused")
        normalized_dispositions = _stored_dispositions(self.dispositions)
        object.__setattr__(self, "dispositions", normalized_dispositions)
        from ..disposition_snapshot import (
            normalize_snapshot,
            validate_snapshot_identity,
        )

        snapshot = normalize_snapshot(self.disposition_snapshot)
        object.__setattr__(self, "disposition_snapshot", snapshot)
        if snapshot is not None:
            if self.dispositions or self._digest_shape != "current":
                raise ReviewInputError(
                    "disposition snapshot requires exclusive current authority"
                )
            validate_snapshot_identity(
                snapshot,
                repository=self.repository,
                repository_id=self.repository_id,
                pull_request=self.pull_request,
                generation=self.generation,
            )
        object.__setattr__(
            self,
            "continuation_grants",
            _stored_continuation_grants(self.continuation_grants),
        )
        object.__setattr__(
            self,
            "convergence_history",
            _stored_convergence_history(self.convergence_history),
        )
        object.__setattr__(
            self, "api_run_accounting", _stored_api_accounting(self.api_run_accounting)
        )
        if self.api_run_accounting is not None:
            # The normalizer just fully validated and constructed this fresh
            # plain document. Exact owner/scalar types make the intervening
            # identity checks callback-free; unusual subclasses retain the
            # original second parse. This is local value reuse, not a cached
            # validation or authority across calls.
            plain_accounting_owner = (
                type(self) is _facade().SessionRecord
                and type(self._digest_shape) is str
                and type(self.repository_id) is int
            )
            if self._digest_shape != "current":
                raise ReviewInputError(
                    "API accounting requires the current digest shape"
                )
            if (
                cast(Mapping[str, object], self.api_run_accounting["identity"])[
                    "repository_id"
                ]
                != self.repository_id
            ):
                raise ReviewInputError("API accounting repository identity conflicts")
            from ..api_work import ApiRunAccounting

            terminal = (
                self.api_run_accounting["terminal_transaction"]
                if plain_accounting_owner
                else ApiRunAccounting.from_document(
                    self.api_run_accounting
                ).terminal_transaction
            )
            if terminal is not None and (
                self.transaction is None
                or self.transaction.transaction_id != terminal
                or self.transaction.phase
                not in {"publication_succeeded", "publication_suppressed"}
            ):
                raise ReviewInputError("API accounting terminal transaction conflicts")
        if self.transaction is not None:
            if not isinstance(self.transaction, ReviewTransaction):
                raise ReviewInputError("session transaction is invalid")
            if self._digest_shape != "current":
                raise ReviewInputError(
                    "session transaction requires the current digest shape"
                )
            if (
                self.transaction.repository != self.repository
                or self.transaction.pull_request != self.pull_request
            ):
                raise ReviewInputError("session transaction identity does not match")
            if self.transaction.phase == "analysis" and (
                self.reservation_id != self.transaction.reservation_id
                or self.reserved_slot is None
            ):
                raise ReviewInputError("analysis transaction must own its reservation")
            if self.transaction.phase != "analysis" and (
                self.reservation_id is not None
                or self.last_committed_reservation_id != self.transaction.reservation_id
            ):
                raise ReviewInputError(
                    "completed transaction reservation state is invalid"
                )
        if self._digest_shape not in _DIGEST_SHAPES:
            raise ReviewInputError("session record digest shape is invalid")
        if self._digest_shape == "legacy" and (
            self.operator_paused
            or self.dispositions
            or self.continuation_grants
            or self.convergence_history is not None
        ):
            raise ReviewInputError("legacy session record has C6 fields")
        if self._digest_shape == "operator-paused" and (
            self.dispositions or self.continuation_grants
        ):
            raise ReviewInputError("operator-paused session record has C6 fields")
        if (
            self._digest_shape != "current"
            and self.failed_attempts_head_sha is not None
        ):
            # Only the current payload covers the per-head attempt scope, so a
            # record carrying one must never be written under an older shape.
            raise ReviewInputError(
                "session failed-attempt head requires the current digest shape"
            )
        if self._digest_shape != "current" and self.convergence_history is not None:
            # Only the current payload covers the convergence history, so a
            # record carrying one must never be written under the legacy or
            # operator-paused digest shape. Otherwise an in-place upgrade of an
            # older record would re-serialize the envelope while keeping a
            # digest computed without it.
            raise ReviewInputError(
                "session convergence history requires the current digest shape"
            )
        if self.rescan_state is not None:
            from ..rescan import validate_rescan_state

            object.__setattr__(
                self, "rescan_state", validate_rescan_state(self.rescan_state)
            )
            receipts = self.rescan_state["receipts"]
            assert isinstance(receipts, list)
            if any(
                item["source"]["repository"] != self.repository
                or item["source"]["pull_request"] != self.pull_request
                for item in receipts
            ):
                raise ReviewInputError("rescan source does not match session identity")
            if self._digest_shape != "current":
                raise ReviewInputError("rescan state requires current digest shape")
        object.__setattr__(
            self, "assessment_queue", _stored_assessment_queue(self.assessment_queue)
        )
        if self.assessment_queue is not None:
            if self._digest_shape != "current":
                raise ReviewInputError(
                    "assessment queue requires current authenticated digest shape"
                )
            manifest = self.assessment_queue["state_manifest"]
            assert isinstance(manifest, dict)
            binding = manifest["binding"]
            assert isinstance(binding, dict)
            if (
                binding["repository"] != self.repository
                or binding["pull_request"] != self.pull_request
                or binding["repository_id"] != self.repository_id
                or binding["generation"] > self.generation
            ):
                raise ReviewInputError(
                    "assessment queue does not match session identity/generation"
                )
        from ..quarantine_lineage import normalize_lineage

        normalized_lineage = normalize_lineage(self.quarantine_lineage)
        object.__setattr__(self, "quarantine_lineage", normalized_lineage)
        if normalized_lineage is not None:
            origin = normalized_lineage["origin_manifest"]["binding"]
            if (
                self.api_run_accounting is None
                or origin["repository"] != self.repository
                or origin["repository_id"] != self.repository_id
                or origin["pull_request"] != self.pull_request
                or origin["generation"] > self.generation
            ):
                raise ReviewInputError("quarantine lineage does not match its session")
        from ..publication_staging import normalize_staging

        staging = normalize_staging(self.publication_staging)
        object.__setattr__(self, "publication_staging", staging)
        if staging is not None:
            from ..publication_staging import PublicationStaging

            if staging.get("schema_version") == "publication-staging-v3":
                from ..grouped_publication_declarations import GroupedDeclarations

                declared = GroupedDeclarations.from_document(staging)
                staging_complete = declared.phase == "finished"
                staging_transaction = declared.transaction_id
                staging_result = declared.result_sha256
            else:
                frontier = PublicationStaging.from_document(staging)
                staging_complete = frontier.complete
                staging_transaction = frontier.transaction_id
                staging_result = frontier.result_sha256
            if not staging_complete and (
                self.transaction is None
                or self.transaction.transaction_id != staging_transaction
                or self.transaction.result_sha256 != staging_result
                or self.transaction.phase
                not in {"publication_pending", "publication_failed"}
            ):
                raise ReviewInputError(
                    "unconfirmed publication staging must retain its exact transaction"
                )
        from ..historical_assessments import normalize_hold

        normalized_hold = normalize_hold(self.historical_assessments)
        object.__setattr__(self, "historical_assessments", normalized_hold)
        if normalized_hold is not None:
            receipt = normalized_hold["source"]["completion"]
            if self._digest_shape != "current" or (
                receipt["repository"],
                receipt["repository_id"],
                receipt["pull_request"],
            ) != (self.repository, self.repository_id, self.pull_request):
                raise ReviewInputError(
                    "historical assessment session identity conflicts"
                )
        from ..finding_lifecycle_store import normalize_reference

        lifecycle = normalize_reference(self.finding_lifecycle)
        object.__setattr__(self, "finding_lifecycle", lifecycle)
        if lifecycle is not None:
            binding = lifecycle["manifest"]["binding"]
            if (
                binding["repository"] != self.repository
                or binding["repository_id"] != self.repository_id
                or binding["pull_request"] != self.pull_request
                or binding["generation"] > self.generation
            ):
                raise ReviewInputError("finding lifecycle session scope conflicts")
        from ..trust_enrollment import normalize_reference as normalize_trust

        trust = normalize_trust(self.trust_enrollment)
        object.__setattr__(self, "trust_enrollment", trust)
        if trust is not None:
            if self._digest_shape != "current":
                raise ReviewInputError(
                    "trust enrollment requires current integrity shape"
                )
            original = trust["document"]
            authority = original["authority"]
            if (
                authority["repository"],
                authority["repository_id"],
                authority["pull_request"],
            ) != (self.repository, self.repository_id, self.pull_request) or original[
                "generation"
            ] > self.generation:
                raise ReviewInputError("trust enrollment session scope conflicts")
        expected_payload = {
            "current": self._payload,
            "operator-paused": self._payload_without_dispositions,
            "legacy": self._legacy_payload,
        }[self._digest_shape]()
        if self.record_sha256 != _digest_payload(expected_payload):
            raise ReviewInputError("session record integrity check failed")
        _validate_convergence_history_baseline(self.convergence_history)
        if (
            len(
                json.dumps(
                    self.to_dict(), sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            )
            > _facade().MAX_SESSION_RECORD_BYTES
        ):
            raise ReviewInputError("session record exceeds the configured size limit")

    def _payload_digest(self) -> str:
        payload = self._payload()
        return _digest_payload(payload)

    def _payload(self) -> dict[str, object]:
        payload = self._legacy_payload()
        payload["operator_paused"] = self.operator_paused
        payload["dispositions"] = list(self.dispositions)
        if self.failed_attempts_head_sha is not None:
            payload["failed_attempts_head_sha"] = self.failed_attempts_head_sha
        if self.continuation_grants:
            payload["continuation_grants"] = list(self.continuation_grants)
        if self.reservation_owner is not None:
            payload["reservation_owner"] = dict(self.reservation_owner)
        if self.transaction is not None:
            payload["transaction"] = self.transaction.to_dict()
        if self.convergence_history is not None:
            payload["convergence_history"] = dict(self.convergence_history)
        if self.rescan_state is not None:
            payload["rescan_state"] = dict(self.rescan_state)
        if self.assessment_queue is not None:
            payload["assessment_queue"] = dict(self.assessment_queue)
        if self.disposition_snapshot is not None:
            payload["disposition_snapshot"] = dict(self.disposition_snapshot)
        if self.api_run_accounting is not None:
            payload["api_run_accounting"] = dict(self.api_run_accounting)
        if self.historical_assessments is not None:
            payload["historical_assessments"] = dict(self.historical_assessments)
        if self.quarantine_lineage is not None:
            payload["quarantine_lineage"] = json.loads(
                canonical_bytes(self.quarantine_lineage)
            )
        if self.trust_enrollment is not None:
            payload["trust_enrollment"] = json.loads(
                canonical_bytes(self.trust_enrollment)
            )
        if self.finding_lifecycle is not None:
            payload["finding_lifecycle"] = json.loads(
                canonical_bytes(self.finding_lifecycle)
            )
        if self.publication_staging is not None:
            payload["publication_staging"] = json.loads(
                canonical_bytes(self.publication_staging)
            )
        return payload

    def _payload_without_dispositions(self) -> dict[str, object]:
        payload = self._legacy_payload()
        payload["operator_paused"] = self.operator_paused
        if self.transaction is not None:
            payload["transaction"] = self.transaction.to_dict()
        return payload

    def _legacy_payload(self) -> dict[str, object]:
        return {
            "schema_version": PUBLIC_SCHEMA_VERSION,
            "repository": self.repository,
            "pull_request": self.pull_request,
            "repository_id": self.repository_id,
            "completed_initial_reviews": self.completed_initial_reviews,
            "completed_verification_rounds": self.completed_verification_rounds,
            "failed_attempts": self.failed_attempts,
            "generation": self.generation,
            "reservation_id": self.reservation_id,
            "reserved_slot": self.reserved_slot,
            "last_committed_reservation_id": self.last_committed_reservation_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "expires_at": self.expires_at,
        }

    @classmethod
    def _construct(
        cls,
        *,
        repository: str,
        pull_request: int,
        repository_id: int | None,
        completed_initial_reviews: int,
        completed_verification_rounds: int,
        failed_attempts: int,
        generation: int,
        reservation_id: str | None,
        reserved_slot: str | None,
        last_committed_reservation_id: str | None,
        created_at: str,
        updated_at: str,
        expires_at: str,
        operator_paused: bool = False,
        failed_attempts_head_sha: str | None = None,
        dispositions: Sequence[Mapping[str, object]] = (),
        continuation_grants: Sequence[Mapping[str, object]] = (),
        transaction: ReviewTransaction | None = None,
        convergence_history: Mapping[str, object] | None = None,
        reservation_owner: Mapping[str, object] | None = None,
        rescan_state: Mapping[str, object] | None = None,
        assessment_queue: Mapping[str, object] | None = None,
        disposition_snapshot: Mapping[str, object] | None = None,
        api_run_accounting: Mapping[str, object] | None = None,
        historical_assessments: Mapping[str, object] | None = None,
        quarantine_lineage: Mapping[str, object] | None = None,
        publication_staging: Mapping[str, object] | None = None,
        finding_lifecycle: Mapping[str, object] | None = None,
        trust_enrollment: Mapping[str, object] | None = None,
    ) -> "SessionRecord":
        normalized_dispositions = _stored_dispositions(dispositions)
        normalized_grants = _stored_continuation_grants(continuation_grants)
        payload = {
            "schema_version": PUBLIC_SCHEMA_VERSION,
            "repository": repository,
            "pull_request": pull_request,
            "repository_id": repository_id,
            "completed_initial_reviews": completed_initial_reviews,
            "completed_verification_rounds": completed_verification_rounds,
            "failed_attempts": failed_attempts,
            "generation": generation,
            "reservation_id": reservation_id,
            "reserved_slot": reserved_slot,
            "last_committed_reservation_id": last_committed_reservation_id,
            "created_at": created_at,
            "updated_at": updated_at,
            "expires_at": expires_at,
            "operator_paused": operator_paused,
            "dispositions": list(normalized_dispositions),
        }
        if failed_attempts_head_sha is not None:
            payload["failed_attempts_head_sha"] = failed_attempts_head_sha
        if normalized_grants:
            payload["continuation_grants"] = list(normalized_grants)
        normalized_owner = _stored_reservation_owner(reservation_owner)
        if normalized_owner is not None:
            payload["reservation_owner"] = dict(normalized_owner)
        if transaction is not None:
            payload["transaction"] = transaction.to_dict()
        # The exact constructor below still performs every semantic history
        # check before verifying the digest or accepting the record. Its input
        # is a fresh bounded JSON copy so payload sizing/digest construction do
        # not share the caller's mutable graph. Subclass constructors keep the
        # original prevalidation in addition to their own post-init behavior.
        normalized_history = (
            _copied_convergence_history(convergence_history)
            if cls is _facade().SessionRecord
            else _stored_convergence_history(convergence_history)
        )
        if normalized_history is not None:
            payload["convergence_history"] = normalized_history
        if rescan_state is not None:
            payload["rescan_state"] = dict(rescan_state)
        normalized_queue = _stored_assessment_queue(assessment_queue)
        if normalized_queue is not None:
            payload["assessment_queue"] = normalized_queue
        from ..disposition_snapshot import normalize_snapshot

        normalized_snapshot = normalize_snapshot(disposition_snapshot)
        normalized_api = _stored_api_accounting(api_run_accounting)
        from ..historical_assessments import normalize_hold

        normalized_hold = normalize_hold(historical_assessments)
        if normalized_hold is not None:
            payload["historical_assessments"] = normalized_hold
        from ..quarantine_lineage import normalize_lineage

        normalized_lineage = normalize_lineage(quarantine_lineage)
        from ..finding_lifecycle_store import normalize_reference
        from ..publication_staging import normalize_staging
        from ..trust_enrollment import normalize_reference as normalize_trust

        normalized_trust = normalize_trust(trust_enrollment)
        if normalized_trust is not None:
            payload["trust_enrollment"] = normalized_trust
        normalized_lifecycle = normalize_reference(finding_lifecycle)
        if normalized_lifecycle is not None:
            payload["finding_lifecycle"] = normalized_lifecycle
        normalized_staging = normalize_staging(publication_staging)
        if normalized_staging is not None:
            payload["publication_staging"] = normalized_staging
        if normalized_lineage is not None:
            payload["quarantine_lineage"] = normalized_lineage
        if normalized_api is not None:
            payload["api_run_accounting"] = normalized_api
        if normalized_snapshot is not None:
            payload["disposition_snapshot"] = normalized_snapshot
        if (
            len(
                json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
                    "utf-8"
                )
            )
            > _facade().MAX_SESSION_RECORD_BYTES
        ):
            raise ReviewInputError("session record exceeds the configured size limit")
        return cls(
            repository=repository,
            pull_request=pull_request,
            repository_id=repository_id,
            completed_initial_reviews=completed_initial_reviews,
            completed_verification_rounds=completed_verification_rounds,
            failed_attempts=failed_attempts,
            generation=generation,
            reservation_id=reservation_id,
            reserved_slot=reserved_slot,
            last_committed_reservation_id=last_committed_reservation_id,
            created_at=created_at,
            updated_at=updated_at,
            expires_at=expires_at,
            record_sha256=_digest_payload(payload),
            operator_paused=operator_paused,
            failed_attempts_head_sha=failed_attempts_head_sha,
            dispositions=normalized_dispositions,
            continuation_grants=normalized_grants,
            transaction=transaction,
            convergence_history=normalized_history,
            reservation_owner=normalized_owner,
            rescan_state=rescan_state,
            assessment_queue=normalized_queue,
            disposition_snapshot=normalized_snapshot,
            api_run_accounting=normalized_api,
            historical_assessments=normalized_hold,
            quarantine_lineage=normalized_lineage,
            publication_staging=normalized_staging,
            finding_lifecycle=normalized_lifecycle,
            trust_enrollment=normalized_trust,
        )

    def to_dict(self) -> dict[str, object]:
        payload = {
            "current": self._payload,
            "operator-paused": self._payload_without_dispositions,
            "legacy": self._legacy_payload,
        }[self._digest_shape]()
        payload["record_sha256"] = self.record_sha256
        return payload

    def identity(self) -> SessionIdentity:
        return SessionIdentity(
            repository=self.repository,
            pull_request=self.pull_request,
            repository_id=self.repository_id,
        )

    def to_round_state(
        self,
        *,
        head_sha: str | None = None,
        policy_digest: str | None = None,
        **flags: bool,
    ) -> RoundSessionState:
        effective_failed = failed_attempts_for_head(self, head_sha)
        target_head = head_sha or self.failed_attempts_head_sha
        if effective_failed < MAX_FAILED_ATTEMPTS and (
            has_unconsumed_successor_grant(
                self, target_head, policy_digest=policy_digest
            )
            is not None
            or has_unconsumed_irrecoverable_transaction_grant(
                self, target_head, policy_digest=policy_digest
            )
            is not None
        ):
            effective_failed = 0
        return RoundSessionState(
            completed_initial_reviews=self.completed_initial_reviews,
            completed_verification_rounds=self.completed_verification_rounds,
            failed_attempts=effective_failed,
            same_head_duplicate=bool(flags.get("same_head_duplicate", False)),
            publication_recovery=bool(flags.get("publication_recovery", False)),
            transport_or_structural_retry=bool(
                flags.get("transport_or_structural_retry", False)
            ),
            no_progress=bool(flags.get("no_progress", False)),
            coverage_complete=bool(flags.get("coverage_complete", False)),
            independently_approval_eligible=bool(
                flags.get("independently_approval_eligible", False)
            ),
            latest_head_reviewed=bool(flags.get("latest_head_reviewed", False)),
            paused=bool(flags.get("paused", False)),
        )

    def expired(self, *, now: datetime | None = None) -> bool:
        return _parse_aware_datetime(
            self.expires_at, label="expires_at"
        ) <= _facade()._aware_now(now)

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "SessionRecord":
        if not isinstance(value, Mapping):
            raise ReviewInputError("session record is invalid")
        has_operator_paused = "operator_paused" in value
        has_dispositions = "dispositions" in value
        has_grants = "continuation_grants" in value
        has_transaction = "transaction" in value
        has_history = "convergence_history" in value
        has_owner = "reservation_owner" in value
        has_queue = "assessment_queue" in value
        has_snapshot = "disposition_snapshot" in value
        has_api_accounting = "api_run_accounting" in value
        if (
            "historical_assessments" in value
            and value["historical_assessments"] is None
        ):
            raise ReviewInputError(
                "historical assessments cannot be a null absence marker"
            )
        if "trust_enrollment" in value and value["trust_enrollment"] is None:
            raise ReviewInputError("trust enrollment cannot be a null absence marker")
        if "finding_lifecycle" in value and value["finding_lifecycle"] is None:
            raise ReviewInputError("finding lifecycle cannot be a null absence marker")
        if "publication_staging" in value and value["publication_staging"] is None:
            raise ReviewInputError(
                "publication staging cannot be a null absence marker"
            )
        if "quarantine_lineage" in value and value["quarantine_lineage"] is None:
            raise ReviewInputError("quarantine lineage cannot be a null absence marker")
        if has_api_accounting and value["api_run_accounting"] is None:
            raise ReviewInputError("API accounting cannot be a null absence marker")
        if has_snapshot and value["disposition_snapshot"] is None:
            raise ReviewInputError(
                "disposition snapshot cannot be a null absence marker"
            )
        if has_queue and value["assessment_queue"] is None:
            raise ReviewInputError("assessment queue cannot be a null absence marker")
        has_attempt_head = value.get("failed_attempts_head_sha") is not None
        if has_dispositions and not has_operator_paused:
            raise ReviewInputError(
                "session record dispositions require operator_paused"
            )
        digest_shape = (
            "current"
            if has_dispositions
            or has_grants
            or has_transaction
            or has_history
            or has_attempt_head
            or has_owner
            or has_queue
            or has_snapshot
            or has_api_accounting
            or "historical_assessments" in value
            or "quarantine_lineage" in value
            or "publication_staging" in value
            or "trust_enrollment" in value
            or "finding_lifecycle" in value
            or "rescan_state" in value
            else "operator-paused"
            if has_operator_paused
            else "legacy"
        )
        transaction_value = value.get("transaction")
        transaction = (
            ReviewTransaction.from_dict(transaction_value)
            if isinstance(transaction_value, Mapping)
            else None
        )
        if transaction_value is not None and transaction is None:
            raise ReviewInputError("session transaction is invalid")
        record = cls(
            repository=str(value.get("repository", "")),
            pull_request=_require_bounded_int(
                value.get("pull_request"),
                label="pull_request",
                minimum=1,
                maximum=2_147_483_647,
            ),
            repository_id=(
                None
                if value.get("repository_id") is None
                else _require_bounded_int(
                    value.get("repository_id"),
                    label="repository_id",
                    minimum=1,
                    maximum=2_147_483_647,
                )
            ),
            completed_initial_reviews=_require_bounded_int(
                value.get("completed_initial_reviews", 0),
                label="completed_initial_reviews",
                minimum=0,
                maximum=DIAGNOSTIC_ROUND_CEILING,
            ),
            completed_verification_rounds=_require_bounded_int(
                value.get("completed_verification_rounds", 0),
                label="completed_verification_rounds",
                minimum=0,
                maximum=DIAGNOSTIC_ROUND_CEILING,
            ),
            failed_attempts=_require_bounded_int(
                value.get("failed_attempts", 0),
                label="failed_attempts",
                minimum=0,
                maximum=MAX_FAILED_ATTEMPTS,
            ),
            generation=_require_bounded_int(
                value.get("generation", 0),
                label="generation",
                minimum=0,
                maximum=MAX_GENERATION,
            ),
            reservation_id=value.get("reservation_id"),  # type: ignore[arg-type]
            reserved_slot=value.get("reserved_slot"),  # type: ignore[arg-type]
            last_committed_reservation_id=value.get("last_committed_reservation_id"),  # type: ignore[arg-type]
            created_at=str(value.get("created_at", "")),
            updated_at=str(value.get("updated_at", "")),
            expires_at=str(value.get("expires_at", "")),
            record_sha256=str(value.get("record_sha256", "")),
            operator_paused=_operator_paused(value.get("operator_paused", False)),
            failed_attempts_head_sha=(
                None
                if value.get("failed_attempts_head_sha") is None
                else str(value["failed_attempts_head_sha"])
            ),
            dispositions=_stored_dispositions(value.get("dispositions", [])),
            continuation_grants=_stored_continuation_grants(
                value.get("continuation_grants", [])
            ),
            transaction=transaction,
            # The exact constructor normalizes, copies and validates history
            # before checking its digest or consuming it. Plain documents can
            # use that same boundary once; callback-bearing mappings and
            # subclasses retain the original pre-construction validation.
            convergence_history=(
                cast(Mapping[str, object] | None, value.get("convergence_history"))
                if cls is _facade().SessionRecord and type(value) is dict
                else _stored_convergence_history(value.get("convergence_history"))
            ),
            reservation_owner=_stored_reservation_owner(value.get("reservation_owner")),
            rescan_state=value.get("rescan_state"),  # type: ignore[arg-type]
            assessment_queue=_stored_assessment_queue(value.get("assessment_queue")),
            disposition_snapshot=cast(
                Mapping[str, object] | None, value.get("disposition_snapshot")
            ),
            # The original constructor always normalizes and fully validates
            # accounting, including its semantic funding/ownership invariants.
            # For plain input and the exact class, let that existing boundary
            # do the work once. Subclasses and callback-bearing mappings keep
            # the original pre-construction validation as well.
            api_run_accounting=(
                cast(Mapping[str, object] | None, value.get("api_run_accounting"))
                if cls is _facade().SessionRecord and type(value) is dict
                else _stored_api_accounting(value.get("api_run_accounting"))
            ),
            historical_assessments=cast(
                Mapping[str, object] | None, value.get("historical_assessments")
            ),
            quarantine_lineage=cast(
                Mapping[str, object] | None, value.get("quarantine_lineage")
            ),
            publication_staging=cast(
                Mapping[str, object] | None, value.get("publication_staging")
            ),
            finding_lifecycle=cast(
                Mapping[str, object] | None, value.get("finding_lifecycle")
            ),
            trust_enrollment=cast(
                Mapping[str, object] | None, value.get("trust_enrollment")
            ),
            _digest_shape_input=digest_shape,
        )
        _facade().validate_public_document(dict(value), "session-record")
        return record

    @classmethod
    def create(
        cls,
        identity: SessionIdentity,
        *,
        now: datetime | None = None,
        expires_at: datetime | str | None = None,
        ttl: timedelta = DEFAULT_SESSION_TTL,
        completed_initial_reviews: int = 0,
        completed_verification_rounds: int = 0,
        failed_attempts: int = 0,
        generation: int = 0,
        reservation_id: str | None = None,
        reserved_slot: str | None = None,
        last_committed_reservation_id: str | None = None,
        failed_attempts_head_sha: str | None = None,
        dispositions: Sequence[Mapping[str, object]] = (),
        continuation_grants: Sequence[Mapping[str, object]] = (),
        transaction: ReviewTransaction | None = None,
        convergence_history: Mapping[str, object] | None = None,
        reservation_owner: Mapping[str, object] | None = None,
        rescan_state: Mapping[str, object] | None = None,
        assessment_queue: Mapping[str, object] | None = None,
        disposition_snapshot: Mapping[str, object] | None = None,
        api_run_accounting: Mapping[str, object] | None = None,
        historical_assessments: Mapping[str, object] | None = None,
        quarantine_lineage: Mapping[str, object] | None = None,
        publication_staging: Mapping[str, object] | None = None,
        finding_lifecycle: Mapping[str, object] | None = None,
        trust_enrollment: Mapping[str, object] | None = None,
    ) -> "SessionRecord":
        created = _facade()._aware_now(now)
        if isinstance(expires_at, str):
            expires = _parse_aware_datetime(expires_at, label="expires_at")
        elif isinstance(expires_at, datetime):
            expires = _facade()._aware_now(expires_at)
        else:
            if (
                not isinstance(ttl, timedelta)
                or ttl <= timedelta(0)
                or ttl > MAX_SESSION_TTL
            ):
                raise ReviewInputError("session ttl is invalid")
            expires = created + ttl
        created_stamp = _format_datetime(created)
        return cls._construct(
            repository=identity.repository,
            pull_request=identity.pull_request,
            repository_id=identity.repository_id,
            completed_initial_reviews=completed_initial_reviews,
            completed_verification_rounds=completed_verification_rounds,
            failed_attempts=failed_attempts,
            generation=generation,
            reservation_id=reservation_id,
            reserved_slot=reserved_slot,
            last_committed_reservation_id=last_committed_reservation_id,
            created_at=created_stamp,
            updated_at=created_stamp,
            expires_at=_format_datetime(expires),
            operator_paused=False,
            failed_attempts_head_sha=failed_attempts_head_sha,
            dispositions=dispositions,
            continuation_grants=continuation_grants,
            transaction=transaction,
            convergence_history=convergence_history,
            reservation_owner=reservation_owner,
            rescan_state=rescan_state,
            assessment_queue=assessment_queue,
            disposition_snapshot=disposition_snapshot,
            api_run_accounting=api_run_accounting,
            historical_assessments=historical_assessments,
            quarantine_lineage=quarantine_lineage,
            publication_staging=publication_staging,
            finding_lifecycle=finding_lifecycle,
            trust_enrollment=trust_enrollment,
        )

    def rollover_api_accounting(
        self, accounting: Mapping[str, object]
    ) -> "SessionRecord":
        """Retain session state while changing a genuinely different run.

        This is a value invariant, not storage or owner authentication. The
        adapter must confirm the retained carrier and stopped predecessor first.
        Ordinary evolve() never allows an accounting identity replacement.
        """
        return self._rollover_api_accounting(accounting, historical=False)

    def rollover_historical_api_accounting(
        self, accounting: Mapping[str, object], *, assessments=()
    ) -> "SessionRecord":
        """Value constraints only; source adapter authenticates the transition."""
        return self._rollover_api_accounting(
            accounting, historical=True, assessments=assessments
        )

    def rollover_pre_write_settled_api_accounting(
        self,
        accounting: Mapping[str, object],
        *,
        prior_record: "SessionRecord | None" = None,
        skipped_failed_ancestors: tuple["SessionRecord", ...] = (),
    ) -> "SessionRecord":
        """Roll over a ceased predecessor proven settled before any external write.

        The adapter must first verify an authenticated pre-external-write
        settlement witness, ceased Actions run inventory, and complete negative
        native census across reviews, inline comments, and check-runs.
        """
        from ..api_work import ApiRunAccounting

        previous = ApiRunAccounting.from_document(self.api_run_accounting)
        candidate = ApiRunAccounting.from_document(accounting)
        ref = candidate.previous_record
        if ref is None or "completion" in ref:
            raise ReviewInputError(
                "pre-write-settled rollover requires an ordinary retained reference"
            )
        if (
            previous.identity.repository_id != candidate.identity.repository_id
            or previous.identity.run_id == candidate.identity.run_id
            or candidate.owner.run_attempt != 1
            or candidate.owner.generation != 0
            or candidate.confirmed
            or candidate.uncertain
            or candidate.prior_nonstartup_liability
            or candidate.startup_used != ((candidate.owner.job, 1),)
            or ref["run_id"] != previous.identity.run_id
            or ref["root_sha256"] != self.record_sha256
            or previous.action is not None
            or previous.analysis_abort is not None
            or previous.terminal_transaction is not None
            or self.reservation_id is not None
            or self.reserved_slot is not None
            or self.publication_staging is not None
            or (
                self.transaction is not None
                and self.transaction.phase != "publication_failed"
            )
            or (
                self.transaction is None
                and not is_startup_crash_predecessor(self, previous)
                and (
                    self.failed_attempts <= 0
                    or not isinstance(self.failed_attempts_head_sha, str)
                    or re.fullmatch(r"[a-f0-9]{40}", self.failed_attempts_head_sha)
                    is None
                )
            )
        ):
            raise ReviewInputError(
                "pre-write-settled predecessor state is invalid for rollover"
            )
        binding = cast(Mapping[str, Any], ref["manifest"])["binding"]
        if (
            binding["repository"] != self.repository
            or binding["repository_id"] != self.repository_id
            or binding["pull_request"] != self.pull_request
            or binding["generation"] != self.generation
        ):
            raise ReviewInputError("retained caller root scope conflicts")
        payload = self.to_dict()
        del payload["schema_version"], payload["record_sha256"]
        payload["generation"] = self.generation + 1
        payload["api_run_accounting"] = candidate.to_document()
        payload["transaction"] = None
        if self.transaction is not None:
            tx = self.transaction
            payload["last_committed_reservation_id"] = hashlib.sha256(
                f"{tx.reservation_id}|pre-write-settled".encode("utf-8")
            ).hexdigest()
            if failed_attempts_for_head(self, tx.head_sha) == 0:
                payload["failed_attempts"] = 1
                payload["failed_attempts_head_sha"] = tx.head_sha
            if previous.previous_record is None:
                if prior_record is not None or skipped_failed_ancestors:
                    raise ReviewInputError(
                        "pre-write-settled rollover without previous_record cannot supply prior_record"
                    )
                payload["completed_initial_reviews"] = 0
                payload["completed_verification_rounds"] = 0
                payload["convergence_history"] = None
                payload["rescan_state"] = None
            else:
                if (
                    not isinstance(skipped_failed_ancestors, tuple)
                    or len(skipped_failed_ancestors) > 8
                ):
                    raise ReviewInputError(
                        "pre-write-settled rollover ancestor chain is invalid"
                    )
                expected_ref: Mapping[str, Any] | None = previous.previous_record
                child_generation = self.generation
                for failed_ancestor in skipped_failed_ancestors:
                    if (
                        not isinstance(failed_ancestor, SessionRecord)
                        or not isinstance(expected_ref, Mapping)
                        or failed_ancestor.identity() != self.identity()
                        or failed_ancestor.record_sha256
                        != expected_ref.get("root_sha256")
                        or failed_ancestor.generation >= child_generation
                        or failed_ancestor.transaction is None
                        or failed_ancestor.transaction.phase != "publication_failed"
                        or failed_ancestor.api_run_accounting is None
                    ):
                        raise ReviewInputError(
                            "pre-write-settled rollover ancestor chain conflicts"
                        )
                    ancestor_acc = ApiRunAccounting.from_document(
                        failed_ancestor.api_run_accounting
                    )
                    if ancestor_acc.identity.run_id != expected_ref.get("run_id"):
                        raise ReviewInputError(
                            "pre-write-settled rollover ancestor chain run conflicts"
                        )
                    expected_ref = ancestor_acc.previous_record
                    child_generation = failed_ancestor.generation
                if expected_ref is None:
                    if prior_record is not None:
                        raise ReviewInputError(
                            "pre-write-settled rollover without settled ancestor cannot supply prior_record"
                        )
                    payload["completed_initial_reviews"] = 0
                    payload["completed_verification_rounds"] = 0
                    payload["convergence_history"] = None
                    payload["rescan_state"] = None
                else:
                    if not isinstance(prior_record, SessionRecord):
                        raise ReviewInputError(
                            "pre-write-settled rollover with previous_record requires authenticated prior_record"
                        )
                    if (
                        prior_record.identity() != self.identity()
                        or prior_record.record_sha256 != expected_ref.get("root_sha256")
                        or prior_record.generation >= child_generation
                        or (
                            prior_record.transaction is not None
                            and prior_record.transaction.phase == "publication_failed"
                        )
                        or any(
                            prior_record.completed_initial_reviews
                            > descendant.completed_initial_reviews
                            or prior_record.completed_verification_rounds
                            > descendant.completed_verification_rounds
                            for descendant in (self, *skipped_failed_ancestors)
                        )
                    ):
                        raise ReviewInputError(
                            "pre-write-settled rollover prior_record conflicts with previous_record"
                        )
                    payload["completed_initial_reviews"] = (
                        prior_record.completed_initial_reviews
                    )
                    payload["completed_verification_rounds"] = (
                        prior_record.completed_verification_rounds
                    )
                    payload["convergence_history"] = (
                        _copied_convergence_history(prior_record.convergence_history)
                        if prior_record.convergence_history is not None
                        else None
                    )
                    payload["rescan_state"] = (
                        json.loads(json.dumps(prior_record.rescan_state))
                        if prior_record.rescan_state is not None
                        else None
                    )
        return type(self)._construct(**cast(dict[str, Any], payload))

    def _rollover_api_accounting(
        self, accounting: Mapping[str, object], *, historical: bool, assessments=()
    ) -> "SessionRecord":
        from ..api_work import ApiRunAccounting

        previous = ApiRunAccounting.from_document(self.api_run_accounting)
        candidate = ApiRunAccounting.from_document(accounting)
        ref = candidate.previous_record
        if historical:
            from ..historical_completion import (
                REFERENCE_VERSION,
                require_receipt_matches,
            )

            if ref is None or ref.get("schema_version") != REFERENCE_VERSION:
                raise ReviewInputError(
                    "historical rollover requires a versioned receipt"
                )
            require_receipt_matches(self, candidate, ref["completion"])
        elif ref is not None and "completion" in ref:
            raise ReviewInputError(
                "ordinary rollover cannot consume historical completion"
            )
        if (
            previous.identity.repository_id != candidate.identity.repository_id
            or previous.identity.run_id == candidate.identity.run_id
            or candidate.owner.run_attempt != 1
            or candidate.owner.generation != 0
            or candidate.confirmed
            or candidate.uncertain
            or candidate.prior_nonstartup_liability
            or candidate.startup_used != ((candidate.owner.job, 1),)
            or ref is None
            or ref["run_id"] != previous.identity.run_id
            or ref["root_sha256"] != self.record_sha256
            or self.reservation_id is not None
            or self.reserved_slot is not None
            or (previous.action is not None and previous.action["phase"] != "terminal")
            or (
                previous.action is None
                and previous.analysis_abort is None
                and (
                    self.transaction is None
                    or self.transaction.phase
                    not in {"publication_succeeded", "publication_suppressed"}
                    or (
                        not historical
                        and previous.terminal_transaction
                        != self.transaction.transaction_id
                    )
                )
            )
            or (previous.analysis_abort is not None and self.transaction is not None)
        ):
            raise ReviewInputError(
                "caller run rollover is not terminal or correctly retained"
            )
        binding = cast(Mapping[str, Any], ref["manifest"])["binding"]
        if (
            binding["repository"] != self.repository
            or binding["repository_id"] != self.repository_id
            or binding["pull_request"] != self.pull_request
            or binding["generation"] != self.generation
        ):
            raise ReviewInputError("retained caller root scope conflicts")
        payload = self.to_dict()
        del payload["schema_version"], payload["record_sha256"]
        payload["generation"] = self.generation + 1
        payload["api_run_accounting"] = candidate.to_document()
        payload["transaction"] = self.transaction
        if historical:
            from ..historical_assessments import initial_hold

            if self.historical_assessments is not None:
                raise ReviewInputError(
                    "historical transition cannot replace an existing assessment source"
                )
            hold = initial_hold(ref, list(assessments))
            if hold is not None:
                payload["historical_assessments"] = hold
        return type(self)._construct(**cast(dict[str, Any], payload))

    def quarantine_api_accounting(
        self,
        accounting: Mapping[str, object],
        lineage: Mapping[str, object],
        *,
        now: datetime | None = None,
    ) -> "SessionRecord":
        """Construct a separate unresolved lineage without resetting session state.

        This value operation grants no storage authority. The adapter must
        authenticate the complete retained origin/hold, finite isolated targets
        and issued one-shot slot, then create and confirm a DIFFERENT comment.
        Ordinary accounting rollover and evolve retain their terminal rules.
        """
        from ..api_work import ApiRunAccounting
        from ..quarantine_lineage import normalize_lineage

        previous = ApiRunAccounting.from_document(self.api_run_accounting)
        candidate = ApiRunAccounting.from_document(accounting)
        normalized = normalize_lineage(lineage)
        if (
            normalized is None
            or self.quarantine_lineage is not None
            or normalized["predecessor_record_sha256"] != self.record_sha256
            or normalized["creation_run_id"] != candidate.identity.run_id
            or normalized["assessment_state_manifest"]["item_count"] != 0
            or previous.identity.repository_id != candidate.identity.repository_id
            or previous.identity.run_id == candidate.identity.run_id
            or candidate.owner.run_attempt != 1
            or candidate.owner.generation != 0
            or candidate.confirmed
            or candidate.uncertain
            or candidate.prior_nonstartup_liability
            or candidate.previous_record is not None
            or candidate.action is not None
            or candidate.analysis_abort is not None
            or candidate.terminal_transaction is not None
            or candidate.startup_used != ((candidate.owner.job, 1),)
            or previous.terminal_transaction is not None
            or previous.action is not None
            or previous.analysis_abort is not None
            or self.transaction is None
            or self.transaction.phase
            != (
                "publication_succeeded"
                if normalized["schema_version"] == "quarantine-published-tail-v1"
                else "publication_failed"
            )
            or self.reservation_id is not None
            or self.reserved_slot is not None
            or self.operator_paused
        ):
            raise ReviewInputError(
                "quarantine requires a separately funded unresolved predecessor"
            )
        binding = normalized["origin_manifest"]["binding"]
        if (
            binding["repository"] != self.repository
            or binding["repository_id"] != self.repository_id
            or binding["pull_request"] != self.pull_request
            or binding["generation"] not in {self.generation, self.generation + 1}
        ):
            raise ReviewInputError("quarantine retained origin scope conflicts")
        payload = self.to_dict()
        del payload["schema_version"], payload["record_sha256"]
        payload["generation"] = self.generation + 1
        payload["updated_at"] = _format_datetime(_facade()._aware_now(now))
        payload["api_run_accounting"] = candidate.to_document()
        payload["quarantine_lineage"] = normalized
        payload["transaction"] = None
        payload["reservation_owner"] = None
        # Every other field, including limits/counters, decisions, TTL, previous
        # history references and grants, is retained verbatim. The old active
        # transaction/accounting remains inside the authenticated origin.
        return type(self)._construct(**cast(dict[str, Any], payload))

    def evolve(
        self,
        *,
        now: datetime | None = None,
        generation: int | None = None,
        completed_initial_reviews: int | None = None,
        completed_verification_rounds: int | None = None,
        failed_attempts: int | None = None,
        reservation_id: str | None | object = ...,
        reserved_slot: str | None | object = ...,
        last_committed_reservation_id: str | None | object = ...,
        operator_paused: bool | None = None,
        failed_attempts_head_sha: str | None = None,
        dispositions: Sequence[Mapping[str, object]] | None = None,
        continuation_grants: Sequence[Mapping[str, object]] | None = None,
        transaction: ReviewTransaction | None | object = ...,
        convergence_history: Mapping[str, object] | None | object = ...,
        reservation_owner: Mapping[str, object] | None | object = ...,
        rescan_state: Mapping[str, object] | None | object = ...,
        assessment_queue: Mapping[str, object] | None | object = ...,
        disposition_snapshot: Mapping[str, object] | None | object = ...,
        api_run_accounting: Mapping[str, object] | None | object = ...,
        historical_assessments: Mapping[str, object] | None | object = ...,
        quarantine_lineage: Mapping[str, object] | None | object = ...,
        publication_staging: Mapping[str, object] | None | object = ...,
        finding_lifecycle: Mapping[str, object] | None | object = ...,
        trust_enrollment: Mapping[str, object] | None | object = ...,
    ) -> "SessionRecord":
        from ..trust_enrollment import require_successor as require_trust_successor

        next_trust = (
            self.trust_enrollment if trust_enrollment is ... else trust_enrollment
        )
        require_trust_successor(self.trust_enrollment, next_trust)
        from ..quarantine_lineage import require_lineage_successor

        next_lineage = (
            self.quarantine_lineage if quarantine_lineage is ... else quarantine_lineage
        )
        require_lineage_successor(self.quarantine_lineage, next_lineage)
        from ..publication_staging import require_staging_successor

        next_staging = (
            self.publication_staging
            if publication_staging is ...
            else publication_staging
        )
        require_staging_successor(self.publication_staging, next_staging)
        from ..finding_lifecycle_store import require_reference_successor

        next_lifecycle = (
            self.finding_lifecycle if finding_lifecycle is ... else finding_lifecycle
        )
        require_reference_successor(self.finding_lifecycle, next_lifecycle)
        updated = _format_datetime(_facade()._aware_now(now))
        from ..historical_assessments import require_hold_successor

        require_hold_successor(
            self.historical_assessments,
            self.historical_assessments
            if historical_assessments is ...
            else historical_assessments,
        )
        if self.api_run_accounting is not None and api_run_accounting is not ...:
            if api_run_accounting is None:
                raise ReviewInputError("API accounting cannot be removed")
            from ..api_work import ApiRunAccounting

            ApiRunAccounting.from_document(self.api_run_accounting).require_successor(
                ApiRunAccounting.from_document(api_run_accounting)
            )
        return type(self)._construct(
            repository=self.repository,
            pull_request=self.pull_request,
            repository_id=self.repository_id,
            completed_initial_reviews=(
                self.completed_initial_reviews
                if completed_initial_reviews is None
                else completed_initial_reviews
            ),
            completed_verification_rounds=(
                self.completed_verification_rounds
                if completed_verification_rounds is None
                else completed_verification_rounds
            ),
            failed_attempts=(
                self.failed_attempts if failed_attempts is None else failed_attempts
            ),
            generation=self.generation if generation is None else generation,
            reservation_id=(
                self.reservation_id
                if reservation_id is ...
                else cast(str | None, reservation_id)
            ),
            reserved_slot=(
                self.reserved_slot
                if reserved_slot is ...
                else cast(str | None, reserved_slot)
            ),
            last_committed_reservation_id=(
                self.last_committed_reservation_id
                if last_committed_reservation_id is ...
                else cast(str | None, last_committed_reservation_id)
            ),
            created_at=self.created_at,
            updated_at=updated,
            expires_at=self.expires_at,
            operator_paused=(
                self.operator_paused if operator_paused is None else operator_paused
            ),
            failed_attempts_head_sha=(
                self.failed_attempts_head_sha
                if failed_attempts_head_sha is None
                else failed_attempts_head_sha
            ),
            dispositions=(self.dispositions if dispositions is None else dispositions),
            continuation_grants=(
                self.continuation_grants
                if continuation_grants is None
                else continuation_grants
            ),
            reservation_owner=(
                None
                if reservation_id is None
                else self.reservation_owner
                if reservation_owner is ...
                else cast(Mapping[str, object] | None, reservation_owner)
            ),
            transaction=(
                self.transaction
                if transaction is ...
                else cast(ReviewTransaction | None, transaction)
            ),
            rescan_state=(
                self.rescan_state
                if rescan_state is ...
                else cast(Mapping[str, object] | None, rescan_state)
            ),
            assessment_queue=(
                self.assessment_queue
                if assessment_queue is ...
                else cast(Mapping[str, object] | None, assessment_queue)
            ),
            disposition_snapshot=(
                self.disposition_snapshot
                if disposition_snapshot is ...
                else cast(Mapping[str, object] | None, disposition_snapshot)
            ),
            api_run_accounting=(
                self.api_run_accounting
                if api_run_accounting is ...
                else cast(Mapping[str, object] | None, api_run_accounting)
            ),
            historical_assessments=(
                self.historical_assessments
                if historical_assessments is ...
                else cast(Mapping[str, object] | None, historical_assessments)
            ),
            quarantine_lineage=cast(Mapping[str, object] | None, next_lineage),
            publication_staging=cast(Mapping[str, object] | None, next_staging),
            finding_lifecycle=cast(Mapping[str, object] | None, next_lifecycle),
            trust_enrollment=cast(Mapping[str, object] | None, next_trust),
            convergence_history=(
                self.convergence_history
                if convergence_history is ...
                else cast(Mapping[str, object] | None, convergence_history)
            ),
        )


def _reserve_publication_staging(
    shell: dict[str, object], record: SessionRecord
) -> None:
    if record.finding_lifecycle is not None:
        from ..finding_lifecycle_store import MAX_REFERENCE_BYTES

        shell["finding_lifecycle"] = "f" * MAX_REFERENCE_BYTES
    if record.api_run_accounting is not None or record.publication_staging is not None:
        from ..publication_staging import MAX_STAGING_BYTES

        # Sizing only: reserve the complete future value before any accepted
        # result, queue or decision can fill the root. This is not a state or
        # a receipt and is never persisted as a document.
        shell["publication_staging"] = "s" * MAX_STAGING_BYTES


def checkpoint_baseline_capacity(record: SessionRecord) -> int:
    """Allocate history within the record, including future lifecycle growth.

    Serialize a conservative superset of the analysis/publication shells.
    Existing dispositions, grants, identities and timestamps are kept exactly;
    fixed-width future counters, ownership, reservation and transaction fields
    are reserved at their largest supported encoding. The superset intentionally
    includes mutually exclusive fields, so no phase can exceed this allowance.
    New operator commands still validate their actual complete record before CAS.
    """

    from ..baseline import (
        MAX_HISTORY_BASELINE_BYTES,
        MAX_HISTORY_ENVELOPE_RESERVE_BYTES,
    )

    shell = record.to_dict()
    _reserve_publication_staging(shell, record)
    shell.pop("convergence_history", None)
    shell.update(
        generation=MAX_GENERATION,
        completed_initial_reviews=DIAGNOSTIC_ROUND_CEILING,
        completed_verification_rounds=DIAGNOSTIC_ROUND_CEILING,
        failed_attempts=MAX_FAILED_ATTEMPTS,
        failed_attempts_head_sha="a" * 64,
        operator_paused=False,
        reservation_id="a" * 64,
        reserved_slot="failed-attempt",
        last_committed_reservation_id="b" * 64,
        reservation_owner={"run_id": "9" * 19, "head_sha": "a" * 40},
        convergence_history={},
    )
    # Internal timestamps are normalized by _format_datetime. Retained longer
    # legacy spellings are charged at their actual size rather than shortened.
    updated = "9999-12-31T23:59:59.999999Z"
    if len(updated) > len(str(shell["updated_at"])):
        shell["updated_at"] = updated
    transaction = ReviewTransaction.create(
        repository=record.repository,
        pull_request=record.pull_request,
        base_sha="a" * 40,
        head_sha="b" * 40,
        policy_digest="c" * 64,
        configuration_digest="d" * 64,
        evidence_digest="e" * 64,
        reservation_id="f" * 64,
        generation=MAX_GENERATION,
    ).to_dict()
    transaction.update(phase="publication_suppressed", result_sha256="a" * 64)
    shell["transaction"] = transaction
    if record.assessment_queue is not None:
        # Reserve the entire legal queue root across later summary/counter and
        # reference growth, rather than charging only today's short root.
        shell["assessment_queue"] = "q" * _facade().MAX_ASSESSMENT_QUEUE_ROOT_BYTES
    # Subtract the empty object's two bytes; key/colon/comma and the record
    # digest remain included. Nested JSON is an object, not an escaped string.
    outside = len(json.dumps(shell, sort_keys=True, separators=(",", ":")).encode()) - 2
    history_bytes = min(
        MAX_CONVERGENCE_HISTORY_BYTES, _facade().MAX_SESSION_RECORD_BYTES - outside
    )
    return max(
        0,
        min(
            MAX_HISTORY_BASELINE_BYTES,
            history_bytes - MAX_HISTORY_ENVELOPE_RESERVE_BYTES,
        ),
    )


def assessment_queue_manifest_capacity(record: SessionRecord) -> int:
    """Allocate the queue manifest beside retained baseline and future lifecycle.

    The 8 KiB queue cap includes its 1 KiB summary reserve. Preserve existing
    baseline bytes plus its 1 KiB history lifecycle reserve. The conservative
    shell includes mutually exclusive future transaction/ownership fields.
    """
    from ..baseline import MAX_HISTORY_ENVELOPE_RESERVE_BYTES

    shell = record.to_dict()
    _reserve_publication_staging(shell, record)
    shell.pop("assessment_queue", None)
    history = shell.pop("convergence_history", None)
    shell.update(
        generation=MAX_GENERATION,
        completed_initial_reviews=DIAGNOSTIC_ROUND_CEILING,
        completed_verification_rounds=DIAGNOSTIC_ROUND_CEILING,
        failed_attempts=MAX_FAILED_ATTEMPTS,
        failed_attempts_head_sha="a" * 64,
        reservation_id="a" * 64,
        reserved_slot="failed-attempt",
        last_committed_reservation_id="b" * 64,
        reservation_owner={"run_id": "9" * 19, "head_sha": "a" * 40},
    )
    updated = "9999-12-31T23:59:59.999999Z"
    if len(updated) > len(str(shell["updated_at"])):
        shell["updated_at"] = updated
    transaction = ReviewTransaction.create(
        repository=record.repository,
        pull_request=record.pull_request,
        base_sha="a" * 40,
        head_sha="b" * 40,
        policy_digest="c" * 64,
        configuration_digest="d" * 64,
        evidence_digest="e" * 64,
        reservation_id="f" * 64,
        generation=MAX_GENERATION,
    ).to_dict()
    transaction.update(phase="publication_suppressed", result_sha256="a" * 64)
    shell["transaction"] = transaction
    history_bytes = (
        len(canonical_bytes(history)) if history is not None else 0
    ) + MAX_HISTORY_ENVELOPE_RESERVE_BYTES
    outside = (
        len(canonical_bytes(shell))
        + len(',"assessment_queue":')
        + len(',"convergence_history":')
        + history_bytes
    )
    return max(
        0,
        min(
            _facade().MAX_ASSESSMENT_QUEUE_ROOT_BYTES,
            _facade().MAX_SESSION_RECORD_BYTES - outside,
        )
        - MAX_ASSESSMENT_QUEUE_SUMMARY_BYTES,
    )


def failed_attempts_for_head(record: SessionRecord, head_sha: str | None) -> int:
    """Return the failed attempts an admission decision may hold against a head."""

    if record.failed_attempts_head_sha is None:
        return 0
    if head_sha is not None and record.failed_attempts_head_sha != head_sha:
        return 0
    return record.failed_attempts


def has_irrecoverable_transaction_grant(
    record: SessionRecord,
    head_sha: str | None,
    *,
    policy_digest: str | None = None,
) -> dict[str, object] | None:
    """Return the active irrecoverable-transaction successor grant for ``head_sha``."""

    if not isinstance(head_sha, str) or not head_sha:
        return None
    for item in reversed(record.continuation_grants):
        command_id = item.get("command_id")
        if (
            isinstance(command_id, str)
            and command_id.startswith("irrecoverable-tx:")
            and item.get("head_sha") == head_sha
            and isinstance(item.get("consumed_generation"), int)
            and (policy_digest is None or item.get("policy_digest") == policy_digest)
        ):
            return dict(item)
    return None


def has_unconsumed_irrecoverable_transaction_grant(
    record: SessionRecord,
    head_sha: str | None,
    *,
    policy_digest: str | None = None,
) -> dict[str, object] | None:
    """Return an irrecoverable-transaction grant whose successor slot is not yet consumed."""

    if failed_attempts_for_head(record, head_sha) >= MAX_FAILED_ATTEMPTS:
        return None
    existing = has_irrecoverable_transaction_grant(
        record, head_sha, policy_digest=policy_digest
    )
    if existing is None or record.reservation_id is not None:
        return None
    retired_res = existing.get("consumed_reservation_id")
    if not isinstance(retired_res, str) or not retired_res:
        return None
    expected_last = hashlib.sha256(
        f"{retired_res}|irrecoverable-retired".encode("utf-8")
    ).hexdigest()
    if record.last_committed_reservation_id == expected_last:
        return existing
    return None


def has_unconsumed_successor_grant(
    record: SessionRecord,
    head_sha: str | None,
    *,
    policy_digest: str | None = None,
) -> dict[str, object] | None:
    """Return the active unconsumed successor continuation grant for ``head_sha``."""

    if not isinstance(head_sha, str) or not head_sha:
        return None
    for item in reversed(record.continuation_grants):
        command_id = item.get("command_id")
        if (
            isinstance(command_id, str)
            and command_id.startswith("successor:")
            and item.get("head_sha") == head_sha
            and item.get("consumed_reservation_id") is None
            and item.get("consumed_generation") is None
            and (policy_digest is None or item.get("policy_digest") == policy_digest)
        ):
            return dict(item)
    return None


def _safe_ledger_name(repository: str) -> str:
    """Return an injective, filesystem-safe name for a repository slug."""

    return repository.replace("/", "%2F")


def _trusted_evidence_resolver(
    ledger: object,
) -> tuple[Callable[[], str], Callable[..., object]]:
    producer = getattr(ledger, "evidence_producer", None)
    reader = getattr(ledger, "read_evidence", None)
    budget = getattr(ledger, "evidence_budget", None)
    if (
        not callable(producer)
        or not callable(reader)
        or not isinstance(budget, EvidenceReadBudget)
    ):
        raise ReviewInputError(
            "partition authority requires a trusted resolver and shared budget"
        )
    budget.check()
    return producer, reader


_STARTUP_CRASH_INITIAL_BLOCK_IDS = frozenset({"hosted-review", "hosted-terminal"})


def is_startup_crash_predecessor(record: SessionRecord, accounting: object) -> bool:
    """Return True only for an unwitnessed no-transaction predecessor with unstarted initial blocks."""
    from ..api_work import ApiRunAccounting

    if not isinstance(record, SessionRecord) or not isinstance(
        accounting, ApiRunAccounting
    ):
        return False
    block_ids = [block.block_id for block in accounting.blocks]
    return (
        record.transaction is None
        and record.reservation_id is None
        and record.reserved_slot is None
        and record.publication_staging is None
        and accounting.action is None
        and accounting.analysis_abort is None
        and accounting.terminal_transaction is None
        and record.failed_attempts == 0
        and accounting.prior_nonstartup_liability == 0
        and accounting.confirmed == 0
        and accounting.uncertain == 0
        and len(accounting.blocks) <= len(_STARTUP_CRASH_INITIAL_BLOCK_IDS)
        and len(set(block_ids)) == len(block_ids)
        and all(
            block.block_id in _STARTUP_CRASH_INITIAL_BLOCK_IDS
            and block.issued_by == accounting.owner
            and not block.pending
            for block in accounting.blocks
        )
    )


def read_session_baseline(
    ledger: object, record: SessionRecord
) -> ReviewBaseline | None:
    """Read the complete inventory from this integrity-checked authority root.

    Immutable review generation may precede mutable receipt generation. Snapshot
    comparisons for the current operation still belong to the caller/planner.
    This seam never projects or rehashes a persisted record.
    """
    from ..baseline import baseline_from_history_document

    if (
        record.convergence_history is None
        or "baseline" not in record.convergence_history
    ):
        return None

    value = record.convergence_history["baseline"]
    if not isinstance(value, dict) or value.get("encoding") != PARTITION_ENCODING:
        return baseline_from_history_document(value)
    manifest = validate_manifest(value)
    producer, reader = _trusted_evidence_resolver(ledger)
    binding = manifest["binding"]
    assert isinstance(binding, dict)
    if (
        binding["repository"] != record.repository
        or binding["repository_id"] != record.repository_id
        or binding["pull_request"] != record.pull_request
        or binding["generation"] > record.generation
        or binding["purpose"] != "baseline"
        or binding["producer"] != producer()
    ):
        raise ReviewInputError("partition root does not match authenticated session")
    identity = SessionIdentity(
        record.repository, record.pull_request, repository_id=record.repository_id
    )
    return baseline_from_history_document(
        value,
        reader=lambda root: reader(identity, root, expected_binding=binding),
    )


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
