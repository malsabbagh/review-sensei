"""Session ledger subpackage module."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import TYPE_CHECKING, Any, Callable, Mapping, cast

from ..bounded_evidence import (
    canonical_bytes,
)
from ..errors import ReviewInputError
from ..models import ReviewResult, ReviewTransaction
from .record import (
    SessionIdentity,
    SessionRecord,
    _trusted_evidence_resolver,
    assessment_queue_manifest_capacity,
    is_startup_crash_predecessor,
)
from .serialization import (
    MAX_GENERATION,
    SESSION_SHA256_PATTERN,
    _facade,
    _require_bounded_int,
    _reservation_id,
)
from .transactions import (
    SessionLoadResult,
    load_session_status,
    mutate_abort,
    mutate_commit,
    mutate_reserved,
)

if TYPE_CHECKING:
    from ..rescan import AuthorizedRescan


class InMemorySessionLedger:
    """Test and single-process ledger. Not a hosted database."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, int], SessionRecord] = {}
        self._retained_results: dict[tuple[str, int, str, str, str], ReviewResult] = {}
        self._latest_retained_results: dict[tuple[str, int], ReviewResult] = {}

    def retain_checkpoint_result(self, result: ReviewResult) -> None:
        tx = result.transaction
        if tx is None:
            return
        digest = tx.result_sha256 or result.content_digest()
        key = (tx.repository, tx.pull_request, tx.head_sha, digest, tx.transaction_id)
        self._retained_results[key] = result
        self._latest_retained_results[(tx.repository, tx.pull_request)] = result

    def load_retained_checkpoint_result(
        self,
        identity: SessionIdentity,
        *,
        transaction: ReviewTransaction | None = None,
        head_sha: str | None = None,
    ) -> ReviewResult | None:
        if transaction is not None and transaction.result_sha256 is not None:
            exact = self._retained_results.get(
                (
                    identity.repository,
                    identity.pull_request,
                    transaction.head_sha,
                    transaction.result_sha256,
                    transaction.transaction_id,
                )
            )
            if exact is not None:
                return exact
        latest = self._latest_retained_results.get(
            (identity.repository, identity.pull_request)
        )
        if latest is None:
            return None
        if head_sha is not None and latest.transaction is not None:
            if latest.transaction.head_sha != head_sha:
                return None
        return latest

    def load(
        self, identity: SessionIdentity, *, now: datetime | None = None
    ) -> SessionLoadResult:
        record = self._records.get((identity.repository, identity.pull_request))
        if record is None:
            return SessionLoadResult(status="missing")
        if identity.repository_id is not None and record.repository_id not in {
            None,
            identity.repository_id,
        }:
            return SessionLoadResult(status="conflict")
        return load_session_status(record, now=now)

    def initialize(
        self,
        identity: SessionIdentity,
        *,
        now: datetime | None = None,
        expires_at: datetime | str | None = None,
    ) -> SessionRecord:
        current = self.load(identity, now=now)
        if current.status in {"ok", "migrated"}:
            raise ReviewInputError("session already exists")
        if current.status in {"integrity-failed", "conflict", "expired"}:
            raise ReviewInputError(f"session ledger load failed: {current.status}")
        record = _facade().SessionRecord.create(
            identity, now=now, expires_at=expires_at
        )
        self._records[(identity.repository, identity.pull_request)] = record
        return record

    def reenroll(
        self,
        identity: SessionIdentity,
        *,
        now: datetime | None = None,
    ) -> SessionRecord:
        """Recover an expired or absent in-memory session and enroll a fresh one."""

        loaded = self.load(identity, now=now)
        if loaded.status not in {"expired", "missing"}:
            raise ReviewInputError(
                "only an expired or witness-only session can be re-enrolled"
            )
        self._records.pop((identity.repository, identity.pull_request), None)
        return self.initialize(identity, now=now)

    def replace(
        self,
        identity: SessionIdentity,
        mutate: Callable[[SessionRecord], SessionRecord],
        *,
        now: datetime | None = None,
    ) -> SessionRecord:
        loaded = self.load(identity, now=now)
        if loaded.status != "ok" or loaded.record is None:
            raise ReviewInputError("session record is missing")
        updated = mutate(loaded.record)
        self._records[(identity.repository, identity.pull_request)] = updated
        return updated

    # Kept as a compatibility shim for older in-process callers. New code
    # must use the public CAS seam above.
    def _replace(
        self,
        identity: SessionIdentity,
        mutate: Callable[[SessionRecord], SessionRecord],
        *,
        now: datetime | None = None,
    ) -> SessionRecord:
        return self.replace(identity, mutate, now=now)

    def reserve(
        self,
        identity: SessionIdentity,
        *,
        slot: str,
        reservation_id: str,
        expected_generation: int,
        head_sha: str | None = None,
        rescan_request: AuthorizedRescan | None = None,
        now: datetime | None = None,
    ) -> SessionRecord:
        return self.replace(
            identity,
            lambda record: mutate_reserved(
                record,
                slot=slot,
                reservation_id=reservation_id,
                expected_generation=expected_generation,
                head_sha=head_sha,
                rescan_request=rescan_request,
                now=now,
            ),
            now=now,
        )

    def commit(
        self,
        identity: SessionIdentity,
        *,
        reservation_id: str,
        expected_generation: int,
        now: datetime | None = None,
    ) -> SessionRecord:
        return self.replace(
            identity,
            lambda record: mutate_commit(
                record,
                reservation_id=reservation_id,
                expected_generation=expected_generation,
                now=now,
            ),
            now=now,
        )

    def abort(
        self,
        identity: SessionIdentity,
        *,
        reservation_id: str,
        expected_generation: int,
        now: datetime | None = None,
    ) -> SessionRecord:
        return self.replace(
            identity,
            lambda record: mutate_abort(
                record,
                reservation_id=reservation_id,
                expected_generation=expected_generation,
                now=now,
            ),
            now=now,
        )


def read_session_assessment_queue(
    ledger: object, record: SessionRecord
) -> object | None:
    """Reconstruct C's whole journal; C owns payload/count/receipt validation."""
    root = record.assessment_queue
    if root is None:
        return None
    manifest = root["state_manifest"]
    assert isinstance(manifest, dict)
    binding = manifest["binding"]
    assert isinstance(binding, dict)
    producer, reader = _trusted_evidence_resolver(ledger)
    if binding["producer"] != producer():
        raise ReviewInputError(
            "assessment queue producer does not match authenticated session"
        )
    identity = SessionIdentity(
        record.repository, record.pull_request, repository_id=record.repository_id
    )
    document = reader(identity, manifest, expected_binding=binding)
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != binding["schema_version"]
    ):
        raise ReviewInputError("assessment journal schema is unsupported")
    return document


def _validate_queue_retention(
    before: SessionRecord,
    after: SessionRecord,
    *,
    prior_record: SessionRecord | None = None,
    skipped_failed_ancestors: tuple[SessionRecord, ...] = (),
) -> None:
    from ..historical_assessments import require_hold_successor

    require_hold_successor(before.historical_assessments, after.historical_assessments)
    from ..publication_staging import require_staging_successor

    require_staging_successor(before.publication_staging, after.publication_staging)
    from ..finding_lifecycle_store import require_reference_successor

    require_reference_successor(before.finding_lifecycle, after.finding_lifecycle)
    if (
        before.finding_lifecycle != after.finding_lifecycle
        and after.finding_lifecycle is not None
    ):
        if (
            after.finding_lifecycle["previous_root_sha256"] != before.record_sha256
            or cast(Mapping[str, Any], after.finding_lifecycle)["manifest"]["binding"][
                "generation"
            ]
            != after.generation
        ):
            raise ReviewInputError("finding lifecycle root predecessor conflicts")
        lifecycle_reference = cast(Mapping[str, Any], after.finding_lifecycle)
        binding = lifecycle_reference["manifest"]["binding"]
        from ..finding_lifecycle_store import require_accepted_operation

        require_accepted_operation(
            before,
            lifecycle_reference["operation_id"],
            base_sha=binding["base_sha"],
            head_sha=binding["head_sha"],
            policy_digest=binding["policy_digest"],
            configuration_digest=binding["configuration_digest"],
        )
    if before.api_run_accounting is not None:
        if after.api_run_accounting is None:
            raise ReviewInputError("API accounting cannot be silently discarded")
        from ..api_work import ApiRunAccounting

        previous = ApiRunAccounting.from_document(before.api_run_accounting)
        current = ApiRunAccounting.from_document(after.api_run_accounting)
        if previous.identity != current.identity:
            reference = current.previous_record
            is_pre_write_settled = (
                reference is not None
                and "completion" not in reference
                and previous.action is None
                and previous.analysis_abort is None
                and previous.terminal_transaction is None
                and before.reservation_id is None
                and before.reserved_slot is None
                and before.publication_staging is None
                and (
                    (
                        before.transaction is not None
                        and before.transaction.phase == "publication_failed"
                    )
                    or (
                        before.transaction is None
                        and before.failed_attempts > 0
                        and isinstance(before.failed_attempts_head_sha, str)
                        and re.fullmatch(
                            r"[a-f0-9]{40}", before.failed_attempts_head_sha
                        )
                        is not None
                    )
                    or is_startup_crash_predecessor(before, previous)
                )
                and after.transaction is None
            )
            if is_pre_write_settled:
                expected = before.rollover_pre_write_settled_api_accounting(
                    after.api_run_accounting,
                    prior_record=prior_record,
                    skipped_failed_ancestors=skipped_failed_ancestors,
                )
            else:
                expected = before.rollover_api_accounting(after.api_run_accounting)
            if expected.record_sha256 != after.record_sha256:
                raise ReviewInputError("caller run rollover discarded session state")
        else:
            previous.require_successor(current)
    if before.assessment_queue is not None and after.assessment_queue is None:
        raise ReviewInputError(
            "assessment queue must retain an explicit tombstone, never absence"
        )
    if after.assessment_queue is not None:
        manifest = after.assessment_queue["state_manifest"]
        if len(canonical_bytes(manifest)) > assessment_queue_manifest_capacity(after):
            raise ReviewInputError(
                "assessment queue exceeds future session growth allocation"
            )


def _tail_operation_binding(value: Mapping[str, object]) -> dict[str, object]:
    fields = {
        "operation_id",
        "source_digest",
        "authority_digest",
        "execution_identity",
        "inventory_digest",
        "inventory_generation",
    }
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ReviewInputError("activation operation binding is invalid")
    for name in fields - {"execution_identity", "inventory_generation"}:
        digest = value[name]
        if (
            not isinstance(digest, str)
            or re.fullmatch(SESSION_SHA256_PATTERN, digest) is None
        ):
            raise ReviewInputError("activation operation digest is invalid")
    if (
        not isinstance(value["execution_identity"], str)
        or re.fullmatch(r"[a-f0-9]{32}", value["execution_identity"]) is None
    ):
        raise ReviewInputError("activation execution identity is invalid")
    _require_bounded_int(
        value["inventory_generation"],
        label="inventory_generation",
        minimum=0,
        maximum=MAX_GENERATION,
    )
    return dict(value)


def _tail_attempt_scope(
    identity: SessionIdentity, reservation_id: str, operation: Mapping[str, object]
) -> str:
    _reservation_id(reservation_id, label="reservation_id")
    return hashlib.sha256(
        canonical_bytes(
            {
                "repository": identity.repository,
                "repository_id": identity.repository_id,
                "pull_request": identity.pull_request,
                "reservation_id": reservation_id,
                "operation": _tail_operation_binding(operation),
            }
        )
    ).hexdigest()


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
