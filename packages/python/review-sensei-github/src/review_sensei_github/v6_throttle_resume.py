"""Verify the PR records authorizing a single delayed review continuation."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Literal

from review_sensei.errors import ReviewInputError

from .v6_recovery_ledger import (
    RECORD_MARKER_PREFIX,
    THROTTLE_MARKER_PREFIX,
    AdvisoryProgressHint,
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    GitHubThrottleCheckpoint,
    OwnerMarkerRecord,
    ResultPartRecord,
    V6LedgerRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    iter_v6_ledger_lines,
    record_to_dict,
    verify_app_authored_record,
)

# One primary quota window. Longer delays retain the maintainer recovery path.
MAX_WORKFLOW_RESUME_WAIT_SECONDS = 3600

_PRIOR_BATCH_RECORDS = (
    BatchPlanRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchDispatchRecord,
    BatchAttemptRecord,
    BatchOutputRecord,
    WriteIntentRecord,
    CompletionReceiptRecord,
)


def within_workflow_window(checkpoint: GitHubThrottleCheckpoint) -> bool:
    """Bound the required wait. An eligible checkpoint can also be recovered later."""
    return (
        checkpoint.eligible_at - checkpoint.paused_at
        <= MAX_WORKFLOW_RESUME_WAIT_SECONDS
    )


def workflow_wait_seconds(
    checkpoint: GitHubThrottleCheckpoint, now: float
) -> float | None:
    if not within_workflow_window(checkpoint):
        return None
    delay = max(0.0, checkpoint.eligible_at - now)
    return delay if delay <= MAX_WORKFLOW_RESUME_WAIT_SECONDS else None


@dataclass(frozen=True)
class ThrottleRerunTarget:
    """Operator guidance only; does not grant a new writer or model call."""

    run_url: str
    eligible_at_utc: str

    @property
    def notice(self) -> str:
        return (
            f"Earliest retry for the [original Actions run]({self.run_url}): "
            f"`{self.eligible_at_utc}` (UTC). This wait exceeds the retained review "
            "deadline; rerunning cannot finish unfinished inference."
        )

    def guidance(self) -> str:
        return (
            f"{self.notice} If a complete result was already saved and only "
            "GitHub delivery or reconciliation remains, use **Re-run job** on "
            "the ReviewSensei v6 job in that run, at or after the time above "
            "and once the run has finished. Do not start a new workflow run to "
            "replay this checkpoint."
        )


def throttle_rerun_target(
    checkpoint: GitHubThrottleCheckpoint, *, repository: str
) -> ThrottleRerunTarget | None:
    """Describe an authenticated out-of-window checkpoint for the bound GitHub.com repo."""
    if (
        checkpoint.claimed
        or within_workflow_window(checkpoint)
        or re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repository) is None
        or {".", ".."}.intersection(repository.split("/"))
    ):
        return None
    try:
        utc = datetime.fromtimestamp(checkpoint.eligible_at, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return ThrottleRerunTarget(
        run_url=f"https://github.com/{repository}/actions/runs/{checkpoint.run_id}",
        eligible_at_utc=utc.isoformat(timespec="seconds").replace("+00:00", "Z"),
    )


@dataclass
class ThrottleLedger:
    operation_id: str
    head_sha: str
    expected_app_id: int
    include_prior_batches: bool
    evidence: dict[int, list[tuple[str, str]]] = field(default_factory=dict)
    same_head_plans: dict[str, int] = field(default_factory=dict)
    owners: list[OwnerMarkerRecord] = field(default_factory=list)
    checkpoint: GitHubThrottleCheckpoint | None = None
    claimed: GitHubThrottleCheckpoint | None = None
    # Exact submitted marker and, for a PATCH, the required physical comment ID.
    pending_writes: set[tuple[str, int | None]] = field(default_factory=set)

    expected_bot_login: str | None = None
    expected_bot_user_id: int | None = None

    @property
    def writes_verified(self) -> bool:
        return not self.pending_writes

    @classmethod
    def from_comments(
        cls,
        operation_id: str,
        head_sha: str,
        app_id: int,
        comments: Iterable[Mapping[str, Any]],
        *,
        include_prior_batches: bool,
        expected_bot_login: str | None = None,
        expected_bot_user_id: int | None = None,
    ) -> ThrottleLedger:
        ledger = cls(
            operation_id,
            head_sha,
            app_id,
            include_prior_batches,
            expected_bot_login=expected_bot_login,
            expected_bot_user_id=expected_bot_user_id,
        )
        for comment in comments:
            ledger.observe(comment)
        return ledger

    def observe(self, comment: Mapping[str, Any]) -> tuple[V6LedgerRecord, ...]:
        """Return authenticated records to this scan and retain only their digests."""
        body, cid = comment.get("body"), comment.get("id")
        if (
            type(cid) is not int
            or cid <= 0
            or not isinstance(body, str)
            or (
                "<!-- reviewsensei:v6:record" not in body
                and THROTTLE_MARKER_PREFIX not in body
            )
            or not verify_app_authored_record(
                comment,
                expected_app_id=self.expected_app_id,
                expected_bot_login=self.expected_bot_login,
                expected_bot_user_id=self.expected_bot_user_id,
            )
        ):
            return ()
        digests: list[tuple[str, str]] = []
        records = extract_v6_record_markers(body, strict=True)
        for record in records:
            if isinstance(record, OwnerMarkerRecord):
                self.owners.append(record)
            if isinstance(record, GitHubThrottleCheckpoint):
                if (
                    record.pr_head_sha != self.head_sha
                    or record.operation_id != self.operation_id
                ):
                    continue
                previous = self.claimed if record.claimed else self.checkpoint
                if previous is not None and previous != record:
                    raise ReviewInputError(
                        "conflicting GitHub throttle checkpoints",
                        diagnostic="v6_throttle_checkpoint_conflict",
                    )
                if record.claimed:
                    self.claimed = record
                else:
                    self.checkpoint = record
            elif not isinstance(record, AdvisoryProgressHint):
                op = record.operation_id
                if op != self.operation_id and not op.startswith(
                    self.operation_id + ":"
                ):
                    if not self.include_prior_batches or not (
                        isinstance(record, _PRIOR_BATCH_RECORDS)
                        or (
                            isinstance(record, ResultPartRecord)
                            and record.pr_head_sha == self.head_sha
                            and record.record_id.startswith(f"batch-part:{op}:")
                        )
                    ):
                        continue
                    if (
                        isinstance(record, (BatchPlanRecord, BatchPlanManifestRecord))
                        and record.pr_head_sha == self.head_sha
                    ):
                        self.same_head_plans[op] = min(
                            cid, self.same_head_plans.get(op, cid)
                        )
                digests.append((op, canonical_sha256(record_to_dict(record))))
        if digests:
            self.evidence[cid] = digests
        return records

    def begin_write(
        self, body: str, *, comment_id: int | None
    ) -> set[tuple[str, int | None]]:
        submitted = {
            (line, comment_id)
            for line in iter_v6_ledger_lines(body)
            if line.startswith((RECORD_MARKER_PREFIX, THROTTLE_MARKER_PREFIX))
        }
        self.pending_writes.update(submitted)
        return submitted

    def confirm_writes(
        self, comment: Any, *, submitted: set[tuple[str, int | None]] | None = None
    ) -> None:
        """Confirm exact markers from an authenticated response or completed PR scan."""
        if not self.pending_writes or not isinstance(comment, Mapping):
            return
        body, cid = comment.get("body"), comment.get("id")
        if not isinstance(body, str) or type(cid) is not int or cid <= 0:
            return
        lines = set(iter_v6_ledger_lines(body))
        candidates = self.pending_writes if submitted is None else submitted
        present = {
            key for key in candidates if key[0] in lines and key[1] in (None, cid)
        }
        if not present:
            return
        records = self.observe(comment)
        if not records:
            return
        record_ids = [r.record_id for r in records if hasattr(r, "record_id")]
        if len(record_ids) == len(set(record_ids)):
            self.pending_writes.difference_update(present)

    def digest_through(self, comment_id: int) -> str:
        # A same-head review can rely on paid batches from another operation.
        # Select their plans and associated records regardless of scan order.
        prefix = []
        operations = {
            op for op, cid in self.same_head_plans.items() if cid <= comment_id
        }
        operations.add(self.operation_id)
        for cid, records in self.evidence.items():
            if cid <= comment_id:
                hashes = [
                    sha
                    for op, sha in records
                    if op in operations or op.startswith(self.operation_id + ":")
                ]
                if hashes:
                    prefix.append((cid, canonical_sha256(hashes)))
        return canonical_sha256(sorted(prefix))

    def verify(self, expected: GitHubThrottleCheckpoint) -> None:
        if self.checkpoint != expected or (
            self.claimed is not None and self.claimed != replace(expected, claimed=True)
        ):
            raise ReviewInputError(
                "GitHub throttle checkpoint missing or changed",
                diagnostic="v6_throttle_checkpoint_unverified",
            )
        if self.digest_through(expected.through_comment_id) != expected.evidence_sha256:
            raise ReviewInputError(
                "checkpointed PR evidence missing or changed",
                diagnostic="v6_throttle_progress_unverified",
            )
        if not any(
            owner.generation == expected.generation
            and owner.operation_id == expected.operation_id
            and owner.pr_head_sha == expected.pr_head_sha
            and owner.run_id == str(expected.run_id)
            and owner.run_attempt == expected.run_attempt
            for owner in self.owners
        ):
            raise ReviewInputError(
                "checkpoint owner missing", diagnostic="v6_throttle_progress_unverified"
            )

    def route(
        self,
        expected: GitHubThrottleCheckpoint | None,
        *,
        generation: int,
        run_id: int,
        run_attempt: int,
        now: float,
    ) -> Literal["review", "pending", "claimed", "resume"]:
        ticket = self.checkpoint
        if ticket is None:
            if expected is None and self.claimed is None:
                return "review"
            raise ReviewInputError(
                "missing GitHub throttle checkpoint",
                diagnostic="v6_throttle_checkpoint_unverified",
            )
        self.verify(expected or ticket)
        manual_rerun = (
            expected is None
            and run_id == ticket.run_id
            and run_attempt > ticket.run_attempt
            and now >= ticket.eligible_at
        )
        if self.claimed is not None:
            # A later Actions attempt uses normal admission and reconciliation.
            # It never takes or renews the previous attempt's checkpoint claim.
            return "review" if manual_rerun else "claimed"
        if generation != ticket.generation:
            if manual_rerun:
                return "review"
            raise ReviewInputError(
                "another writer superseded the throttle checkpoint",
                diagnostic="v6_throttle_checkpoint_superseded",
            )
        if not within_workflow_window(ticket):
            return "review" if manual_rerun else "pending"
        return "pending" if expected is None or now < ticket.eligible_at else "resume"
