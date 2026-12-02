"""A check is one mutable resource per PR head, not one POST per delivery."""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Protocol
from urllib.parse import parse_qs, urlencode, urlsplit

from review_sensei.errors import ReviewInputError, ReviewSenseiError

from .checks import REVIEW_CHECK_EXTERNAL_ID, REVIEW_CHECK_NAME
from .errors import (
    GitHubHTTPPermissionError,
    GitHubHTTPRateLimitError,
    GitHubHTTPTransientError,
)
from .v6_credential_matrix import GitHubEventKind, RepositoryVisibility
from .v6_pagination import NoProgressGuard, StabilityVerifiedPaginator
from .v6_recovery_engine import (
    _AmbiguousWriteOutcomeError,
    _effect_tag,
    confirm_publication_record,
)
from .v6_recovery_ledger import (
    CompletionReceiptRecord,
    OwnerMarkerRecord,
    V6LedgerRecord,
    WriteIntentRecord,
    canonical_sha256,
    format_v6_record_comment,
)
from .v6_transport import DualCredentialGitHubClient, DualCredentialResponse


class CheckWriter(Protocol):
    generation: int
    writer_epoch: int
    slot_key: str | None
    before_write: Callable[[str, str], None]
    check_unresolved: bool
    check_resolution: dict[str, Any] | None


class _Unverified(ReviewInputError):
    pass


@dataclass
class NativeCheck:
    client: DualCredentialGitHubClient
    repository: str
    repository_id: int
    pull_request: int
    head: str
    event: GitHubEventKind
    visibility: RepositoryVisibility
    scopes: Collection[str]
    now: float | None
    app_id: int | None
    bot_login: str | None
    bot_user_id: int | None
    ledger: Callable[[], Sequence[V6LedgerRecord]]
    writer: CheckWriter | None

    @property
    def op(self) -> str:
        return f"v6:{self.repository_id}:{self.pull_request}:{self.head}:check"

    @property
    def path(self) -> str:
        return f"/repos/{self.repository}/check-runs"

    @property
    def identity(self) -> dict[str, str]:
        # Keep the public check name and legacy external_id; the hidden output
        # marker binds a particular installation-owned effect to its PR.
        return {
            "head_sha": self.head,
            "name": REVIEW_CHECK_NAME,
            "external_id": REVIEW_CHECK_EXTERNAL_ID,
        }

    @property
    def digest(self) -> str:
        return canonical_sha256({"resource": self.identity, "operation_id": self.op})

    @property
    def tag(self) -> str:
        return _effect_tag(self.op, self.digest)

    def call(self, endpoint: str, **kwargs: Any) -> DualCredentialResponse:
        return self.client.execute(
            endpoint,
            event=self.event,
            visibility=self.visibility,
            granted_scopes=self.scopes,
            now_epoch=self.now,
            **kwargs,
        )

    def projection(self, row: Mapping[str, Any]) -> dict[str, Any]:
        output = row.get("output")
        return {
            **{key: row.get(key) for key in (*self.identity, "status", "conclusion")},
            "output": {k: output.get(k) for k in ("title", "summary", "text")}
            if isinstance(output, Mapping)
            else {},
        }

    def belongs(self, row: Mapping[str, Any]) -> bool:
        app = row.get("app")
        output = row.get("output")
        return (
            type(row.get("id")) is int
            and row["id"] > 0
            and isinstance(app, Mapping)
            and type(app.get("id")) is int
            and app["id"] == self.app_id
            and all(row.get(k) == v for k, v in self.identity.items())
            and isinstance(output, Mapping)
            and output.get("text") == self.tag
        )

    def scan(self) -> Mapping[str, Any] | None:
        if type(self.app_id) is not int or self.app_id <= 0:
            raise _Unverified("missing expected check App identity")
        base = f"/repos/{self.repository}/commits/{self.head}/check-runs"
        filters = {
            "app_id": str(self.app_id),
            "check_name": REVIEW_CHECK_NAME,
            "filter": "all",
        }
        totals: set[int] = set()

        def page(endpoint: str, **kwargs: Any) -> DualCredentialResponse:
            parts = urlsplit(kwargs["path"])
            query = parse_qs(parts.query)
            if parts.path not in {
                base,
                f"/repositories/{self.repository_id}/commits/{self.head}/check-runs",
            } or any(query.get(k) != [v] for k, v in filters.items()):
                raise _Unverified("check pagination left bound scope")
            response = self.client.execute(endpoint, **kwargs)
            body = response.body
            if (
                response.status != 200
                or not isinstance(body, Mapping)
                or type(body.get("total_count")) is not int
                or body["total_count"] < 0
                or not isinstance(body.get("check_runs"), list)
            ):
                raise _Unverified("incomplete check list")
            totals.add(body["total_count"])
            return replace(response, body=body["check_runs"])

        result = StabilityVerifiedPaginator(self.client).scan_rest(
            endpoint_id="check_runs_and_suites",
            path=base + "?" + urlencode({**filters, "per_page": 100}),
            event=self.event,
            visibility=self.visibility,
            granted_scopes=self.scopes,
            progress_guard=NoProgressGuard(operation_id=self.op),
            phase_name="native_check_readback",
            now_epoch=self.now,
            execute_fn=page,
        )
        if totals != {len(result.records)}:
            raise _Unverified("incomplete or changing check list")
        matches = []
        for record in result.records:
            row = record.payload
            # Never borrow an unscoped legacy check (GitHub check runs belong
            # to a commit, and two PRs may use the very same commit).
            if any(row.get(k) != v for k, v in self.identity.items()):
                continue
            app, output = row.get("app"), row.get("output")
            if not isinstance(app, Mapping) or type(app.get("id")) is not int:
                raise _Unverified("check author missing")
            if app["id"] != self.app_id:
                continue
            tag = output.get("text") if isinstance(output, Mapping) else None
            if self.belongs(row):
                matches.append(row)
            elif (
                not isinstance(tag, str)
                or not tag.startswith("<!-- reviewsensei:v6:effect op=")
                or f"op={self.op} " in tag
            ):
                raise _Unverified("unbound check already exists on this head")
        if len(matches) > 1:
            raise _Unverified("duplicate authenticated check identities")
        return matches[0] if matches else None

    def persist(
        self, endpoint: str, record: WriteIntentRecord | CompletionReceiptRecord
    ) -> int:
        assert self.writer is not None
        path = f"/repos/{self.repository}/issues/{self.pull_request}/comments"
        self.writer.before_write(endpoint, path)
        confirmed = confirm_publication_record(
            self.client,
            post=lambda: self.call(
                endpoint,
                method="POST",
                path=path,
                body={"body": format_v6_record_comment(record)},
                allow_checkpoint_reserve_override=isinstance(
                    record, CompletionReceiptRecord
                ),
            ),
            record=record,
            comment_path=path,
            event=self.event,
            visibility=self.visibility,
            granted_scopes=self.scopes,
            now_epoch=self.now,
            expected_app_id=self.app_id,
            expected_bot_login=self.bot_login,
            expected_bot_user_id=self.bot_user_id,
        )
        return int(confirmed["id"])

    def write(
        self, desired: dict[str, Any], *, rid: int | None
    ) -> Mapping[str, Any] | None:
        assert self.writer is not None
        path = self.path if rid is None else f"{self.path}/{rid}"
        method = "POST" if rid is None else "PATCH"
        body = (
            desired
            if rid is None
            else {k: v for k, v in desired.items() if k != "head_sha"}
        )
        self.writer.before_write("check_run_write", path)
        try:
            response = self.call("check_run_write", method=method, path=path, body=body)
            row = response.body
            if (
                response.status in {200, 201}
                and isinstance(row, Mapping)
                and self.belongs(row)
                and (rid is None or row["id"] == rid)
                and self.projection(row) == desired
            ):
                return row
        except (GitHubHTTPTransientError, OSError):
            pass
        # An uncertain response is not non-submission. Read back, never repost.
        row = self.scan()
        if (
            row
            and (rid is None or row["id"] == rid)
            and self.projection(row) == desired
        ):
            return row
        return None

    def reconcile(
        self, payload: dict[str, Any]
    ) -> tuple[int | None, str | None, tuple[str, ...]]:
        try:
            return self._reconcile(payload)
        except GitHubHTTPPermissionError:
            return None, None, ("check_access_denied",)
        except (GitHubHTTPRateLimitError, GitHubHTTPTransientError):
            return None, None, ("check_temporarily_unavailable",)
        except (ReviewSenseiError, _AmbiguousWriteOutcomeError, OSError):
            return None, None, ("check_write_outcome_unverified",)

    def _reconcile(
        self, payload: dict[str, Any]
    ) -> tuple[int | None, str | None, tuple[str, ...]]:
        desired = {**payload, "output": {**payload["output"], "text": self.tag}}
        records = self.ledger()
        prior = [r for r in records if getattr(r, "operation_id", None) == self.op]
        intents = [r for r in prior if isinstance(r, WriteIntentRecord)]
        receipts = [r for r in prior if isinstance(r, CompletionReceiptRecord)]
        if len(intents) > 1 or len(receipts) > 1 or (prior and not intents):
            raise _Unverified("ambiguous check reservation")
        intent = intents[0] if intents else None
        if intent and (
            intent.effect_kind != "check_run"
            or intent.pr_head_sha != self.head
            or intent.target_location != self.path
            or intent.payload_sha256 != self.digest
        ):
            raise _Unverified("inconsistent check reservation")
        row = self.scan()
        if receipts:
            receipt = receipts[0]
            if (
                not intent
                or not row
                or type(receipt.github_effect_id) is not int
                or receipt.github_effect_id != row["id"]
                or receipt.payload_sha256 != self.digest
                or receipt.writer_epoch != intent.writer_epoch
            ):
                raise _Unverified("native check is not the receipted effect")
        else:
            if self.writer is None:
                return None, None, ("check_writer_unavailable",)
            intent_id = None
            if intent:
                # The current or predecessor may have already POSTed, even if
                # the native row is not yet readable. No second create is safe.
                self.writer.check_unresolved = True
                if (
                    not row
                    or canonical_sha256(self.projection(row)) != intent.target_digest
                    or intent.generation is None
                    or intent.generation >= self.writer.generation
                    or intent.writer_epoch >= self.writer.writer_epoch
                    or not any(
                        isinstance(r, OwnerMarkerRecord)
                        and r.slot_key == self.writer.slot_key
                        and r.generation == intent.generation
                        and r.lease_epoch == intent.writer_epoch
                        and r.pr_head_sha == self.head
                        for r in records
                    )
                ):
                    raise _Unverified("unconfirmed earlier check reservation")
            else:
                if row:
                    raise _Unverified("native check is missing its PR reservation")
                intent = WriteIntentRecord(
                    record_id=f"intent:{self.op}:{self.writer.writer_epoch}",
                    operation_id=self.op,
                    writer_epoch=self.writer.writer_epoch,
                    pr_head_sha=self.head,
                    effect_kind="check_run",
                    payload_sha256=self.digest,
                    target_digest=canonical_sha256(desired),
                    target_location=self.path,
                    generation=self.writer.generation,
                )
                self.writer.check_unresolved = True
                intent_id = self.persist("write_intent_comment", intent)
                row = self.write(desired, rid=None)
                if not row:
                    raise _Unverified("check submission unresolved")
            assert row is not None
            receipt = CompletionReceiptRecord(
                record_id=f"receipt:{self.op}:{intent.writer_epoch}",
                operation_id=self.op,
                writer_epoch=intent.writer_epoch,
                github_effect_id=row["id"],
                payload_sha256=self.digest,
                completed_at=datetime.fromtimestamp(self.now, timezone.utc).isoformat()
                if self.now is not None
                else datetime.now(timezone.utc).isoformat(),
            )
            cid = self.persist("completion_receipt_comment", receipt)
            if intent_id is not None:
                self.writer.check_resolution = {
                    "operation_id": self.op,
                    "intent_comment_id": intent_id,
                    "resolution": "receipt_present",
                    "receipt_comment_id": cid,
                }
            self.writer.check_unresolved = False

        assert row is not None
        if self.projection(row) != desired:
            if self.writer is None:
                return None, None, ("check_writer_unavailable",)
            row = self.write(desired, rid=row["id"])
            if row is None:
                raise _Unverified("check update not confirmed")
        return row["id"], str(desired["conclusion"]), ()
