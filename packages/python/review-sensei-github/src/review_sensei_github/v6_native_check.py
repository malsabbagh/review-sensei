"""A check is one mutable resource per PR head, not one POST per delivery."""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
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
    _check_create_projection,
    _effect_tag,
    confirm_publication_record,
)
from .v6_recovery_ledger import (
    CompletionReceiptRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    V6LedgerRecord,
    WriteIntentRecord,
    canonical_sha256,
    format_v6_record_comment,
)
from .v6_transport import DualCredentialGitHubClient, DualCredentialResponse

if TYPE_CHECKING:
    from .v6_post_delivery import V6ApprovalWriter

_INCOMPLETE_CHECK_STATUSES = frozenset(
    {"queued", "in_progress", "waiting", "requested", "pending"}
)
_VALID_CHECK_CONCLUSIONS = frozenset(
    {
        "success",
        "failure",
        "neutral",
        "cancelled",
        "skipped",
        "timed_out",
        "action_required",
        "stale",
        "startup_failure",
    }
)


class _Unverified(ReviewInputError):
    pass


class _NotSubmitted(Exception):
    """Only an affirmative pre-dispatch failure or definitive GitHub rejection."""

    def __init__(self, diagnostic: str, status: int | None = None):
        self.diagnostic, self.status = diagnostic, status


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
    writer: V6ApprovalWriter | None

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

    def timestamp(self) -> str:
        value = (
            datetime.fromtimestamp(self.now, timezone.utc)
            if self.now is not None
            else datetime.now(timezone.utc)
        )
        return value.strftime("%Y-%m-%dT%H:%M:%SZ")

    def other_pr_marker(self, value: Any) -> bool:
        if not isinstance(value, str):
            return False
        match = re.fullmatch(
            r"<!-- reviewsensei:v6:effect op=(v6:([1-9][0-9]*):([1-9][0-9]*):([0-9a-f]{40}):check) sha256=[0-9a-f]{64} -->",
            value,
        )
        if (
            not match
            or match[2] != str(self.repository_id)
            or match[3] == str(self.pull_request)
            or match[4] != self.head
        ):
            return False
        return value == _effect_tag(
            match[1],
            canonical_sha256({"resource": self.identity, "operation_id": match[1]}),
        )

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
            app, output = row.get("app"), row.get("output")
            if any(row.get(k) != v for k, v in self.identity.items()):
                if (
                    isinstance(app, Mapping)
                    and app.get("id") == self.app_id
                    and isinstance(output, Mapping)
                    and output.get("text") == self.tag
                ):
                    raise _Unverified("bound check does not match its target")
                continue
            if not isinstance(app, Mapping) or type(app.get("id")) is not int:
                raise _Unverified("check author missing")
            if app["id"] != self.app_id:
                continue
            tag = output.get("text") if isinstance(output, Mapping) else None
            if self.belongs(row):
                matches.append(row)
            elif not self.other_pr_marker(tag):
                raise _Unverified("unbound check already exists on this head")
        if len(matches) > 1:
            raise _Unverified("duplicate authenticated check identities")
        return matches[0] if matches else None

    def _scan_strict_collection(
        self,
        *,
        base: str,
        alt_base: str,
        filters: Mapping[str, str],
        key: str,
        phase_name: str,
        validate_item: Callable[[Mapping[str, Any]], bool],
        max_total_count: int | None = None,
        execute_fn: Callable[..., DualCredentialResponse] | None = None,
    ) -> tuple[Mapping[str, Any], ...]:
        totals: set[int] = set()
        caller = self.client.execute if execute_fn is None else execute_fn
        allowed_query_keys = set(filters) | {"page", "per_page"}

        def page(endpoint: str, **kwargs: Any) -> DualCredentialResponse:
            parts = urlsplit(kwargs["path"])
            query = parse_qs(parts.query, keep_blank_values=True)
            if (
                parts.path not in {base, alt_base}
                or set(query) - allowed_query_keys
                or any(len(vals) != 1 for vals in query.values())
                or any(query.get(k) != [v] for k, v in filters.items())
            ):
                raise _Unverified(f"{key} pagination left bound scope")
            response = caller(endpoint, **kwargs)
            body = response.body
            items = body.get(key) if isinstance(body, Mapping) else None
            total = body.get("total_count") if isinstance(body, Mapping) else None
            if (
                response.status != 200
                or not isinstance(body, Mapping)
                or type(total) is not int
                or total < 0
                or (max_total_count is not None and total >= max_total_count)
                or not isinstance(items, list)
                or not all(
                    isinstance(item, Mapping) and validate_item(item) for item in items
                )
            ):
                raise _Unverified(f"incomplete or malformed {key} response")
            totals.add(total)
            return replace(response, body=items)

        result = StabilityVerifiedPaginator(self.client).scan_rest(
            endpoint_id="check_runs_and_suites",
            path=base + "?" + urlencode({**filters, "per_page": 100}),
            event=self.event,
            visibility=self.visibility,
            granted_scopes=self.scopes,
            progress_guard=NoProgressGuard(operation_id=self.op),
            phase_name=phase_name,
            now_epoch=self.now,
            execute_fn=page,
        )
        if totals != {len(result.records)}:
            raise _Unverified(f"incomplete or changing {key} list")
        return tuple(record.payload for record in result.records)

    def scan_all_via_suites(
        self,
        *,
        execute_fn: Callable[..., DualCredentialResponse] | None = None,
    ) -> tuple[Mapping[str, Any], ...]:
        """Scan all check runs for this App on ``self.head`` via check suites.

        Avoids the 1,000-suite ceiling on ``/commits/{ref}/check-runs`` and
        fails closed on any malformed payload, changing ``total_count``,
        or suite count reaching the 1,000-suite bound.
        """
        if type(self.app_id) is not int or self.app_id <= 0:
            raise _Unverified("missing expected check App identity")
        app_id = self.app_id

        def _valid_suite(item: Mapping[str, Any]) -> bool:
            app = item.get("app")
            return (
                type(item.get("id")) is int
                and item["id"] > 0
                and isinstance(app, Mapping)
                and type(app.get("id")) is int
                and app["id"] == app_id
                and item.get("head_sha") == self.head
            )

        def _valid_run(item: Mapping[str, Any], *, suite_id: int) -> bool:
            app = item.get("app")
            check_suite = item.get("check_suite")
            output = item.get("output")
            name = item.get("name")
            status = item.get("status")
            conclusion = item.get("conclusion")
            external_id = item.get("external_id")
            output_ok = (
                "output" in item
                and isinstance(output, Mapping)
                and all(
                    k in output and (output[k] is None or isinstance(output[k], str))
                    for k in ("title", "summary", "text")
                )
            )
            status_ok = (
                status == "completed"
                and isinstance(conclusion, str)
                and conclusion in _VALID_CHECK_CONCLUSIONS
            ) or (status in _INCOMPLETE_CHECK_STATUSES and conclusion is None)
            return (
                type(item.get("id")) is int
                and item["id"] > 0
                and isinstance(name, str)
                and bool(name.strip())
                and status_ok
                and "conclusion" in item
                and "external_id" in item
                and (external_id is None or isinstance(external_id, str))
                and isinstance(app, Mapping)
                and type(app.get("id")) is int
                and app["id"] == app_id
                and item.get("head_sha") == self.head
                and isinstance(check_suite, Mapping)
                and type(check_suite.get("id")) is int
                and check_suite["id"] == suite_id
                and output_ok
            )

        def _run_fingerprint(run: Mapping[str, Any]) -> dict[str, Any]:
            return {
                "app_id": int(run["app"]["id"]),
                "head_sha": run["head_sha"],
                "check_suite_id": int(run["check_suite"]["id"]),
                "projection": _check_create_projection(run),
            }

        def _read_all_runs(
            target_suites: tuple[Mapping[str, Any], ...], *, phase_suffix: str
        ) -> dict[int, Mapping[str, Any]]:
            by_id: dict[int, Mapping[str, Any]] = {}
            for suite in target_suites:
                suite_id = int(suite["id"])

                def _valid_suite_run(
                    item: Mapping[str, Any], _sid: int = suite_id
                ) -> bool:
                    return _valid_run(item, suite_id=_sid)

                suite_runs = self._scan_strict_collection(
                    base=f"/repos/{self.repository}/check-suites/{suite_id}/check-runs",
                    alt_base=(
                        f"/repositories/{self.repository_id}"
                        f"/check-suites/{suite_id}/check-runs"
                    ),
                    filters={"filter": "all"},
                    key="check_runs",
                    phase_name=f"native_check_suite_runs:{suite_id}{phase_suffix}",
                    validate_item=_valid_suite_run,
                    execute_fn=execute_fn,
                )
                for run in suite_runs:
                    run_id = int(run["id"])
                    existing = by_id.get(run_id)
                    if existing is not None and _run_fingerprint(
                        existing
                    ) != _run_fingerprint(run):
                        raise _Unverified("conflicting check run across suites")
                    by_id[run_id] = run
            return by_id

        suites = self._scan_strict_collection(
            base=f"/repos/{self.repository}/commits/{self.head}/check-suites",
            alt_base=f"/repositories/{self.repository_id}/commits/{self.head}/check-suites",
            filters={"app_id": str(app_id)},
            key="check_suites",
            phase_name="native_check_suites_readback",
            validate_item=_valid_suite,
            max_total_count=1000,
            execute_fn=execute_fn,
        )
        opening_runs = _read_all_runs(suites, phase_suffix="")
        closing_suites = self._scan_strict_collection(
            base=f"/repos/{self.repository}/commits/{self.head}/check-suites",
            alt_base=f"/repositories/{self.repository_id}/commits/{self.head}/check-suites",
            filters={"app_id": str(app_id)},
            key="check_suites",
            phase_name="native_check_suites_readback_close",
            validate_item=_valid_suite,
            max_total_count=1000,
            execute_fn=execute_fn,
        )
        if {int(s["id"]) for s in closing_suites} != {int(s["id"]) for s in suites}:
            raise _Unverified("check suites changed during readback")
        closing_runs = _read_all_runs(closing_suites, phase_suffix=":close")
        if {rid: _run_fingerprint(r) for rid, r in closing_runs.items()} != {
            rid: _run_fingerprint(r) for rid, r in opening_runs.items()
        }:
            raise _Unverified("check runs changed during readback")
        return tuple(opening_runs.values())

    def persist(
        self,
        endpoint: str,
        record: WriteIntentRecord | CompletionReceiptRecord | NonSubmissionProofRecord,
    ) -> int:
        assert self.writer is not None
        path = f"/repos/{self.repository}/issues/{self.pull_request}/comments"
        (self.writer.check_before_write or self.writer.before_write)(endpoint, path)
        confirmed = confirm_publication_record(
            self.client,
            post=lambda: self.call(
                endpoint,
                method="POST",
                path=path,
                body={"body": format_v6_record_comment(record)},
                allow_checkpoint_reserve_override=isinstance(
                    record, (CompletionReceiptRecord, NonSubmissionProofRecord)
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
        try:
            (self.writer.check_before_write or self.writer.before_write)(
                "check_run_write", path
            )
        except (ReviewSenseiError, OSError) as exc:
            raise _NotSubmitted("check_pre_dispatch_aborted") from exc
        try:
            response = self.call("check_run_write", method=method, path=path, body=body)
            if response.status in {400, 401, 403, 404, 409, 410, 413, 422}:
                reason = (
                    "check_access_denied"
                    if response.status in {401, 403}
                    else f"definitive_github_rejection_{response.status}"
                )
                raise _NotSubmitted(reason, response.status)
            row = response.body
            if (
                response.status in {200, 201}
                and isinstance(row, Mapping)
                and self.belongs(row)
                and (rid is None or row["id"] == rid)
                and _check_create_projection(row) == desired
            ):
                return row
        except GitHubHTTPPermissionError as exc:
            if exc.http_status in {401, 403}:
                raise _NotSubmitted("check_access_denied", exc.http_status) from exc
            raise
        except GitHubHTTPRateLimitError:
            raise  # use the existing GitHub-governed throttle/wake path
        except (GitHubHTTPTransientError, OSError):
            pass
        # An uncertain response is not non-submission. Read back, never repost.
        row = self.scan()
        if (
            row
            and (rid is None or row["id"] == rid)
            and _check_create_projection(row) == desired
        ):
            return row
        return None

    def reconcile(
        self, payload: dict[str, Any]
    ) -> tuple[int | None, str | None, tuple[str, ...]]:
        try:
            return self._reconcile(payload)
        except _NotSubmitted as exc:
            return None, None, (exc.diagnostic,)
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
        if (
            len(receipts) > 1
            or (prior and not intents)
            or any(
                i.effect_kind != "check_run"
                or i.pr_head_sha != self.head
                or i.target_location != self.path
                or i.payload_sha256 != self.digest
                for i in intents
            )
        ):
            raise _Unverified("inconsistent check reservations")
        # Only an authenticated, exact-generation affirmative proof retires an
        # intent. Missing rows, elapsed time and repeated delivery are not proof.
        proofs = [r for r in prior if isinstance(r, NonSubmissionProofRecord)]
        retired: set[int] = set()
        for proof in proofs:
            matches = [i for i in intents if i.generation == proof.generation]
            if (
                self.writer is None
                or self.writer.slot_key != proof.slot_key
                or proof.pr_head_sha != self.head
                or proof.payload_sha256 != self.digest
                or len(matches) != 1
                or proof.generation in retired
            ):
                raise _Unverified("inconsistent check non-submission evidence")
            retired.add(proof.generation)
        active = [i for i in intents if i.generation not in retired]
        if len(active) > 1 or (
            not active
            and retired
            and (self.writer is None or self.writer.generation <= max(retired))
        ):
            raise _Unverified("ambiguous or already attempted check reservation")
        intent = active[0] if active else None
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
                    or canonical_sha256(_check_create_projection(row))
                    != intent.target_digest
                    or intent.generation is None
                    or intent.generation >= self.writer.generation
                    or intent.writer_epoch >= self.writer.writer_epoch
                    or len(
                        [
                            r
                            for r in records
                            if isinstance(r, OwnerMarkerRecord)
                            and r.slot_key == self.writer.slot_key
                            and r.generation == intent.generation
                            and r.lease_epoch == intent.writer_epoch
                            and r.pr_head_sha == self.head
                        ]
                    )
                    != 1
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
                try:
                    row = self.write(desired, rid=None)
                except _NotSubmitted as exc:
                    if self.writer.slot_key is not None:
                        proof = NonSubmissionProofRecord(
                            record_id=f"non-submission:{self.op}:{self.writer.generation}:{self.writer.writer_epoch}",
                            slot_key=self.writer.slot_key,
                            generation=self.writer.generation,
                            operation_id=self.op,
                            pr_head_sha=self.head,
                            payload_sha256=self.digest,
                            proof_kind="pre_dispatch_terminal_abort"
                            if exc.status is None
                            else "definitive_github_rejection",
                            http_status=exc.status,
                            diagnostic=exc.diagnostic,
                            recorded_at=self.timestamp(),
                        )
                        proof_id = self.persist("write_intent_comment", proof)
                        self.writer.check_resolution = {
                            "operation_id": self.op,
                            "intent_comment_id": intent_id,
                            "resolution": "proved_not_submitted",
                            "proof_comment_id": proof_id,
                        }
                        self.writer.check_unresolved = False
                    raise
                if not row:
                    raise _Unverified("check submission unresolved")
            assert row is not None
            receipt = CompletionReceiptRecord(
                record_id=f"receipt:{self.op}:{intent.writer_epoch}",
                operation_id=self.op,
                writer_epoch=intent.writer_epoch,
                github_effect_id=row["id"],
                payload_sha256=self.digest,
                completed_at=self.timestamp(),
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
        if _check_create_projection(row) != desired:
            if self.writer is None:
                return None, None, ("check_writer_unavailable",)
            row = self.write(desired, rid=row["id"])
            if row is None:
                raise _Unverified("check update not confirmed")
        return row["id"], str(desired["conclusion"]), ()
