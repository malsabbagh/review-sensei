"""Phase 4 runner, coordinator, takeover, and PR-only recovery tests for v6."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from collections.abc import Callable, Mapping
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import review_sensei_github
from review_sensei_github.cli import main as github_main
from review_sensei_github.errors import (
    GitHubHTTPTransientError,
    GitHubResponseTooLargeError,
)
from review_sensei_github.v6_coordinator_client import (
    ALLOWED_V6_CAPABILITIES,
    ALLOWED_V6_PERMISSION_NAMES,
    V6CoordinatorClient,
    V6CoordinatorError,
    build_v6_slot_key,
    canonicalize_github_host,
)
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_fresh_analysis import (
    V6_FINDING_CLASSIFICATION,
    _format_compare_file_diff,
    run_v6_fresh_pr_analysis,
)
from review_sensei_github.v6_pilot_runner import (
    _MAX_GITHUB_BODY_BYTES,
    UrllibGitHubTransport,
    V6PilotRunConfig,
    V6PilotRunner,
    _build_initial_result_loader,
    default_v6_operation_id,
    run_v6_pilot_cli,
)
from review_sensei_github.v6_post_delivery import _completed_review_id
from review_sensei_github.v6_recovery_engine import (
    RecoveryCompleted,
    RecoveryRequest,
    StaleWriterOwnershipError,
    V6RecoveryEngine,
    _split_batch_plan_into_parts,
)
from review_sensei_github.v6_recovery_ledger import (
    HOLD_SCHEMA,
    INTENT_SCHEMA,
    MAX_MARKER_ENCODED_BYTES,
    NON_SUBMISSION_SCHEMA,
    OWNER_SCHEMA,
    RECEIPT_SCHEMA,
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    MaintainerStateRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    V6LedgerIntegrityError,
    WriteIntentRecord,
    WriterOwnershipProof,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    parse_v6_record_marker,
    reconcile_immutable_records,
    record_to_dict,
    redact_secrets,
    validate_owner_lineage,
    verify_app_authored_record,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient
from review_sensei_github.v6_workflow_event import WorkflowOperation

from tests.support.v6_fixture_identity import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    INSTALLATION_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
)

HEAD_A = "a" * 40
HEAD_B = "b" * 40
WORKFLOW_SHA = "c" * 40
MAC_HEX = "d" * 64


def _app_meta(*, app_id: int = APP_ID) -> dict[str, Any]:
    return {
        "performed_via_github_app": {"id": app_id, "slug": "reviewsensei"},
        "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
    }


def _human_meta() -> dict[str, Any]:
    return {
        "performed_via_github_app": None,
        "user": {"id": 55, "login": "contributor", "type": "User"},
    }


def _effect_tag(operation_id: str, payload_sha256: str) -> str:
    return f"<!-- reviewsensei:v6:effect op={operation_id} sha256={payload_sha256} -->"


def _make_unresolved(
    *,
    operation_id: str = "op-1",
    head_sha: str = HEAD_A,
    findings: tuple[dict[str, Any], ...] = (
        {"path": "src/app.py", "line": 10, "body": "Check bounds"},
    ),
) -> UnresolvedResultRecord:
    return UnresolvedResultRecord(
        record_id=f"unresolved:{operation_id}",
        operation_id=operation_id,
        pr_head_sha=head_sha,
        payload_sha256=canonical_sha256(findings),
        findings_payload=findings,
        required_evidence_digests=("ev-diff-1",),
    )


def _make_owner_record(
    *,
    slot_key: str,
    generation: int = 1,
    lease_epoch: int = 1,
    reservation_id: str | None = None,
    operation_id: str = "op-1",
    run_id: str = "5001",
    run_attempt: int = 1,
    pr_head_sha: str = HEAD_A,
    mac: str = MAC_HEX,
) -> OwnerMarkerRecord:
    return OwnerMarkerRecord(
        record_id=f"owner:{operation_id}:{generation}:{lease_epoch}",
        slot_key=slot_key,
        generation=generation,
        lease_epoch=lease_epoch,
        reservation_id=reservation_id or f"res-{generation}-{lease_epoch}",
        operation_id=operation_id,
        run_id=run_id,
        run_attempt=run_attempt,
        pr_head_sha=pr_head_sha,
        workflow_sha=WORKFLOW_SHA,
        acquired_at="2026-11-27T00:00:00Z",
        expires_at="2026-11-27T01:00:00Z",
        coordinator_attestation_mac=mac,
    )


class _ScriptedTransport:
    def __init__(
        self,
        handler: Callable[[dict[str, Any]], tuple[int, Mapping[str, str], Any]],
    ) -> None:
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, Mapping[str, str], Any]:
        call = {
            "method": method,
            "path": path,
            "headers": dict(headers or {}),
            "body": body,
            "timeout_seconds": timeout_seconds,
        }
        self.calls.append(call)
        return self._handler(call)


class _FakeUrllibResponse:
    def __init__(
        self,
        status: int,
        body: Mapping[str, Any],
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")
        self.headers = dict(headers or {})

    def read(self, n: int = -1) -> bytes:
        return self._raw if n < 0 else self._raw[:n]

    def __enter__(self) -> _FakeUrllibResponse:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


class _SimulatedCoordinatorStore:
    """In-memory two-gate v6 coordinator state machine enforcing Worker-independent checks."""

    def __init__(
        self,
        *,
        clock: Callable[[], float],
        pr: _SimulatedPRSurface | None = None,
    ) -> None:
        self.clock = clock
        self.pr = pr
        self.slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        self.state = "IDLE"
        self.generation = 0
        self.lease_epoch = 0
        self.reservation_id: str | None = None
        self.owner_run_id: str | None = None
        self.owner_run_attempt: int | None = None
        self.owner_head_sha: str | None = None
        self.owner_comment_id: int | None = None
        self.acquired_at_ms: int | None = None
        self.token_expires_at_ms: int | None = None
        self.token_cleared = False
        self.last_reason_code: str | None = None
        self.active_token: str | None = None
        self.rollback_blocked = False
        self.analysis_run_by_head: dict[str, str] = {}
        self.workflow_sha = WORKFLOW_SHA
        self.live_head_sha = HEAD_A
        self.predecessor_terminal = True
        self.drain_revocation_outcome = "204"
        self.worker_pr_writes = 0
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _verify_pr_reconciliation_evidence(
        self,
        *,
        pr: _SimulatedPRSurface,
        outcome: str,
        evidence: Mapping[str, Any],
    ) -> str | None:
        """Worker-side O(1) + bounded verification of PR evidence (zero writes)."""

        old_gen = evidence.get("old_generation")
        if type(old_gen) is not int or old_gen != self.generation or old_gen < 1:
            return "v6_lease_reconciliation_evidence_invalid"

        comments_by_id = {c["id"]: c for c in pr.comments}
        old_owner_cid = evidence.get("old_owner_comment_id")
        if old_owner_cid is not None:
            owner_c = comments_by_id.get(old_owner_cid)
            if owner_c is None or not verify_app_authored_record(
                owner_c, expected_app_id=APP_ID
            ):
                return "v6_lease_slot_continuity_unproved"
            owners = [
                r
                for r in extract_v6_record_markers(owner_c["body"], strict=True)
                if isinstance(r, OwnerMarkerRecord)
                and r.slot_key == self.slot_key
                and r.generation == old_gen
            ]
            if not owners:
                return "v6_lease_slot_continuity_unproved"

        # Collect 100% of App-authored intents for old_generation from PR comments.
        pr_intents_for_gen: dict[int, WriteIntentRecord] = {}
        for c in pr.comments:
            if not verify_app_authored_record(c, expected_app_id=APP_ID):
                continue
            for r in extract_v6_record_markers(c["body"], strict=False):
                if isinstance(r, WriteIntentRecord):
                    belongs = (
                        r.generation == old_gen
                        if r.generation is not None
                        else r.writer_epoch == self.lease_epoch
                    )
                    if belongs:
                        pr_intents_for_gen[c["id"]] = r

        raw_resolutions = evidence.get("intent_resolutions")
        if not isinstance(raw_resolutions, list):
            return "v6_lease_reconciliation_evidence_invalid"
        res_by_intent_cid: dict[int, dict[str, Any]] = {}
        for item in raw_resolutions:
            if not isinstance(item, Mapping):
                return "v6_lease_reconciliation_evidence_invalid"
            icid = item.get("intent_comment_id")
            if type(icid) is not int or icid not in pr_intents_for_gen:
                return "v6_lease_reconciliation_evidence_invalid"
            if icid in res_by_intent_cid:
                return "v6_lease_reconciliation_evidence_invalid"
            res_by_intent_cid[icid] = dict(item)

        if set(res_by_intent_cid.keys()) != set(pr_intents_for_gen.keys()):
            return "v6_lease_reconciliation_evidence_invalid"

        for icid, intent in pr_intents_for_gen.items():
            item = res_by_intent_cid[icid]
            if item.get("operation_id") != intent.operation_id:
                return "v6_lease_reconciliation_evidence_invalid"
            res_kind = item.get("resolution")
            if res_kind == "receipt_present":
                rcid = item.get("receipt_comment_id")
                rc = comments_by_id.get(rcid) if type(rcid) is int else None
                if rc is None or not verify_app_authored_record(
                    rc, expected_app_id=APP_ID
                ):
                    return "v6_lease_reconciliation_evidence_invalid"
                matched = [
                    r
                    for r in extract_v6_record_markers(rc["body"], strict=True)
                    if isinstance(r, CompletionReceiptRecord)
                    and r.operation_id == intent.operation_id
                    and r.payload_sha256 == intent.payload_sha256
                ]
                if not matched:
                    return "v6_lease_reconciliation_evidence_invalid"
            elif res_kind == "adopted_effect":
                eff_kind = item.get("native_effect_kind")
                eff_id = item.get("native_effect_id")
                found_native = False
                if eff_kind == "pull_request_review":
                    found_native = any(
                        r["id"] == eff_id
                        and (
                            r.get("commit_id") is None
                            or r.get("commit_id") == intent.pr_head_sha
                        )
                        # The provider requires a nonempty state before Gate 2 rejects drafts.
                        and isinstance(r.get("state"), str)
                        and r["state"] not in ("", "PENDING")
                        # The Worker resolves its own bot via App metadata.
                        and isinstance(r.get("user"), Mapping)
                        and r["user"].get("type") == "Bot"
                        and verify_app_authored_record(
                            r,
                            expected_app_id=APP_ID
                            if r.get("performed_via_github_app") is not None
                            else None,
                            expected_bot_login=BOT_LOGIN,
                            expected_bot_user_id=BOT_USER_ID,
                        )
                        and _effect_tag(intent.operation_id, intent.payload_sha256)
                        in r["body"]
                        for r in pr.reviews
                    )
                elif eff_kind == "check_run":
                    found_native = any(
                        cr["id"] == eff_id
                        and cr.get("head_sha") == intent.pr_head_sha
                        and _effect_tag(intent.operation_id, intent.payload_sha256)
                        in cr.get("output", {}).get("text", "")
                        for cr in pr.check_runs
                    )
                elif eff_kind == "issue_comment":
                    found_native = any(
                        c["id"] == eff_id
                        and verify_app_authored_record(c, expected_app_id=APP_ID)
                        and _effect_tag(intent.operation_id, intent.payload_sha256)
                        in c["body"]
                        for c in pr.comments
                    )
                elif eff_kind == "pull_request_review_comment":
                    found_native = any(
                        rc["id"] == eff_id
                        and isinstance(rc.get("user"), Mapping)
                        and rc["user"].get("type") == "Bot"
                        and verify_app_authored_record(
                            rc,
                            expected_app_id=APP_ID
                            if rc.get("performed_via_github_app") is not None
                            else None,
                            expected_bot_login=BOT_LOGIN,
                            expected_bot_user_id=BOT_USER_ID,
                        )
                        and _effect_tag(intent.operation_id, intent.payload_sha256)
                        in rc["body"]
                        for rc in pr.review_comments
                    )
                if not found_native:
                    return "v6_lease_reconciliation_evidence_invalid"
            elif res_kind == "proved_not_submitted":
                if item.get("stale_head_zero_effect") is True:
                    if (
                        "proof_comment_id" in item
                        or not self.token_cleared
                        or pr is None
                        or self.live_head_sha == intent.pr_head_sha
                    ):
                        return "v6_lease_reconciliation_evidence_invalid"
                    tag = _effect_tag(intent.operation_id, intent.payload_sha256)
                    if intent.effect_kind in {
                        "pull_request_review",
                        "pr_review_publish",
                        "companion_prose_review_publish",
                        "pr_approval_publish",
                    }:
                        if any(
                            verify_app_authored_record(rv, expected_app_id=APP_ID)
                            and rv.get("state") != "PENDING"
                            and tag in (rv.get("body") or "")
                            for rv in pr.reviews
                        ):
                            return "v6_lease_reconciliation_evidence_invalid"
                    elif intent.effect_kind in {
                        "pr_issue_comment",
                        "issue_comment",
                        "issue_comment_write",
                        "command_reply",
                        "issue_reply",
                        "session_comment",
                    }:
                        if any(
                            verify_app_authored_record(ic, expected_app_id=APP_ID)
                            and tag
                            in "\n".join(
                                line
                                for line in (ic.get("body") or "").splitlines()
                                if not line.lstrip().startswith(
                                    "<!-- reviewsensei:v6:record "
                                )
                            )
                            for ic in pr.comments
                        ):
                            return "v6_lease_reconciliation_evidence_invalid"
                    elif intent.effect_kind in {
                        "pull_request_review_comment",
                        "pr_inline_reply",
                        "inline_reply",
                        "pr_review_comment",
                    }:
                        if any(
                            verify_app_authored_record(rc, expected_app_id=APP_ID)
                            and tag in (rc.get("body") or "")
                            for rc in pr.review_comments
                        ):
                            return "v6_lease_reconciliation_evidence_invalid"
                    elif intent.effect_kind in {
                        "check_run",
                        "pr_check_run",
                        "check_run_write",
                        "check_publish",
                    }:
                        if any(
                            cr.get("head_sha") == intent.pr_head_sha
                            and tag in (cr.get("output", {}).get("summary") or "")
                            for cr in pr.check_runs
                        ):
                            return "v6_lease_reconciliation_evidence_invalid"
                    else:
                        return "v6_lease_reconciliation_evidence_invalid"
                else:
                    pcid = item.get("proof_comment_id")
                    pc = comments_by_id.get(pcid) if type(pcid) is int else None
                    if pc is None or not verify_app_authored_record(
                        pc, expected_app_id=APP_ID
                    ):
                        return "v6_lease_reconciliation_evidence_invalid"
                    matched_proofs = [
                        r
                        for r in extract_v6_record_markers(pc["body"], strict=True)
                        if isinstance(r, NonSubmissionProofRecord)
                        and r.slot_key == self.slot_key
                        and r.generation == old_gen
                        and r.operation_id == intent.operation_id
                        and r.payload_sha256 == intent.payload_sha256
                        and r.pr_head_sha == intent.pr_head_sha
                    ]
                    if not matched_proofs:
                        return "v6_lease_reconciliation_evidence_invalid"
            else:
                return "v6_lease_hold"

        if any(item.get("resolution") == "ambiguous_hold" for item in raw_resolutions):
            return "v6_lease_reconciliation_evidence_invalid"
        if outcome == "clean_receipts":
            if any(
                item.get("resolution") != "receipt_present" for item in raw_resolutions
            ):
                return "v6_lease_reconciliation_evidence_invalid"
        elif outcome == "adopted_missing_receipt":
            if (
                not raw_resolutions
                or any(
                    item.get("resolution")
                    not in {"receipt_present", "adopted_effect", "proved_not_submitted"}
                    for item in raw_resolutions
                )
                or not any(
                    item.get("resolution") == "adopted_effect"
                    for item in raw_resolutions
                )
            ):
                return "v6_lease_reconciliation_evidence_invalid"
        elif outcome == "proved_not_submitted":
            if (
                not raw_resolutions
                or any(
                    item.get("resolution")
                    not in {"receipt_present", "proved_not_submitted"}
                    for item in raw_resolutions
                )
                or not any(
                    item.get("resolution") == "proved_not_submitted"
                    for item in raw_resolutions
                )
            ):
                return "v6_lease_reconciliation_evidence_invalid"
        else:
            return "v6_lease_reconciliation_evidence_invalid"
        return None

    def opener(self, request: Any, timeout: float | None = None) -> _FakeUrllibResponse:
        route = urlsplit(request.full_url).path
        payload = json.loads(request.data.decode("utf-8"))
        self.calls.append((route, payload))

        if route == "/github/v6/lease/status":
            active_run = {}
            if "analysis_head_sha" in payload:
                if payload["analysis_head_sha"] != self.live_head_sha:
                    return self._err(
                        409, "v6_lease_head_changed", "analysis head changed"
                    )
                active_run["analysis_head_sha"] = self.live_head_sha
            if payload.get("verify_active_run") is True:
                if (
                    self.pr is None
                    or self.state != "ACTIVE"
                    or self.owner_run_id != str(self.pr.run_id)
                    or self.owner_run_attempt != self.pr.run_attempt
                    or self.pr.run_status not in {"in_progress", "queued"}
                ):
                    return self._err(
                        403,
                        "v6_lease_unauthorized_tuple",
                        "v6_lease_unauthorized_tuple",
                    )
                active_run["active_run_status"] = self.pr.run_status
            return self._json(
                200,
                {
                    **active_run,
                    "slot_key": self.slot_key,
                    "state": self.state,
                    "generation": self.generation,
                    "lease_epoch": self.lease_epoch,
                    "reservation_id": self.reservation_id,
                    "owner_run_id": self.owner_run_id,
                    "owner_run_attempt": self.owner_run_attempt,
                    "owner_head_sha": self.owner_head_sha,
                    "owner_workflow_sha": self.workflow_sha
                    if self.generation
                    else None,
                    "owner_job": "v6-pilot" if self.generation else None,
                    "owner_comment_id": self.owner_comment_id,
                    "owner_record_sha256": None,
                    "acquired_at_ms": self.acquired_at_ms,
                    "token_expires_at_ms": self.token_expires_at_ms,
                    "token_cleared": self.token_cleared,
                    "last_reason_code": self.last_reason_code,
                    "updated_at_ms": int(self.clock() * 1000),
                },
            )

        if route == "/github/v6/analysis/claim":
            if (
                self.state not in {"HOLD", "RECONCILING"}
                or self.pr is None
                or payload["slot_key"] != self.slot_key
                or payload["generation"] != self.generation
                or payload["lease_epoch"] != self.lease_epoch
                or payload["head_sha"] != self.live_head_sha
            ):
                return self._err(
                    409, "v6_lease_head_changed", "analysis reservation changed"
                )
            claimed = self.live_head_sha not in self.analysis_run_by_head
            run = self.analysis_run_by_head.setdefault(
                self.live_head_sha, str(self.pr.run_id)
            )
            return self._json(
                200,
                {
                    "slot_key": self.slot_key,
                    "head_sha": self.live_head_sha,
                    "claimed": claimed,
                    "analysis_run_id": run,
                },
            )

        if self.rollback_blocked and route in {
            "/github/v6/lease/acquire",
            "/github/v6/lease/release",
        }:
            return self._err(
                409,
                "v6_lease_rollback_blocked",
                "v6_lease_rollback_blocked",
            )

        if route == "/github/v6/lease/drain":
            if not self.predecessor_terminal:
                return self._err(
                    409,
                    "v6_lease_predecessor_not_terminal",
                    "v6_lease_predecessor_not_terminal",
                )
            if self.drain_revocation_outcome == "204":
                self.state = "RECONCILING"
                self.active_token = None
                self.token_cleared = True
                revocation_status = "confirmed_revoked"
            elif self.drain_revocation_outcome == "401_expired":
                self.state = "RECONCILING"
                self.active_token = None
                self.token_cleared = True
                revocation_status = "expired"
            elif self.drain_revocation_outcome == "uncertain":
                self.state = "RECONCILING"
                self.token_cleared = False
                self.last_reason_code = "v6_lease_revocation_uncertain"
                revocation_status = "revocation_uncertain"
            else:
                self.state = "HOLD"
                self.token_cleared = False
                self.last_reason_code = "v6_lease_escrow_lost"
                revocation_status = "escrow_lost"
            return self._json(
                200,
                {
                    "slot_key": self.slot_key,
                    "state": self.state,
                    "generation": self.generation,
                    "lease_epoch": self.lease_epoch,
                    "token_cleared": self.token_cleared,
                    "revocation_status": revocation_status,
                },
            )

        if route == "/github/v6/lease/complete-reconcile":
            if self.state != "RECONCILING":
                return self._err(409, "v6_lease_hold", "v6_lease_hold")
            if not self.token_cleared:
                return self._err(
                    409,
                    "v6_lease_revocation_uncertain",
                    "v6_lease_revocation_uncertain",
                )
            evidence = payload.get("reconciliation_evidence")
            if not isinstance(evidence, Mapping):
                self.state = "HOLD"
                self.last_reason_code = "v6_lease_reconciliation_evidence_invalid"
                return self._err(
                    400,
                    "v6_lease_reconciliation_evidence_invalid",
                    "v6_lease_reconciliation_evidence_invalid",
                )
            outcome = payload["reconciliation_outcome"]
            if payload.get("anchor_comment_id") is not None:
                self.owner_comment_id = payload["anchor_comment_id"]
            if outcome in {
                "clean_receipts",
                "adopted_missing_receipt",
                "proved_not_submitted",
            }:
                if self.pr is not None:
                    err_diag = self._verify_pr_reconciliation_evidence(
                        pr=self.pr, outcome=outcome, evidence=evidence
                    )
                    if err_diag is not None:
                        self.state = "HOLD"
                        self.last_reason_code = err_diag
                        return self._err(409, err_diag, err_diag)
                self.state = "IDLE"
                self.reservation_id = None
                self.last_reason_code = None
            else:
                self.state = "HOLD"
                self.last_reason_code = "v6_lease_hold"
            return self._json(
                200,
                {
                    "slot_key": self.slot_key,
                    "state": self.state,
                    "generation": self.generation,
                    "lease_epoch": self.lease_epoch,
                },
            )

        if route == "/github/v6/lease/acquire":
            if not self._is_valid_capabilities(payload.get("capabilities")):
                return self._err(
                    400,
                    "broker_capability_invalid",
                    {
                        "code": "broker_capability_invalid",
                        "message": "Invalid capabilities",
                    },
                )
            if self.state != "IDLE":
                return self._err(409, "v6_lease_hold", f"v6_lease_{self.state.lower()}")
            if payload["head_sha"] != self.live_head_sha:
                return self._err(409, "v6_lease_head_changed", "v6_lease_head_changed")
            self.generation += 1
            self.lease_epoch += 1
            self.state = "ACTIVE"
            self.reservation_id = f"res-{self.generation}-{self.lease_epoch}"
            self.owner_head_sha = payload["head_sha"]
            self.owner_run_id = str(self.pr.run_id) if self.pr is not None else "5002"
            self.owner_run_attempt = self.pr.run_attempt if self.pr is not None else 1
            now_ms = int(self.clock() * 1000)
            self.acquired_at_ms = now_ms
            self.token_expires_at_ms = now_ms + 3_600_000
            self.token_cleared = False
            self.active_token = (
                f"ghs_leased_{self.generation}_{self.lease_epoch}_secret"
            )
            return self._json(
                200,
                {
                    "slot_key": self.slot_key,
                    "state": self.state,
                    "generation": self.generation,
                    "lease_epoch": self.lease_epoch,
                    "reservation_id": self.reservation_id,
                    "token": self.active_token,
                    "token_expires_at_ms": self.token_expires_at_ms,
                    "app_id": APP_ID,
                    "installation_id": INSTALLATION_ID,
                    "base_repo_id": REPO_ID,
                    "pull_request": payload["pull_request"],
                    "head_sha": self.live_head_sha,
                    "coordinator_attestation_mac": MAC_HEX,
                },
            )

        if route == "/github/v6/lease/release":
            if self.state != "ACTIVE":
                return self._err(409, "v6_lease_not_active", "v6_lease_hold")
            # Gate 1: /release transitions ACTIVE -> DRAINING -> RECONCILING (NEVER directly to IDLE!).
            if self.drain_revocation_outcome in {"204", "401_expired"}:
                self.state = "RECONCILING"
                self.active_token = None
                self.token_cleared = True
                revocation_status = "confirmed_revoked"
            elif self.drain_revocation_outcome == "uncertain":
                self.state = "RECONCILING"
                self.token_cleared = False
                self.last_reason_code = "v6_lease_revocation_uncertain"
                revocation_status = "revocation_uncertain"
            else:
                self.state = "HOLD"
                self.token_cleared = False
                self.last_reason_code = "v6_lease_escrow_lost"
                revocation_status = "escrow_lost"
            return self._json(
                200,
                {
                    "slot_key": self.slot_key,
                    "state": self.state,
                    "generation": self.generation,
                    "lease_epoch": self.lease_epoch,
                    "token_cleared": self.token_cleared,
                    "revocation_status": revocation_status,
                },
            )

        if route == "/github/v6/lease/resolve-hold":
            if (
                self.state != "HOLD"
                or payload.get("slot_key") != self.slot_key
                or payload.get("generation") != self.generation
            ):
                return self._err(
                    409,
                    "v6_lease_slot_continuity_unproved",
                    "v6_lease_slot_continuity_unproved",
                )
            if not self.token_cleared:
                return self._err(
                    409,
                    "v6_lease_revocation_uncertain",
                    "v6_lease_revocation_uncertain",
                )
            res_kind = payload.get("resolution_kind")
            hold_cid = payload.get("hold_record_comment_id")
            anchor_cid = payload.get("anchor_comment_id")
            if hold_cid is None:
                if (
                    res_kind != "enter_reconcile"
                    or self.last_reason_code != "v6_lease_hold"
                    or anchor_cid is None
                    or anchor_cid != self.owner_comment_id
                    or self.owner_head_sha is None
                    or self.live_head_sha == self.owner_head_sha
                ):
                    return self._err(
                        409,
                        "v6_lease_slot_continuity_unproved",
                        "v6_lease_slot_continuity_unproved",
                    )
            self.state = "RECONCILING"
            return self._json(
                200,
                {
                    "slot_key": self.slot_key,
                    "state": self.state,
                    "generation": self.generation,
                    "lease_epoch": self.lease_epoch,
                },
            )

        raise AssertionError(f"unexpected coordinator route: {route}")

    @staticmethod
    def _is_valid_capabilities(capabilities: Any) -> bool:
        if isinstance(capabilities, list):
            return (
                1 <= len(capabilities) <= 10
                and len(set(capabilities)) == len(capabilities)
                and all(
                    type(item) is str and item in ALLOWED_V6_CAPABILITIES
                    for item in capabilities
                )
            )
        if isinstance(capabilities, dict):
            return 1 <= len(capabilities) <= len(ALLOWED_V6_PERMISSION_NAMES) and all(
                type(name) is str
                and name in ALLOWED_V6_PERMISSION_NAMES
                and type(level) is str
                and level in {"read", "write"}
                for name, level in capabilities.items()
            )
        return False

    @staticmethod
    def _json(status: int, body: dict[str, Any]) -> _FakeUrllibResponse:
        return _FakeUrllibResponse(status, body, {"cf-ray": "0123456789abcdef-YYZ"})

    def _err(
        self,
        status: int,
        error: str,
        diagnostic: str | Mapping[str, Any],
    ) -> _FakeUrllibResponse:
        raw = json.dumps(
            {
                "error": error,
                "diagnostic": diagnostic,
                "slot_state": self.state,
            }
        ).encode("utf-8")
        raise HTTPError(
            "https://coordinator.invalid",
            status,
            error,
            {"cf-ray": "0123456789abcdef-YYZ"},  # type: ignore[arg-type]
            io.BytesIO(raw),
        )


class _SimulatedPRSurface:
    """In-memory PR ledger and native GitHub surfaces for Phase 4 runner tests."""

    def __init__(
        self,
        *,
        head_sha: str = HEAD_A,
        enable_v6_post_delivery_graphql: bool = False,
    ) -> None:
        self.head_sha = head_sha
        self.enable_v6_post_delivery_graphql = enable_v6_post_delivery_graphql
        self.pr_state = "open"
        self.base_sha = "b" * 40
        self.native_review_diff = (
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -1,2 +1,3 @@\n keep\n-old\n+first\n+second\n"
        )
        self.pr_user: dict[str, Any] = _human_meta()["user"]
        self.comments: list[dict[str, Any]] = []
        self.reviews: list[dict[str, Any]] = []
        self.review_comments: list[dict[str, Any]] = []
        self.check_runs: list[dict[str, Any]] = []
        self.review_threads: list[dict[str, Any]] = []
        self.reactions: list[dict[str, Any]] = []
        self.reaction_log: list[tuple[str, str, int, int]] = []
        self.run_id = 5002
        self.run_attempt = 1
        self.run_status = "in_progress"
        self._next_id = 100
        self.page_size = 100

    def add_comment(self, body: str, *, is_app: bool = True) -> dict[str, Any]:
        cid = self._next_id
        self._next_id += 1
        meta = _app_meta() if is_app else _human_meta()
        item = {
            "id": cid,
            "body": body,
            "html_url": f"https://github.com/{OWNER}/{REPO}/pull/{PR_NUMBER}#issuecomment-{cid}",
            **meta,
        }
        self.comments.append(item)
        return item

    def add_review(
        self,
        body: str,
        *,
        commit_id: str,
        is_app: bool = True,
        review_id: int | None = None,
        state: str = "COMMENTED",
    ) -> dict[str, Any]:
        rid = review_id if review_id is not None else self._next_id
        self._next_id = max(self._next_id, rid + 1)
        meta = _app_meta() if is_app else _human_meta()
        item = {
            "id": rid,
            "body": body,
            "commit_id": commit_id,
            "state": state,
            **meta,
        }
        self.reviews.append(item)
        return item

    def handle_wf(self, call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
        parsed = urlsplit(call["path"])
        qs = parse_qs(parsed.query)
        page = int(qs.get("page", ["1"])[0])
        per_page = min(self.page_size, int(qs.get("per_page", ["100"])[0]))

        def _slice(items: list[dict[str, Any]]) -> tuple[int, dict[str, str], Any]:
            start = (page - 1) * per_page
            chunk = [dict(x) for x in items[start : start + per_page]]
            headers = {"X-RateLimit-Remaining": "999"}
            if page * per_page < len(items):
                headers["Link"] = (
                    f'<https://api.github.com{parsed.path}?page={page + 1}&per_page={per_page}&sort=created&direction=asc>; rel="next"'
                )
            return 200, headers, chunk

        if parsed.path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}":
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {
                    "state": self.pr_state,
                    "head": {"sha": self.head_sha},
                    "base": {"repo": {"id": REPO_ID}, "sha": self.base_sha},
                    "user": dict(self.pr_user),
                },
            )
        if parsed.path == f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments":
            return _slice(self.comments)
        if (
            parsed.path
            == f"/repos/{OWNER}/{REPO}/compare/{self.base_sha}...{self.head_sha}"
            and (call.get("headers") or {}).get("Accept")
            == "application/vnd.github.v3.diff"
        ):
            return 200, {}, self.native_review_diff
        if parsed.path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews":
            return _slice(self.reviews)
        if parsed.path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/comments":
            return _slice(self.review_comments)
        if parsed.path.endswith("/check-runs"):
            ref = parsed.path.split("/")[-2]
            matching = [dict(cr) for cr in self.check_runs if cr.get("head_sha") == ref]
            check_query = parse_qs(parsed.query)
            if "check_name" in check_query:
                matching = [
                    row
                    for row in matching
                    if row.get("name") == check_query["check_name"][0]
                ]
            if "app_id" in check_query:
                matching = [
                    row
                    for row in matching
                    if str((row.get("app") or {}).get("id")) == check_query["app_id"][0]
                ]
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {"total_count": len(matching), "check_runs": matching},
            )
        if call["method"] == "POST" and parsed.path == "/graphql":
            gql_body = call.get("body") or {}
            if (
                self.enable_v6_post_delivery_graphql
                and gql_body.get("operationName") == "V6PostDeliveryThreads"
            ):
                return (
                    200,
                    {"X-RateLimit-Remaining": "999"},
                    {
                        "data": {
                            "repository": {
                                "pullRequest": {
                                    "headRefOid": self.head_sha,
                                    "reviewThreads": {
                                        "nodes": [dict(t) for t in self.review_threads],
                                        "pageInfo": {
                                            "hasNextPage": False,
                                            "endCursor": None,
                                        },
                                    },
                                }
                            }
                        }
                    },
                )
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {
                    "data": {
                        "connection": {
                            "nodes": [dict(t) for t in self.review_threads],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        }
                    }
                },
            )
        raise AssertionError(f"unexpected workflow read: {call}")

    def handle_app(self, call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
        parsed = urlsplit(call["path"])
        method = call["method"]
        body = call.get("body") or {}
        if (
            method == "GET"
            and parsed.path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}"
        ):
            return (
                200,
                {"X-RateLimit-Remaining": "4999"},
                {
                    "state": self.pr_state,
                    "head": {"sha": self.head_sha},
                    "base": {"repo": {"id": REPO_ID}},
                },
            )
        if method == "GET" and parsed.path.startswith(
            f"/repos/{OWNER}/{REPO}/actions/runs/"
        ):
            return (
                200,
                {"X-RateLimit-Remaining": "4998"},
                {
                    "id": self.run_id,
                    "run_attempt": self.run_attempt,
                    "status": self.run_status,
                },
            )
        if (
            method == "POST"
            and parsed.path == f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments"
        ):
            created = self.add_comment(str(body["body"]), is_app=True)
            return 201, {"X-RateLimit-Remaining": "4997"}, dict(created)
        if (
            method == "POST"
            and parsed.path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
        ):
            event_name = str(body.get("event", "COMMENT")).upper()
            rev_state = {
                "APPROVE": "APPROVED",
                "REQUEST_CHANGES": "CHANGES_REQUESTED",
                "COMMENT": "COMMENTED",
            }[event_name]
            created_rev = self.add_review(
                str(body["body"]),
                commit_id=str(body.get("commit_id", self.head_sha)),
                state=rev_state,
            )
            return 201, {"X-RateLimit-Remaining": "4996"}, dict(created_rev)
        if method == "PATCH" and parsed.path.startswith(
            f"/repos/{OWNER}/{REPO}/issues/comments/"
        ):
            cid = int(parsed.path.rsplit("/", 1)[-1])
            for comment in self.comments:
                if comment["id"] == cid:
                    comment.update(body)
                    return 200, {"X-RateLimit-Remaining": "4995"}, dict(comment)
            return 404, {}, {}
        if method == "PATCH" and parsed.path.startswith(
            f"/repos/{OWNER}/{REPO}/check-runs/"
        ):
            for check in self.check_runs:
                if str(check["id"]) == parsed.path.rsplit("/", 1)[-1]:
                    check.update(body)
                    return 200, {"X-RateLimit-Remaining": "4996"}, dict(check)
            return 404, {}, {}
        if method == "POST" and parsed.path == f"/repos/{OWNER}/{REPO}/check-runs":
            cr_id = self._next_id
            self._next_id += 1
            check_run = {
                "id": cr_id,
                "name": body.get("name"),
                "head_sha": body.get("head_sha"),
                "external_id": body.get("external_id"),
                "status": body.get("status"),
                "conclusion": body.get("conclusion"),
                "output": dict(body.get("output") or {}),
                "app": {"id": APP_ID, "slug": "reviewsensei"},
            }
            self.check_runs.append(check_run)
            return 201, {"X-RateLimit-Remaining": "4996"}, dict(check_run)
        if method == "POST" and parsed.path == "/graphql":
            if body.get("operationName") == "ResolveReviewThread":
                tid = (body.get("variables") or {}).get("input", {}).get("threadId")
                for t in self.review_threads:
                    if t.get("id") == tid:
                        t["isResolved"] = True
                        return (
                            200,
                            {"X-RateLimit-Remaining": "4996"},
                            {
                                "data": {
                                    "resolveReviewThread": {
                                        "thread": {"id": tid, "isResolved": True}
                                    }
                                }
                            },
                        )
                return (
                    200,
                    {"X-RateLimit-Remaining": "4996"},
                    {"errors": [{"message": "Thread not found"}]},
                )
        if (
            method == "POST"
            and parsed.path.startswith(
                f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/comments/"
            )
            and parsed.path.endswith("/replies")
        ):
            parts = parsed.path.split("/")
            root_id = int(parts[-2])
            cid = self._next_id
            self._next_id += 1
            created_rc = {
                "id": cid,
                "in_reply_to_id": root_id,
                "body": str(body["body"]),
                "commit_id": self.head_sha,
                "pull_request_url": f"https://api.github.com/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}",
                **_app_meta(),
            }
            self.review_comments.append(created_rc)
            return 201, {"X-RateLimit-Remaining": "4996"}, dict(created_rc)
        if method == "GET" and parsed.path.startswith(
            f"/repos/{OWNER}/{REPO}/pulls/comments/"
        ):
            cid = int(parsed.path.rsplit("/", 1)[-1])
            for rc in self.review_comments:
                if rc["id"] == cid:
                    return 200, {"X-RateLimit-Remaining": "4995"}, dict(rc)
            return 404, {"X-RateLimit-Remaining": "4995"}, {"message": "Not Found"}
        if method == "GET" and parsed.path.startswith(
            f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews/"
        ):
            rid = int(parsed.path.rsplit("/", 1)[-1])
            for r in self.reviews:
                if r["id"] == rid:
                    return 200, {"X-RateLimit-Remaining": "4995"}, dict(r)
            return 404, {"X-RateLimit-Remaining": "4995"}, {"message": "Not Found"}
        if method == "GET" and parsed.path.startswith(
            f"/repos/{OWNER}/{REPO}/issues/comments/"
        ):
            cid = int(parsed.path.rsplit("/", 1)[-1])
            for c in self.comments:
                if c["id"] == cid:
                    return 200, {"X-RateLimit-Remaining": "4995"}, dict(c)
            return 404, {"X-RateLimit-Remaining": "4995"}, {"message": "Not Found"}
        for resource in ("issues", "pulls"):
            prefix = f"/repos/{OWNER}/{REPO}/{resource}/comments/"
            if not parsed.path.startswith(prefix):
                continue
            rest = parsed.path[len(prefix) :].split("/")
            if method == "POST" and len(rest) == 2 and rest[1] == "reactions":
                cid = int(rest[0])
                rid = self._next_id
                self._next_id += 1
                reaction = {
                    "id": rid,
                    "comment_id": cid,
                    "resource": resource,
                    "content": body.get("content"),
                }
                self.reactions.append(reaction)
                self.reaction_log.append(("POST", resource, cid, rid))
                return 201, {"X-RateLimit-Remaining": "4995"}, dict(reaction)
            if method == "DELETE" and len(rest) == 3 and rest[1] == "reactions":
                cid = int(rest[0])
                rid = int(rest[2])
                for idx, item in enumerate(self.reactions):
                    if (
                        item["id"] == rid
                        and item["comment_id"] == cid
                        and item["resource"] == resource
                    ):
                        self.reactions.pop(idx)
                        self.reaction_log.append(("DELETE", resource, cid, rid))
                        return 204, {"X-RateLimit-Remaining": "4995"}, None
                return 404, {"X-RateLimit-Remaining": "4995"}, {"message": "Not Found"}
        raise AssertionError(f"unexpected App call: {call}")


class V6OneWriterRunnerTests(unittest.TestCase):
    """Comprehensive Phase 4 tests for v6 runner, workflow, and PR-only recovery."""

    def _gateway_policy(self) -> Path:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: openai-compatible\n  model: gpt-4o-mini\n"
            "advanced:\n  endpoint:\n    base_url: https://127.0.0.1:8443/v1\n"
            "    allow_custom_endpoint: true\n    credential_env: OPENAI_COMPATIBLE_API_KEY\n",
            encoding="utf-8",
        )
        return root

    def test_status_requires_explicit_active_run_confirmation_when_requested(
        self,
    ) -> None:
        # An older or incomplete status response cannot authorize a write.
        store = _SimulatedCoordinatorStore(clock=lambda: 100)
        client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-test",
            opener=lambda *_args, **_kwargs: store._json(200, {"state": "ACTIVE"}),
        )
        with self.assertRaisesRegex(V6CoordinatorError, "missing broker confirmation"):
            client.status(
                pull_request=PR_NUMBER, slot_key=store.slot_key, verify_active_run=True
            )
        queued_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-test",
            opener=lambda *_args, **_kwargs: store._json(
                200,
                {
                    "slot_key": store.slot_key,
                    "state": "ACTIVE",
                    "generation": 1,
                    "lease_epoch": 1,
                    "active_run_status": "queued",
                },
            ),
        )
        queued_status = queued_client.status(
            pull_request=PR_NUMBER, slot_key=store.slot_key, verify_active_run=True
        )
        self.assertEqual(queued_status.active_run_status, "queued")
        for bad_status in ("completed", "waiting", None):
            bad_client = V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-test",
                opener=lambda *_args, s=bad_status, **_kwargs: store._json(
                    200,
                    {
                        "slot_key": store.slot_key,
                        "state": "ACTIVE",
                        "generation": 1,
                        "lease_epoch": 1,
                        "active_run_status": s,
                    },
                ),
            )
            with self.assertRaisesRegex(
                V6CoordinatorError, "missing broker confirmation"
            ):
                bad_client.status(
                    pull_request=PR_NUMBER,
                    slot_key=store.slot_key,
                    verify_active_run=True,
                )

    def test_marker_escaping_64kib_cap_and_secret_bans(self) -> None:
        slot_key = build_v6_slot_key(
            host="GitHub.COM",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        self.assertEqual(
            slot_key,
            f"v6-pr:github.com:{APP_ID}:{INSTALLATION_ID}:{REPO_ID}:{PR_NUMBER}",
        )
        with self.assertRaises(V6CoordinatorError):
            canonicalize_github_host("github.com:443")
        with self.assertRaises(V6CoordinatorError):
            canonicalize_github_host("github.com/api")

        owner_rec = _make_owner_record(slot_key=slot_key, generation=1, lease_epoch=1)
        hold_rec = DurableHoldRecord(
            record_id="hold:op-1:1:1",
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            operation_id="op-1",
            pr_head_sha=HEAD_A,
            reason_code="v6_lease_hold",
            missing_evidence=("a-->b<!--c",),
            held_at="2026-11-27T00:00:00Z",
            resolved_by_record_id=None,
        )
        self.assertEqual(owner_rec.schema, OWNER_SCHEMA)
        self.assertEqual(hold_rec.schema, HOLD_SCHEMA)

        for rec in (owner_rec, hold_rec):
            marker = format_v6_record_marker(rec)
            self.assertNotIn("-->", marker[:-4])
            self.assertNotIn("<!--", marker[4:])
            self.assertEqual(parse_v6_record_marker(marker), rec)

        hold_marker = format_v6_record_marker(hold_rec)
        with self.assertRaises(V6LedgerIntegrityError):
            parse_v6_record_marker(hold_marker.replace("\\u003c", "<"))
        with self.assertRaises(V6LedgerIntegrityError):
            parse_v6_record_marker(hold_marker.replace("\\u003e", ">"))

        # 64 KiB cap enforced on both format and parse.
        oversized_findings = tuple(
            {"path": f"src/f{i}.py", "line": i, "body": "x" * 900} for i in range(80)
        )
        oversized = _make_unresolved(operation_id="op-big", findings=oversized_findings)
        with self.assertRaises(V6LedgerIntegrityError):
            format_v6_record_marker(oversized)
        fake_huge = (
            f"<!-- reviewsensei:v6:record sha256={'a' * 64} "
            f'payload={{"a":"{"x" * (MAX_MARKER_ENCODED_BYTES + 10)}"}} -->'
        )
        with self.assertRaises(V6LedgerIntegrityError):
            parse_v6_record_marker(fake_huge)

        # Secret patterns & never_keep_fields rejected in marker formatting/parsing.
        for secret_text in (
            "ghs_1234567890abcdef",
            "ghp_1234567890abcdef",
            "Bearer secret_abc123",
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig_abcdef",
            "-----BEGIN RSA PRIVATE KEY-----",
        ):
            with self.subTest(secret=secret_text[:12]):
                bad_unresolved = _make_unresolved(
                    findings=({"path": "a.py", "line": 1, "body": secret_text},)
                )
                with self.assertRaises(V6LedgerIntegrityError):
                    format_v6_record_marker(bad_unresolved)
                self.assertIn("[REDACTED]", redact_secrets(secret_text))

        bad_key_findings = ({"path": "a.py", "ollama_api_key": "secret"},)
        with self.assertRaises(V6LedgerIntegrityError):
            format_v6_record_marker(_make_unresolved(findings=bad_key_findings))

    def test_fail_closed_removal_of_proof_writer_epoch_fallback(self) -> None:
        pr = _SimulatedPRSurface()
        unresolved = _make_unresolved()
        pr.add_comment(format_v6_record_marker(unresolved), is_app=True)
        proof = WriterOwnershipProof(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-1",
            run_id=5002,
            run_attempt=1,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            verified_by_broker=True,
        )
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-1",
            ownership_proof=proof,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
        )

        # Missing writer_epoch in /actions/runs/{id} MUST fail closed (no proof.writer_epoch fallback).
        def app_missing_epoch(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            if "/actions/runs/" in call["path"]:
                return (
                    200,
                    {"X-RateLimit-Remaining": "4999"},
                    {"id": 5002, "run_attempt": 1, "status": "in_progress"},
                )
            return pr.handle_app(call)

        client1 = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(app_missing_epoch),
        )
        with self.assertRaises(StaleWriterOwnershipError):
            V6RecoveryEngine(client1).recover_and_publish(req)

        # Missing base.repo.id or state in /pulls/{pr} MUST fail closed (no defaults).
        for mutator in (
            lambda body: body.pop("state"),
            lambda body: body["base"]["repo"].pop("id"),
        ):

            def app_missing_pr_field(
                call: dict[str, Any], mut: Any = mutator
            ) -> tuple[int, Mapping[str, str], Any]:
                st, hdr, body = pr.handle_app(call)
                if call["method"] == "GET" and f"/pulls/{PR_NUMBER}" in call["path"]:
                    mut(body)
                if "/actions/runs/" in call["path"]:
                    body["writer_epoch"] = 1
                return st, hdr, body

            client2 = DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(app_missing_pr_field),
            )
            with self.assertRaises(StaleWriterOwnershipError):
                V6RecoveryEngine(client2).recover_and_publish(req)

    def test_row_3_cross_pr_write_rejected_despite_repo_scoped_token(self) -> None:
        pr = _SimulatedPRSurface()
        pr.add_comment(format_v6_record_marker(_make_unresolved()), is_app=True)
        app_tr = _ScriptedTransport(pr.handle_app)
        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=app_tr,
        )
        engine = V6RecoveryEngine(
            client,
            broker_fence_verifier=lambda p: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "active_writer_epoch": 1,
                "pr_state": "open",
            },
        )
        proof = WriterOwnershipProof(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-1",
            run_id=5002,
            run_attempt=1,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            verified_by_broker=True,
        )
        cross_pr_req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-1",
            ownership_proof=proof,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            effect_path=f"/repos/{OWNER}/{REPO}/pulls/999/reviews",
        )
        with self.assertRaises(StaleWriterOwnershipError) as caught:
            engine.recover_and_publish(cross_pr_req)
        self.assertEqual(caught.exception.diagnostic, "v6_cross_pr_write_refused")
        self.assertEqual([c for c in app_tr.calls if c["method"] != "GET"], [])

    def test_row_5_head_change_during_handoff_reconciles_against_original_head(
        self,
    ) -> None:
        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        slot_key = coord_store.slot_key

        # Predecessor (gen=1, epoch=1) acquired on HEAD_A, wrote owner + unresolved + intent,
        # landed a check-run on HEAD_A, and crashed before writing CompletionReceiptRecord.
        coord_store.state = "ACTIVE"
        coord_store.generation = 1
        coord_store.lease_epoch = 1
        coord_store.reservation_id = "res-1-1"
        coord_store.owner_head_sha = HEAD_A
        owner_1 = _make_owner_record(
            slot_key=slot_key, generation=1, lease_epoch=1, pr_head_sha=HEAD_A
        )
        c_owner = pr.add_comment(format_v6_record_marker(owner_1), is_app=True)
        coord_store.owner_comment_id = c_owner["id"]

        findings = ({"path": "src/a.py", "line": 1, "body": "Check"},)
        payload_sha = canonical_sha256(findings)
        intent_1 = WriteIntentRecord(
            record_id="intent:op-handoff:1",
            operation_id="op-handoff",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="check_run_write",
            payload_sha256=payload_sha,
            target_digest=canonical_sha256({"head": HEAD_A}),
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/check-runs",
        )
        pr.add_comment(format_v6_record_marker(intent_1), is_app=True)
        pr.check_runs.append(
            {
                "id": 8801,
                "head_sha": HEAD_A,
                "external_id": "op-handoff",
                "app": {"id": APP_ID},
                "output": {
                    "summary": "Check complete",
                    "text": _effect_tag("op-handoff", payload_sha),
                },
            }
        )

        # PR head moves to HEAD_B before successor runs!
        pr.head_sha = HEAD_B
        coord_store.live_head_sha = HEAD_B

        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )
        wf_tr = _ScriptedTransport(pr.handle_wf)
        app_tr = _ScriptedTransport(pr.handle_app)
        runner = V6PilotRunner(
            coordinator=coord_client,
            workflow_token_transport=wf_tr,
            app_transport_factory=lambda _g: app_tr,
            clock=lambda: now,
        )

        summary_buf: list[str] = []
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_B,
                operation_id="op-handoff",
                run_id=5002,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                step_summary_sink=summary_buf.append,
            )
        )
        self.assertEqual(outcome.status, "completed")
        self.assertTrue(outcome.lease_released)
        self.assertEqual(outcome.model_calls_started, 0)
        assert isinstance(outcome.recovery_outcome, RecoveryCompleted)
        self.assertTrue(outcome.recovery_outcome.reconciled_from_existing_effect)
        self.assertEqual(outcome.recovery_outcome.github_effect_id, 8801)
        # Confirmed: matched check-run on original HEAD_A, appended receipt ONCE, 0 duplicate effects.
        self.assertTrue(
            any(f"/commits/{HEAD_A}/check-runs" in c["path"] for c in wf_tr.calls)
        )
        self.assertEqual(len(pr.reviews), 0)
        receipts = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=False)
            if isinstance(rec, CompletionReceiptRecord)
        ]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0].github_effect_id, 8801)

    def test_row_7_preflight_clock_margin_expiry_race_fails_closed(self) -> None:
        now = 1_764_200_000.0
        pr = _SimulatedPRSurface()
        pr.add_comment(format_v6_record_marker(_make_unresolved()), is_app=True)
        app_tr = _ScriptedTransport(pr.handle_app)
        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=app_tr,
        )
        engine = V6RecoveryEngine(
            client,
            now_fn=lambda: now,
            broker_fence_verifier=lambda p: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "active_writer_epoch": 1,
            },
        )
        proof = WriterOwnershipProof(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-1",
            run_id=5002,
            run_attempt=1,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            verified_by_broker=True,
        )
        # Token expires within clock_margin_ms (300_000 ms) -> old run refuses preflight before writing!
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-1",
            ownership_proof=proof,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            token_expires_at_ms=int(now * 1000) + 120_000,
            clock_margin_ms=300_000,
        )
        with self.assertRaises(StaleWriterOwnershipError) as caught:
            engine.recover_and_publish(req)
        self.assertEqual(caught.exception.diagnostic, "v6_lease_clock_untrusted")
        self.assertEqual(app_tr.calls, [])

    def test_row_8_lost_receipt_reconciled_and_all_native_effect_matchers(self) -> None:
        # 8A: Lost CompletionReceiptRecord POST response reconciles by stable identity (no duplicate receipt).
        pr = _SimulatedPRSurface()
        unresolved = _make_unresolved(operation_id="op-lost-rcpt")
        pr.add_comment(format_v6_record_marker(unresolved), is_app=True)
        receipt_posts = 0

        def app_drop_receipt_resp(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            nonlocal receipt_posts
            if (
                call["method"] == "POST"
                and f"/issues/{PR_NUMBER}/comments" in call["path"]
                and "reviewsensei:v6:receipt:v1" in call["body"]["body"]
            ):
                receipt_posts += 1
                pr.add_comment(call["body"]["body"], is_app=True)
                raise TimeoutError("dropped receipt HTTP 201")
            return pr.handle_app(call)

        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(app_drop_receipt_resp),
        )
        engine = V6RecoveryEngine(
            client,
            broker_fence_verifier=lambda p: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "active_writer_epoch": 1,
            },
        )
        proof = WriterOwnershipProof(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-lost-rcpt",
            run_id=5002,
            run_attempt=1,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            verified_by_broker=True,
        )
        outcome = engine.recover_and_publish(
            RecoveryRequest(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id="op-lost-rcpt",
                ownership_proof=proof,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                expected_app_id=APP_ID,
            )
        )
        self.assertIsInstance(outcome, RecoveryCompleted)
        self.assertEqual(receipt_posts, 1)

        # 8B: Operation-specific matchers in takeover reconciliation (issue_comment, inline_reply, thread_resolve).
        pr_multi = _SimulatedPRSurface(head_sha=HEAD_A)
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        pr_multi.add_comment(
            format_v6_record_marker(_make_owner_record(slot_key=slot_key)), is_app=True
        )
        sha1 = "1" * 64
        sha2 = "2" * 64
        sha3 = "3" * 64
        for idx, (op, kind, psha, tdigest) in enumerate(
            (
                ("op-ic", "issue_comment", sha1, "td-ic"),
                ("op-ir", "inline_reply", sha2, "td-ir"),
                ("op-tr", "review_thread_mutation", sha3, "THREAD-99"),
            ),
            start=1,
        ):
            pr_multi.add_comment(
                format_v6_record_marker(
                    WriteIntentRecord(
                        record_id=f"intent:{op}:1",
                        operation_id=op,
                        writer_epoch=1,
                        pr_head_sha=HEAD_A,
                        effect_kind=kind,
                        payload_sha256=psha,
                        target_digest=tdigest,
                    )
                ),
                is_app=True,
            )
        pr_multi.add_comment(f"Reply\n{_effect_tag('op-ic', sha1)}", is_app=True)
        pr_multi.review_comments.append(
            {
                "id": 701,
                "body": f"Inline\n{_effect_tag('op-ir', sha2)}",
                "commit_id": HEAD_A,
                **_app_meta(),
            }
        )
        pr_multi.review_threads.append(
            {
                "id": "THREAD-99",
                "isResolved": True,
                "comments": {"nodes": []},
            }
        )

        ro_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr_multi.handle_wf),
            broker_app_transport=_ScriptedTransport(
                lambda c: (500, {}, {"message": "must not call app"})
            ),
        )
        recon = V6RecoveryEngine(ro_client).reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            graphql_query="query($after:String){...}",
        )
        self.assertEqual(recon.reconciliation_outcome, "adopted_missing_receipt")
        self.assertEqual(len(recon.adopted_effects), 3)
        self.assertEqual(recon.model_calls_started, 0)

    def test_row_8_negative_scan_duplicate_contradictory_and_shifted_pagination(
        self,
    ) -> None:
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        # 1) Single empty page / negative scan right after 204 without affirmative non-submission -> HOLD.
        pr_empty = _SimulatedPRSurface()
        pr_empty.add_comment(
            format_v6_record_marker(_make_owner_record(slot_key=slot_key)), is_app=True
        )
        unresolved = _make_unresolved(operation_id="op-neg")
        pr_empty.add_comment(format_v6_record_marker(unresolved), is_app=True)
        pr_empty.add_comment(
            format_v6_record_marker(
                WriteIntentRecord(
                    record_id="intent:op-neg:1",
                    operation_id="op-neg",
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="pr_review_publish",
                    payload_sha256=unresolved.payload_sha256,
                    target_digest="t1",
                )
            ),
            is_app=True,
        )
        summary_lines: list[str] = []
        recon_neg = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_empty.handle_wf),
                broker_app_transport=_ScriptedTransport(lambda c: (500, {}, {})),
            )
        ).reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            step_summary_sink=summary_lines.append,
            operation_id="op-neg",
        )
        self.assertEqual(recon_neg.reconciliation_outcome, "ambiguous_hold")
        self.assertEqual(recon_neg.blocker, "unproved_non_submission_after_intent")
        self.assertTrue(summary_lines)
        self.assertEqual(pr_empty.reviews, [])

        # 2) Duplicate matching reviews -> HOLD (no cleanup deletion).
        pr_dup = _SimulatedPRSurface()
        pr_dup.add_comment(
            format_v6_record_marker(_make_owner_record(slot_key=slot_key)), is_app=True
        )
        pr_dup.add_comment(format_v6_record_marker(unresolved), is_app=True)
        pr_dup.add_comment(
            format_v6_record_marker(
                WriteIntentRecord(
                    record_id="intent:op-neg:1",
                    operation_id="op-neg",
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="pr_review_publish",
                    payload_sha256=unresolved.payload_sha256,
                    target_digest="t1",
                )
            ),
            is_app=True,
        )
        tag = _effect_tag("op-neg", unresolved.payload_sha256)
        pr_dup.add_review(f"Review 1\n{tag}", commit_id=HEAD_A, review_id=9101)
        pr_dup.add_review(f"Review 2\n{tag}", commit_id=HEAD_A, review_id=9102)
        recon_dup = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_dup.handle_wf),
                broker_app_transport=_ScriptedTransport(lambda c: (500, {}, {})),
            )
        ).reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            operation_id="op-neg",
        )
        self.assertEqual(recon_dup.reconciliation_outcome, "ambiguous_hold")
        self.assertEqual(recon_dup.blocker, "duplicate_effect_match")
        self.assertEqual(len(pr_dup.reviews), 2)

        # 2B) Contradictory match (wrong payload_sha256 for op-neg) -> HOLD (no deletion).
        pr_contra = _SimulatedPRSurface()
        pr_contra.add_comment(
            format_v6_record_marker(_make_owner_record(slot_key=slot_key)), is_app=True
        )
        pr_contra.add_comment(format_v6_record_marker(unresolved), is_app=True)
        pr_contra.add_comment(
            format_v6_record_marker(
                WriteIntentRecord(
                    record_id="intent:op-neg:1",
                    operation_id="op-neg",
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="pr_review_publish",
                    payload_sha256=unresolved.payload_sha256,
                    target_digest="t1",
                )
            ),
            is_app=True,
        )
        pr_contra.add_review(
            f"Contradictory\n{_effect_tag('op-neg', 'f' * 64)}",
            commit_id=HEAD_A,
            review_id=9201,
        )
        recon_contra = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_contra.handle_wf),
                broker_app_transport=_ScriptedTransport(lambda c: (500, {}, {})),
            )
        ).reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            operation_id="op-neg",
        )
        self.assertEqual(recon_contra.reconciliation_outcome, "ambiguous_hold")
        self.assertEqual(recon_contra.blocker, "contradictory_effect_match")
        self.assertEqual(len(pr_contra.reviews), 1)

        # 2C) Shifted pagination after earlier comment deletion still recovers landed review.
        pr_shifted = _SimulatedPRSurface()
        pr_shifted.page_size = 1
        early = pr_shifted.add_comment("early-human", is_app=False)
        pr_shifted.add_comment(
            format_v6_record_marker(_make_owner_record(slot_key=slot_key)), is_app=True
        )
        pr_shifted.add_comment(format_v6_record_marker(unresolved), is_app=True)
        pr_shifted.add_comment(
            format_v6_record_marker(
                WriteIntentRecord(
                    record_id="intent:op-neg:1",
                    operation_id="op-neg",
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="pr_review_publish",
                    payload_sha256=unresolved.payload_sha256,
                    target_digest="t1",
                )
            ),
            is_app=True,
        )
        pr_shifted.add_review(f"Landed\n{tag}", commit_id=HEAD_A, review_id=9301)
        pr_shifted.comments = [c for c in pr_shifted.comments if c["id"] != early["id"]]
        recon_shifted = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_shifted.handle_wf),
                broker_app_transport=_ScriptedTransport(lambda c: (500, {}, {})),
            )
        ).reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            operation_id="op-neg",
        )
        self.assertEqual(
            recon_shifted.reconciliation_outcome, "adopted_missing_receipt"
        )
        self.assertEqual(len(recon_shifted.adopted_effects), 1)
        self.assertEqual(recon_shifted.adopted_effects[0][1], 9301)

        # 3) Affirmative PR-resident NonSubmissionProofRecord -> proved_not_submitted -> issues ONCE.
        now = 1_764_200_000.0
        pr_empty.add_comment(
            format_v6_record_marker(
                NonSubmissionProofRecord(
                    record_id="non-sub:op-neg:1",
                    slot_key=slot_key,
                    generation=1,
                    operation_id="op-neg",
                    pr_head_sha=HEAD_A,
                    proof_kind="definitive_github_rejection",
                    payload_sha256=unresolved.payload_sha256,
                    recorded_at="2026-11-27T00:05:00Z",
                    http_status=422,
                    diagnostic="github_unprocessable_entity",
                )
            ),
            is_app=True,
        )
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_empty)
        coord_store.state = "RECONCILING"
        coord_store.generation = 1
        coord_store.lease_epoch = 1
        coord_store.token_cleared = True
        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )
        runner = V6PilotRunner(
            coordinator=coord_client,
            workflow_token_transport=_ScriptedTransport(pr_empty.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr_empty.handle_app),
            clock=lambda: now,
        )
        issued_once = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-neg",
                run_id=5002,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )
        )
        self.assertEqual(issued_once.status, "completed")
        self.assertTrue(issued_once.lease_released)
        self.assertEqual(issued_once.coordinator_state, "IDLE")
        self.assertEqual(len(pr_empty.reviews), 1)

    def test_row_9_competing_or_spoofed_owner_markers_fail_closed_with_step_summary(
        self,
    ) -> None:
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        o1 = _make_owner_record(slot_key=slot_key, generation=1, lease_epoch=1)
        o1_competing = _make_owner_record(
            slot_key=slot_key,
            generation=1,
            lease_epoch=2,
            reservation_id="res-competing",
        )
        o2 = _make_owner_record(slot_key=slot_key, generation=2, lease_epoch=2)

        # Competing generation=1 rejected.
        with self.assertRaises(V6LedgerIntegrityError):
            validate_owner_lineage(
                [
                    {"body": format_v6_record_marker(o1), **_app_meta()},
                    {"body": format_v6_record_marker(o1_competing), **_app_meta()},
                ],
                slot_key=slot_key,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                app_login=BOT_LOGIN,
            )

        # Sparse/ownerless generations (e.g. pre-dispatch abort before owner:v1) are valid.
        o3 = _make_owner_record(
            slot_key=slot_key,
            generation=3,
            lease_epoch=3,
            reservation_id="res-gen3",
        )
        self.assertEqual(
            validate_owner_lineage(
                [{"body": format_v6_record_marker(o2), **_app_meta()}],
                slot_key=slot_key,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                app_login=BOT_LOGIN,
            ),
            (o2,),
        )
        self.assertEqual(
            validate_owner_lineage(
                [
                    {"body": format_v6_record_marker(o1), **_app_meta()},
                    {"body": format_v6_record_marker(o3), **_app_meta()},
                ],
                slot_key=slot_key,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                app_login=BOT_LOGIN,
            ),
            (o1, o3),
        )

        # Non-monotonic generation rejected.
        with self.assertRaises(V6LedgerIntegrityError) as ctx_gen:
            validate_owner_lineage(
                [
                    {"body": format_v6_record_marker(o2), **_app_meta()},
                    {"body": format_v6_record_marker(o1), **_app_meta()},
                ],
                slot_key=slot_key,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                app_login=BOT_LOGIN,
            )
        self.assertEqual(ctx_gen.exception.diagnostic, "v6_non_monotonic_owner_lineage")

        # Non-monotonic lease_epoch rejected.
        o1_ep2 = _make_owner_record(
            slot_key=slot_key,
            generation=1,
            lease_epoch=2,
            reservation_id="res-gen1-ep2",
        )
        o2_ep1 = _make_owner_record(
            slot_key=slot_key,
            generation=2,
            lease_epoch=1,
            reservation_id="res-gen2-ep1",
        )
        with self.assertRaises(V6LedgerIntegrityError) as ctx_ep:
            validate_owner_lineage(
                [
                    {"body": format_v6_record_marker(o1_ep2), **_app_meta()},
                    {"body": format_v6_record_marker(o2_ep1), **_app_meta()},
                ],
                slot_key=slot_key,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                app_login=BOT_LOGIN,
            )
        self.assertEqual(ctx_ep.exception.diagnostic, "v6_non_monotonic_owner_lineage")

        # Non-App / human-authored owner marker rejected.
        with self.assertRaises(V6LedgerIntegrityError):
            validate_owner_lineage(
                [{"body": format_v6_record_marker(o1), **_human_meta()}],
                slot_key=slot_key,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                app_login=BOT_LOGIN,
            )

        # MAC verifier rejection fails closed.
        with self.assertRaises(V6LedgerIntegrityError):
            validate_owner_lineage(
                [{"body": format_v6_record_marker(o1), **_app_meta()}],
                slot_key=slot_key,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                app_login=BOT_LOGIN,
                mac_verifier=lambda _rec: False,
            )

        # End-to-end runner holds without mutating PR and writes sanitized step summary.
        now = 1_764_200_000.0
        pr = _SimulatedPRSurface()
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        coord_store.state = "RECONCILING"
        coord_store.generation = 1
        coord_store.token_cleared = True
        pr.add_comment(format_v6_record_marker(o1), is_app=True)
        pr.add_comment(format_v6_record_marker(o1_competing), is_app=True)
        before_comments = [dict(c) for c in pr.comments]

        summary_sink: list[str] = []
        app_calls: list[dict[str, Any]] = []
        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-jwt-token",
                opener=coord_store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(
                lambda c: app_calls.append(c) or pr.handle_app(c)
            ),
            clock=lambda: now,
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-row9",
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                step_summary_sink=summary_sink.append,
            )
        )
        self.assertEqual(outcome.status, "hold")
        self.assertEqual(outcome.coordinator_state, "HOLD")
        self.assertEqual(pr.comments, before_comments)
        self.assertEqual(app_calls, [])
        self.assertTrue(summary_sink)
        self.assertIn("v6_competing_owner_marker", summary_sink[0])

    def test_row_10_rollback_during_uncertain_write_preserves_ledger_and_obligations(
        self,
    ) -> None:
        now = 1_764_200_000.0
        pr = _SimulatedPRSurface()
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        unresolved = _make_unresolved(operation_id="op-rb")
        pr.add_comment(format_v6_record_marker(unresolved), is_app=True)

        def app_uncertain_and_rollback(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            if (
                call["method"] == "POST"
                and f"/pulls/{PR_NUMBER}/reviews" in call["path"]
            ):
                # Flip coordinator rollback block mid-flight and drop write response!
                coord_store.rollback_blocked = True
                raise TimeoutError("dropped review response during rollback")
            return pr.handle_app(call)

        summary_sink: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            outcome_path = Path(tmp) / "outcome.json"
            runner = V6PilotRunner(
                coordinator=V6CoordinatorClient(
                    base_url="https://coordinator.invalid",
                    oidc_token_provider=lambda: "oidc-jwt-token",
                    opener=coord_store.opener,
                    clock=lambda: now,
                ),
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(
                    app_uncertain_and_rollback
                ),
                clock=lambda: now,
            )
            outcome = runner.run(
                V6PilotRunConfig(
                    provider="local-ollama",
                    model="qwen3.5:4b",
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="op-rb",
                    run_id=5002,
                    workflow_sha=WORKFLOW_SHA,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    step_summary_sink=summary_sink.append,
                    outcome_path=outcome_path,
                )
            )
            self.assertEqual(outcome.status, "hold")
            self.assertFalse(outcome.lease_released)
            self.assertEqual(outcome.model_calls_started, 0)
            self.assertTrue(outcome_path.is_file())
            written_json = outcome_path.read_text(encoding="utf-8")
            self.assertNotIn("ghs_", written_json)

        # PR ledger preserved: unresolved + owner + intent + durable hold all intact, 0 receipts cleared.
        records = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=False)
        ]
        self.assertTrue(any(isinstance(r, UnresolvedResultRecord) for r in records))
        self.assertTrue(any(isinstance(r, WriteIntentRecord) for r in records))
        self.assertTrue(any(isinstance(r, DurableHoldRecord) for r in records))
        summary = reconcile_immutable_records(
            [r for r in records if isinstance(r, WriteIntentRecord)],
            [r for r in records if isinstance(r, CompletionReceiptRecord)],
        )
        self.assertEqual(len(summary.unreconciled_intents), 1)
        self.assertTrue(summary_sink)

    def test_cli_v6_pilot_run_and_review_run_opt_in_preserve_v5_default(self) -> None:
        import time
        from unittest.mock import patch

        now = time.time()
        pr = _SimulatedPRSurface()
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        pr.add_comment(
            format_v6_record_marker(_make_unresolved(operation_id="op-cli")),
            is_app=True,
        )

        with (
            patch.dict(
                "os.environ",
                {
                    "GITHUB_TOKEN": "ghs_wf_readonly_token_xyz",
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-req-token",
                    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.invalid/token",
                    "GITHUB_RUN_ID": "5002",
                    "GITHUB_RUN_ATTEMPT": "1",
                },
                clear=False,
            ),
            patch(
                "review_sensei_github.v6_pilot_runner.V6CoordinatorClient",
                return_value=V6CoordinatorClient(
                    base_url="https://coordinator.invalid",
                    oidc_token_provider=lambda: "oidc-jwt-token",
                    opener=coord_store.opener,
                    clock=lambda: now,
                ),
            ),
            patch(
                "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
                side_effect=lambda **kw: _ScriptedTransport(
                    pr.handle_wf if kw["token"].startswith("ghs_wf_") else pr.handle_app
                ),
            ),
            redirect_stdout(io.StringIO()) as stdout_buf,
        ):
            code = github_main(
                [
                    "v6-pilot-run",
                    "--provider",
                    "local-ollama",
                    "--model",
                    "qwen3.5:4b",
                    "--repository",
                    f"{OWNER}/{REPO}",
                    "--repository-id",
                    str(REPO_ID),
                    "--pull-request",
                    str(PR_NUMBER),
                    "--head-sha",
                    HEAD_A,
                    "--operation-id",
                    "op-cli",
                    "--workflow-sha",
                    WORKFLOW_SHA,
                ]
            )
        self.assertEqual(code, 0)
        parsed = json.loads(stdout_buf.getvalue())
        self.assertEqual(parsed["protocol"], "v6")
        self.assertEqual(parsed["status"], "completed")
        self.assertNotIn("ghs_", stdout_buf.getvalue())

    def test_key_two_gate_adopted_missing_receipt_and_clean_release(self) -> None:
        """Gen 1 lands review 5001, dies before receipt; replacement adopts and attaches the receipt once."""
        for kind, state in (
            ("pr_review_publish", "COMMENTED"),
            ("pr_approval_publish", "APPROVED"),
        ):
            for attributed in (True, False):
                for prior_calls in (0, 3, "unknown"):
                    with self.subTest(
                        kind=kind, review_attributed=attributed, prior_calls=prior_calls
                    ):
                        self._assert_cold_review_recovery(
                            kind=kind,
                            state=state,
                            attributed=attributed,
                            prior_calls=prior_calls,
                        )

    def test_cold_runner_holds_when_status_lacks_the_trusted_app_id(self) -> None:
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        review = pr.add_review("Submitted review", commit_id=HEAD_A, review_id=5001)
        del review["performed_via_github_app"]
        now = 1_764_200_000.0
        store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        store.state = "RECONCILING"
        store.generation = 1
        store.token_cleared = True
        store.slot_key = f"v6-pr:github.com::{INSTALLATION_ID}:{REPO_ID}:{PR_NUMBER}"
        reads = _ScriptedTransport(pr.handle_wf)
        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-test",
                opener=store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=reads,
            app_transport_factory=lambda _: self.fail("unexpected writer acquisition"),
            clock=lambda: now,
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-1",
            )
        )
        self.assertEqual(outcome.status, "hold")
        self.assertEqual(outcome.diagnostic, "v6_coordinator_status_failed")
        self.assertEqual(outcome.model_calls_started, 0)
        self.assertEqual(
            [route for route, _ in store.calls], ["/github/v6/lease/status"]
        )
        self.assertEqual(reads.calls, [])
        self.assertEqual(pr.comments, [])
        self.assertEqual([r["id"] for r in pr.reviews], [5001])

    def test_cli_acquire_refusal_reports_only_a_confirmed_coordinator_state(
        self,
    ) -> None:
        from email.message import Message
        from unittest.mock import patch

        from review_sensei_github import v6_pilot_runner

        pr = _SimulatedPRSurface()
        store = _SimulatedCoordinatorStore(clock=lambda: 1_764_200_000.0, pr=pr)
        store.state = "RESERVED"
        store.generation = store.lease_epoch = 1
        client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-test",
            opener=store.opener,
        )
        args = [
            "v6-run",
            "--repository",
            f"{OWNER}/{REPO}",
            "--repository-id",
            str(REPO_ID),
            "--pull-request",
            str(PR_NUMBER),
            "--head-sha",
            HEAD_A,
        ]
        for fields, expected in (
            ({"slot_state": "FUTURE_STATE"}, None),
            ({"slot_state": {"state": "FUTURE_STATE"}}, None),
            ({"slot_state": 7}, None),
            ({"slot_state": {"state": 7}}, None),
            ({}, None),
            ({"slot_state": "RECONCILING"}, "RECONCILING"),
        ):
            with self.subTest(fields=fields):
                store.calls.clear()
                reply = {"diagnostic": "v6_lease_reserved", **fields}
                refusal = HTTPError(
                    "https://coordinator.invalid/github/v6/lease/acquire",
                    409,
                    "Conflict",
                    Message(),
                    io.BytesIO(json.dumps(reply).encode()),
                )
                with (
                    patch.dict(
                        os.environ, {"GITHUB_TOKEN": "workflow-read"}, clear=True
                    ),
                    patch.object(
                        v6_pilot_runner, "V6CoordinatorClient", return_value=client
                    ),
                    patch.object(
                        v6_pilot_runner,
                        "UrllibGitHubTransport",
                        return_value=_ScriptedTransport(pr.handle_wf),
                    ) as transport,
                    patch.object(store, "_err", side_effect=refusal),
                    redirect_stdout(io.StringIO()) as output,
                ):
                    self.assertEqual(github_main(args), 1)
                report = json.loads(output.getvalue())
                self.assertEqual(report["status"], "hold")
                self.assertEqual(report["diagnostic"], "v6_lease_reserved")
                self.assertEqual(report["coordinator_state"], expected)
                transport.assert_called_once_with(
                    token="workflow-read", api_url="https://api.github.com"
                )
                self.assertEqual(
                    [route for route, _ in store.calls],
                    ["/github/v6/lease/status", "/github/v6/lease/acquire"],
                )
                self.assertEqual((pr.comments, pr.reviews), ([], []))

    def _assert_cold_review_recovery(
        self, *, kind: str, state: str, attributed: bool, prior_calls: int | str
    ) -> None:
        from unittest.mock import patch

        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        unresolved = _make_unresolved(operation_id="op-1")
        pr.add_comment(format_v6_record_marker(unresolved), is_app=True)

        if prior_calls:
            dispatch = BatchDispatchRecord(
                record_id="prior-dispatch",
                operation_id="op-1",
                generation=1,
                batch_id="first",
                attempt=1,
                plan_sha256="b" * 64,
                prompt_sha256="c" * 64,
            )
            pr.add_comment(format_v6_record_marker(dispatch), is_app=True)
            if isinstance(prior_calls, int):
                observed = BatchOutputRecord(
                    record_id="prior-output",
                    operation_id=dispatch.operation_id,
                    batch_id=dispatch.batch_id,
                    plan_sha256=dispatch.plan_sha256,
                    hunk_ids_reviewed=("synthetic-hunk",),
                    findings=(),
                    summary="Reviewed",
                    provider="fixture",
                    provider_calls=prior_calls,
                )
                pr.add_comment(format_v6_record_marker(observed), is_app=True)

        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )

        # Gen 1 acquires token, writes OwnerMarkerRecord + WriteIntentRecord (what, where, generation=1),
        # GitHub accepts review 5001, and Gen 1 crashes BEFORE writing CompletionReceiptRecord!
        grant_1 = coord_client.acquire(
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            capabilities=("review_publish",),
            operation_id="op-1",
        )
        self.assertEqual(grant_1.generation, 1)
        owner_1 = _make_owner_record(
            slot_key=grant_1.slot_key,
            generation=1,
            lease_epoch=grant_1.lease_epoch,
            reservation_id=grant_1.reservation_id,
            operation_id="op-1",
            pr_head_sha=HEAD_A,
        )
        owner_1_c = pr.add_comment(format_v6_record_marker(owner_1), is_app=True)
        coord_store.owner_comment_id = owner_1_c["id"]

        review_body = f"Gen 1 review\n{_effect_tag('op-1', unresolved.payload_sha256)}"
        event = "APPROVE" if kind == "pr_approval_publish" else "COMMENT"
        intent_1 = WriteIntentRecord(
            record_id="intent:op-1:1",
            operation_id="op-1",
            writer_epoch=grant_1.lease_epoch,
            pr_head_sha=HEAD_A,
            effect_kind=kind,
            payload_sha256=unresolved.payload_sha256,
            target_digest=canonical_sha256(
                {"event": event, "commit_id": HEAD_A, "body": review_body}
            ),
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        intent_1_c = pr.add_comment(format_v6_record_marker(intent_1), is_app=True)
        submitted = pr.add_review(
            review_body,
            commit_id=HEAD_A,
            review_id=5001,
            state=state,
        )
        if not attributed:
            submitted.pop("performed_via_github_app")

        # Worker revokes old token (204) -> slot moves to RECONCILING (token_cleared=True), NEVER IDLE!
        drain_res = coord_client.drain(
            slot_key=grant_1.slot_key,
            expected_generation=1,
            expected_lease_epoch=grant_1.lease_epoch,
            predecessor_anchor_comment_id=owner_1_c["id"],
        )
        self.assertEqual(drain_res.state, "RECONCILING")
        self.assertTrue(drain_res.token_cleared)

        # /acquire MUST fail while slot is RECONCILING!
        with self.assertRaises(V6CoordinatorError):
            coord_client.acquire(
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                capabilities=("review_publish",),
                operation_id="op-1",
            )

        # Bare /complete-reconcile without covering intent_1 MUST fail (409 v6_lease_reconciliation_evidence_invalid) -> HOLD.
        bare_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        bare_store.state = "RECONCILING"
        bare_store.generation = 1
        bare_store.lease_epoch = 1
        bare_store.token_cleared = True
        bare_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=bare_store.opener,
            clock=lambda: now,
        )
        with self.assertRaises(V6CoordinatorError) as bad_ev:
            bare_client.complete_reconcile(
                slot_key=grant_1.slot_key,
                generation=1,
                reconciliation_outcome="clean_receipts",
                reconciliation_evidence={"old_generation": 1, "intent_resolutions": []},
            )
        self.assertEqual(
            bad_ev.exception.diagnostic, "v6_lease_reconciliation_evidence_invalid"
        )
        self.assertEqual(bare_store.state, "HOLD")

        # Fresh replacement runner (zero artifacts, zero local state, read-only GITHUB_TOKEN)
        # finds review 5001, passes Gate 2 -> acquires Gen 2 -> writes Gen 2 owner + receipt 1x -> Gate 1 + Gate 2 -> IDLE!
        wf_tr = _ScriptedTransport(pr.handle_wf)
        app_tr = _ScriptedTransport(pr.handle_app)
        runner = V6PilotRunner(
            coordinator=coord_client,
            workflow_token_transport=wf_tr,
            app_transport_factory=lambda _g: app_tr,
            clock=lambda: now,
        )
        config = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id="op-1",
            run_id=5002,
            workflow_sha=WORKFLOW_SHA,
        )
        self.assertIsNone(config.expected_app_id)
        self.assertIsNone(config.expected_bot_login)
        self.assertIsNone(config.expected_bot_user_id)
        with patch.object(
            V6RecoveryEngine,
            "reconcile_takeover_read_only",
            autospec=True,
            side_effect=V6RecoveryEngine.reconcile_takeover_read_only,
        ) as takeover:
            outcome = runner.run(config)
        takeover.assert_called_once()
        self.assertEqual(takeover.call_args.kwargs["slot_key"], grant_1.slot_key)
        self.assertEqual(takeover.call_args.kwargs["expected_app_id"], APP_ID)
        if prior_calls == "unknown":
            self.assertEqual(outcome.status, "hold", outcome.to_dict())
            self.assertEqual(outcome.diagnostic, "ambiguous_batch_inference_outcome")
            self.assertEqual(
                outcome.to_dict()["operation_model_calls_total"], "unknown"
            )
            self.assertEqual(outcome.model_calls_started, 0)
            self.assertFalse(outcome.lease_released)
            self.assertEqual(app_tr.calls, [])
            self.assertEqual([r["id"] for r in pr.reviews], [5001])
            return
        self.assertEqual(outcome.status, "completed", outcome.to_dict())
        self.assertTrue(outcome.lease_released)
        self.assertEqual(outcome.coordinator_state, "IDLE")
        self.assertEqual(outcome.generation, 2)
        self.assertEqual(outcome.model_calls_started, 0)
        self.assertEqual(outcome.to_dict()["operation_model_calls_total"], prior_calls)
        self.assertEqual(coord_store.worker_pr_writes, 0)
        assert isinstance(outcome.recovery_outcome, RecoveryCompleted)
        self.assertTrue(outcome.recovery_outcome.reconciled_from_existing_effect)
        self.assertEqual(outcome.recovery_outcome.github_effect_id, 5001)

        # Strictly 1 native review (5001), 0 duplicate reviews!
        self.assertEqual([r["id"] for r in pr.reviews], [5001])
        # Strictly 1 CompletionReceiptRecord for op-1!
        receipts = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=False)
            if isinstance(rec, CompletionReceiptRecord) and rec.operation_id == "op-1"
        ]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0].github_effect_id, 5001)
        self.assertEqual(submitted["state"], state)
        self.assertEqual(intent_1_c["performed_via_github_app"]["id"], APP_ID)
        self.assertEqual(
            (submitted.get("performed_via_github_app") or {}).get("id"),
            APP_ID if attributed else None,
        )
        self.assertEqual(receipts[0].payload_sha256, intent_1.payload_sha256)

        # Verify Gen 2 coordinator transitions: complete-reconcile (adopted_missing_receipt) -> acquire -> release -> complete-reconcile (clean_receipts)!
        recon_calls = [
            payload
            for route, payload in coord_store.calls
            if route == "/github/v6/lease/complete-reconcile"
        ]
        self.assertEqual(len(recon_calls), 2)
        self.assertEqual(
            recon_calls[0]["reconciliation_outcome"], "adopted_missing_receipt"
        )
        self.assertEqual(recon_calls[0]["reconciliation_evidence"]["old_generation"], 1)
        self.assertEqual(
            recon_calls[0]["reconciliation_evidence"]["old_owner_comment_id"],
            owner_1_c["id"],
        )
        self.assertEqual(
            recon_calls[0]["reconciliation_evidence"]["intent_resolutions"],
            [
                {
                    "operation_id": "op-1",
                    "intent_comment_id": intent_1_c["id"],
                    "resolution": "adopted_effect",
                    "native_effect_kind": "pull_request_review",
                    "native_effect_id": 5001,
                }
            ],
        )
        self.assertEqual(recon_calls[1]["reconciliation_outcome"], "clean_receipts")
        self.assertEqual(recon_calls[1]["reconciliation_evidence"]["old_generation"], 2)
        self.assertEqual(
            recon_calls[1]["reconciliation_evidence"]["intent_resolutions"], []
        )

    def test_two_gate_empty_search_without_non_submission_proof_holds_no_token(
        self,
    ) -> None:
        """Empty search without PR-resident NonSubmissionProofRecord MUST move to HOLD with NO token."""

        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        slot_key = coord_store.slot_key

        coord_store.state = "ACTIVE"
        coord_store.generation = 1
        coord_store.lease_epoch = 1
        coord_store.reservation_id = "res-1-1"
        owner_1_c = pr.add_comment(
            format_v6_record_marker(
                _make_owner_record(slot_key=slot_key, generation=1, lease_epoch=1)
            ),
            is_app=True,
        )
        coord_store.owner_comment_id = owner_1_c["id"]
        unresolved = _make_unresolved(operation_id="op-empty")
        pr.add_comment(format_v6_record_marker(unresolved), is_app=True)
        pr.add_comment(
            format_v6_record_marker(
                WriteIntentRecord(
                    record_id="intent:op-empty:1",
                    operation_id="op-empty",
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="pr_review_publish",
                    payload_sha256=unresolved.payload_sha256,
                    target_digest="td-1",
                    generation=1,
                    target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
                )
            ),
            is_app=True,
        )

        app_calls: list[dict[str, Any]] = []
        summary_lines: list[str] = []
        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-jwt-token",
                opener=coord_store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(
                lambda c: app_calls.append(c) or pr.handle_app(c)
            ),
            clock=lambda: now,
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-empty",
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                affirmative_non_submission=True,
                step_summary_sink=summary_lines.append,
            )
        )
        self.assertEqual(outcome.status, "hold")
        self.assertEqual(outcome.coordinator_state, "HOLD")
        self.assertEqual(coord_store.state, "HOLD")
        self.assertEqual(app_calls, [])
        self.assertFalse(
            any(r == "/github/v6/lease/acquire" for r, _ in coord_store.calls)
        )
        self.assertTrue(summary_lines)
        self.assertEqual(pr.reviews, [])

    def test_new_head_checks_old_writer_before_entering_reconciliation(self) -> None:
        from unittest.mock import patch

        for case, expected in (
            ("missing dispatch", "unresolved_durable_hold"),
            ("wrong prompt digest", "unresolved_durable_hold"),
            ("conflicting dispatch", "unresolved_durable_hold"),
            ("wrong attempt count", "unresolved_durable_hold"),
            ("missing plan part", "unresolved_durable_hold"),
            ("missing plan", "unresolved_durable_hold"),
            ("owner epoch mismatch", "unresolved_durable_hold"),
            ("uncleared writer", "v6_lease_hold"),
        ):
            with self.subTest(case=case):
                now = 1_764_200_000.0
                pr = _SimulatedPRSurface(head_sha=HEAD_B)
                store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
                store.state = "HOLD"
                store.last_reason_code = "v6_lease_hold"
                store.token_cleared = case != "uncleared writer"
                store.generation = store.lease_epoch = 1
                store.owner_head_sha = HEAD_A
                store.live_head_sha = HEAD_B
                owner = _make_owner_record(slot_key=store.slot_key)
                store.owner_comment_id = pr.add_comment(format_v6_record_marker(owner))[
                    "id"
                ]
                hold = DurableHoldRecord(
                    record_id="old-hold",
                    operation_id=owner.operation_id,
                    slot_key=store.slot_key,
                    generation=1,
                    lease_epoch=2 if case == "owner epoch mismatch" else 1,
                    pr_head_sha=HEAD_A,
                    held_at=owner.acquired_at,
                    reason_code="v6_batch_incomplete_coverage",
                    missing_evidence=(
                        "batch_attempt:old:attempt:1:calls:1:status:partial",
                    ),
                )
                pr.add_comment(format_v6_record_marker(hold))
                plan = BatchPlanRecord(
                    record_id="old-plan",
                    operation_id=owner.operation_id,
                    base_sha="0" * 40,
                    merge_base_sha="0" * 40,
                    pr_head_sha=HEAD_A,
                    inventory_sha256="d" * 64,
                    policy_digest="e" * 64,
                    configuration_digest="f" * 64,
                    batches=(
                        {
                            "batch_id": "old",
                            "primary_hunk_ids": ["hunk"],
                        },
                    ),
                    max_provider_calls=3,
                )
                plan_sha = canonical_sha256(record_to_dict(plan))
                if case == "missing plan part":
                    _, _, manifest = _split_batch_plan_into_parts(
                        plan, input_digest="1234abcd1234"
                    )
                    pr.add_comment(format_v6_record_marker(manifest))
                elif case != "missing plan":
                    pr.add_comment(format_v6_record_marker(plan))
                if case != "missing dispatch":
                    dispatch = BatchDispatchRecord(
                        record_id="old-dispatch",
                        operation_id=owner.operation_id,
                        generation=1,
                        batch_id="old",
                        attempt=1,
                        plan_sha256=plan_sha,
                        prompt_sha256="f" * 64
                        if case == "wrong prompt digest"
                        else canonical_sha256(dict(plan.batches[0])),
                    )
                    pr.add_comment(format_v6_record_marker(dispatch))
                    if case == "conflicting dispatch":
                        pr.add_comment(
                            format_v6_record_marker(
                                replace(dispatch, prompt_sha256="f" * 64)
                            )
                        )
                attempt = BatchAttemptRecord(
                    record_id="old-attempt",
                    operation_id=owner.operation_id,
                    batch_id="old",
                    attempt=1,
                    plan_sha256=plan_sha,
                    status="partial",
                    provider_calls=2 if case == "wrong attempt count" else 1,
                    diagnostic=hold.reason_code,
                )
                pr.add_comment(format_v6_record_marker(attempt))
                runner = V6PilotRunner(
                    coordinator=V6CoordinatorClient(
                        base_url="https://coordinator.invalid",
                        oidc_token_provider=lambda: "fixture",
                        opener=store.opener,
                        clock=lambda: now,
                    ),
                    workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                    app_transport_factory=lambda _: self.fail(
                        "unexpected writer acquisition"
                    ),
                    clock=lambda: now,
                )
                config = V6PilotRunConfig(
                    provider="local-ollama",
                    model="qwen3.5:4b",
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_B,
                    operation_id="new-review",
                    analyze_fresh_pr=True,
                    workflow_operation=WorkflowOperation(
                        HEAD_B, "review", lambda: None
                    ),
                )
                with patch.object(
                    runner,
                    "_analyze_read_only",
                    side_effect=lambda _config, *, held_publication: held_publication,
                ) as analyze:
                    out = runner.run(config)
                analyze.assert_called_once()
                self.assertEqual(
                    (out.status, out.diagnostic, out.model_calls_started),
                    ("hold", expected, 0),
                )
                assert out.takeover_reconciliation is not None
                if case != "uncleared writer":
                    self.assertIsNone(
                        out.takeover_reconciliation.prior_analysis_hold_comment_id
                    )
                self.assertEqual(
                    [path for path, _ in store.calls], ["/github/v6/lease/status"]
                )
                self.assertEqual(pr.reviews, [])

    def test_clean_exit_writes_receipt_before_release_then_gate2_clean_receipts(
        self,
    ) -> None:
        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        unresolved = _make_unresolved(operation_id="op-clean")
        pr.add_comment(format_v6_record_marker(unresolved), is_app=True)

        events: list[str] = []
        orig_app = pr.handle_app
        orig_opener = coord_store.opener

        def trace_app(call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
            if call["method"] == "POST":
                body_str = str((call.get("body") or {}).get("body", ""))
                if "reviewsensei:v6:owner:v1" in body_str:
                    events.append("post_owner")
                elif "reviewsensei:v6:intent:v1" in body_str:
                    events.append("post_intent")
                elif "reviewsensei:v6:receipt:v1" in body_str:
                    events.append("post_receipt")
                elif "/reviews" in call["path"]:
                    events.append("post_review")
            return orig_app(call)

        def trace_coord(req: Any, timeout: float | None = None) -> _FakeUrllibResponse:
            events.append(f"coord:{urlsplit(req.full_url).path.rsplit('/', 1)[-1]}")
            return orig_opener(req, timeout=timeout)

        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-jwt-token",
                opener=trace_coord,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(trace_app),
            clock=lambda: now,
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-clean",
                run_id=5002,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
            )
        )
        self.assertEqual(outcome.status, "completed")
        self.assertTrue(outcome.lease_released)
        self.assertEqual(outcome.coordinator_state, "IDLE")

        # Strict ordering: post_owner -> post_intent -> post_review -> post_receipt BEFORE coord:release -> coord:complete-reconcile!
        self.assertLess(events.index("post_owner"), events.index("post_intent"))
        self.assertLess(events.index("post_intent"), events.index("post_review"))
        self.assertLess(events.index("post_review"), events.index("post_receipt"))
        self.assertLess(events.index("post_receipt"), events.index("coord:release"))
        self.assertLess(
            events.index("coord:release"), events.index("coord:complete-reconcile")
        )

        # Intent written MUST have generation + target_location!
        intents = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, WriteIntentRecord)
        ]
        self.assertEqual(len(intents), 1)
        self.assertEqual(intents[0].generation, 1)
        self.assertEqual(
            intents[0].target_location,
            f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )

        # Verify Gate 2 clean_receipts evidence referenced the created owner/intent/receipt comments.
        recon_calls = [
            p
            for r, p in coord_store.calls
            if r == "/github/v6/lease/complete-reconcile"
        ]
        self.assertEqual(len(recon_calls), 1)
        self.assertEqual(recon_calls[0]["reconciliation_outcome"], "clean_receipts")
        ev = recon_calls[0]["reconciliation_evidence"]
        self.assertEqual(ev["old_generation"], 1)
        self.assertEqual(len(ev["intent_resolutions"]), 1)
        self.assertEqual(ev["intent_resolutions"][0]["resolution"], "receipt_present")

    def test_two_gate_422_rejection_writes_non_submission_proof_and_successor_publishes_once(
        self,
    ) -> None:
        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        unresolved = _make_unresolved(operation_id="op-422")
        pr.add_comment(format_v6_record_marker(unresolved), is_app=True)

        reject_next_review = True
        summary: list[str] = []

        def app_422_first_time(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            nonlocal reject_next_review
            if (
                reject_next_review
                and call["method"] == "POST"
                and f"/pulls/{PR_NUMBER}/reviews" in call["path"]
            ):
                reject_next_review = False
                return (
                    422,
                    {"X-RateLimit-Remaining": "4990"},
                    {"message": "Unprocessable Entity"},
                )
            return pr.handle_app(call)

        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )
        runner = V6PilotRunner(
            coordinator=coord_client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(app_422_first_time),
            clock=lambda: now,
        )
        first_run = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-422",
                run_id=5002,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                step_summary_sink=summary.append,
            )
        )
        self.assertEqual(first_run.status, "hold")
        self.assertEqual(first_run.diagnostic, "definitive_github_rejection_422")
        self.assertEqual(coord_store.state, "RECONCILING")
        self.assertTrue(coord_store.token_cleared)
        proofs = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, NonSubmissionProofRecord)
        ]
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0].schema, NON_SUBMISSION_SCHEMA)
        self.assertEqual(proofs[0].proof_kind, "definitive_github_rejection")
        self.assertEqual(proofs[0].http_status, 422)
        proof_id = next(
            c["id"]
            for c in pr.comments
            if proofs[0] in extract_v6_record_markers(c["body"])
        )
        self.assertEqual(
            first_run.to_dict()["non_submission_proof_comment_id"], proof_id
        )
        self.assertEqual(first_run.to_dict()["missing_evidence"], [])
        self.assertIn(
            f"non_submission_proof_comment_id: {proof_id}", "\n".join(summary)
        )
        self.assertNotIn("missing_evidence:", "\n".join(summary))
        self.assertEqual(pr.reviews, [])

        # Successor takes over from RECONCILING -> Gate 2 (proved_not_submitted) -> IDLE -> acquires Gen 2 -> publishes ONCE -> Gate 1 + Gate 2 -> IDLE!
        second_run = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-422",
                run_id=5002,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
            )
        )
        self.assertEqual(second_run.status, "completed")
        self.assertTrue(second_run.lease_released)
        self.assertEqual(second_run.coordinator_state, "IDLE")
        self.assertEqual(second_run.generation, 2)
        self.assertEqual(len(pr.reviews), 1)
        assert second_run.takeover_reconciliation is not None
        self.assertEqual(
            second_run.takeover_reconciliation.reconciliation_outcome,
            "proved_not_submitted",
        )
        ledger = [
            r
            for comment in pr.comments
            for r in extract_v6_record_markers(comment["body"])
        ]
        review_path = f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
        self.assertEqual(
            _completed_review_id(ledger, unresolved, review_path), pr.reviews[0]["id"]
        )
        self.assertIsNone(
            _completed_review_id(
                [r for r in ledger if not isinstance(r, NonSubmissionProofRecord)],
                unresolved,
                review_path,
            )
        )

    def test_two_gate_ledger_and_coordinator_client_validation(self) -> None:
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        intent_ext = WriteIntentRecord(
            record_id="intent:ext:1",
            operation_id="op-ext",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256="1" * 64,
            target_digest="t1",
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        non_sub = NonSubmissionProofRecord(
            record_id="ns:ext:1",
            slot_key=slot_key,
            generation=1,
            operation_id="op-ext",
            pr_head_sha=HEAD_A,
            proof_kind="pre_dispatch_terminal_abort",
            payload_sha256="1" * 64,
            recorded_at="2026-11-27T00:00:00Z",
            http_status=None,
            diagnostic="preflight_aborted-->test",
        )
        for rec in (intent_ext, non_sub):
            marker = format_v6_record_marker(rec)
            self.assertNotIn("-->", marker[:-4])
            self.assertEqual(parse_v6_record_marker(marker), rec)
            self.assertEqual(extract_v6_record_markers(marker, strict=True), (rec,))

        with self.assertRaises(Exception):
            WriteIntentRecord(
                record_id="bad-gen",
                operation_id="op",
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                effect_kind="pr_review_publish",
                payload_sha256="1" * 64,
                target_digest="t1",
                generation=0,
            )
        with self.assertRaises(Exception):
            WriteIntentRecord(
                record_id="bad-loc",
                operation_id="op",
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                effect_kind="pr_review_publish",
                payload_sha256="1" * 64,
                target_digest="t1",
                target_location="/bad\nline",
            )

        now = 1_764_200_000.0
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now)
        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )
        with self.assertRaises(V6CoordinatorError):
            coord_client.complete_reconcile(
                slot_key=slot_key,
                generation=1,
                reconciliation_outcome="clean_receipts",
                reconciliation_evidence={
                    "old_generation": 1,
                    "intent_resolutions": [
                        {
                            "operation_id": "op-1",
                            "intent_comment_id": 101,
                            "resolution": "receipt_present",
                        }
                    ],
                },
            )
        with self.assertRaises(V6CoordinatorError):
            coord_client.complete_reconcile(
                slot_key=slot_key,
                generation=1,
                reconciliation_outcome="adopted_missing_receipt",
                reconciliation_evidence={
                    "old_generation": 1,
                    "intent_resolutions": [
                        {
                            "operation_id": "op-1",
                            "intent_comment_id": 101,
                            "resolution": "adopted_effect",
                        }
                    ],
                },
            )
        with self.assertRaises(V6CoordinatorError) as bad_eff_kind:
            coord_client.complete_reconcile(
                slot_key=slot_key,
                generation=1,
                reconciliation_outcome="adopted_missing_receipt",
                reconciliation_evidence={
                    "old_generation": 1,
                    "intent_resolutions": [
                        {
                            "operation_id": "op-1",
                            "intent_comment_id": 101,
                            "resolution": "adopted_effect",
                            "native_effect_kind": "pr_review_publish",
                            "native_effect_id": 5001,
                        }
                    ],
                },
            )
        self.assertEqual(
            bad_eff_kind.exception.diagnostic,
            "v6_lease_reconciliation_evidence_invalid",
        )

        # Mismatched review commit_id must fail Worker verification -> HOLD.
        pr_mismatch = _SimulatedPRSurface(head_sha=HEAD_A)
        mismatch_payload_sha = canonical_sha256({"body": "mismatch"})
        mismatch_intent = WriteIntentRecord(
            record_id="intent:op-mismatch:1",
            operation_id="op-mismatch",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=mismatch_payload_sha,
            target_digest="t-mismatch",
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        mismatch_ic = pr_mismatch.add_comment(
            format_v6_record_marker(mismatch_intent), is_app=True
        )
        pr_mismatch.add_review(
            f"Wrong head review\n{_effect_tag('op-mismatch', mismatch_payload_sha)}",
            commit_id=HEAD_B,
            review_id=5099,
        )
        mismatch_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_mismatch)
        mismatch_store.state = "RECONCILING"
        mismatch_store.generation = 1
        mismatch_store.lease_epoch = 1
        mismatch_store.token_cleared = True
        mismatch_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=mismatch_store.opener,
            clock=lambda: now,
        )
        with self.assertRaises(V6CoordinatorError) as bad_head_rev:
            mismatch_client.complete_reconcile(
                slot_key=slot_key,
                generation=1,
                reconciliation_outcome="adopted_missing_receipt",
                reconciliation_evidence={
                    "old_generation": 1,
                    "intent_resolutions": [
                        {
                            "operation_id": "op-mismatch",
                            "intent_comment_id": mismatch_ic["id"],
                            "resolution": "adopted_effect",
                            "native_effect_kind": "pull_request_review",
                            "native_effect_id": 5099,
                        }
                    ],
                },
            )
        self.assertEqual(
            bad_head_rev.exception.diagnostic,
            "v6_lease_reconciliation_evidence_invalid",
        )
        self.assertEqual(mismatch_store.state, "HOLD")
        with self.assertRaises(V6CoordinatorError):
            coord_client.complete_reconcile(
                slot_key=slot_key,
                generation=1,
                reconciliation_outcome="proved_not_submitted",
                reconciliation_evidence={
                    "old_generation": 1,
                    "intent_resolutions": [
                        {
                            "operation_id": "op-1",
                            "intent_comment_id": 101,
                            "resolution": "proved_not_submitted",
                        }
                    ],
                },
            )

    def test_capabilities_wire_parity_and_slot_state_error_parsing(self) -> None:
        """Client and simulated coordinator share v6 capability rules and parse string/dict slot_state."""

        from types import MappingProxyType
        from urllib.request import Request

        self.assertEqual(
            review_sensei_github.ALLOWED_V6_CAPABILITIES, ALLOWED_V6_CAPABILITIES
        )
        self.assertEqual(
            review_sensei_github.ALLOWED_V6_PERMISSION_NAMES,
            ALLOWED_V6_PERMISSION_NAMES,
        )
        self.assertEqual(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-default",
            ).capabilities,
            ("review_publish",),
        )

        now = 1_764_200_000.0
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now)
        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )

        # Client rejects legacy scope strings and malformed mappings before sending HTTP.
        for bad_caps in (
            ("pull_requests:write",),
            ("pull_requests:write", "issues:write"),
            ("review_publish", "review_publish"),
            (),
            {},
            {"pull_requests": "admin"},
            {"unknown_perm": "read"},
            "review_publish",
        ):
            with self.assertRaises(V6CoordinatorError) as bad_ctx:
                coord_client.acquire(
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    capabilities=bad_caps,  # type: ignore[arg-type]
                )
            self.assertEqual(bad_ctx.exception.diagnostic, "broker_capability_invalid")
        self.assertEqual(coord_store.calls, [])

        # Simulated coordinator store independently enforces the same capability wire contract.
        raw_req = Request(
            "https://coordinator.invalid/github/v6/lease/acquire",
            data=json.dumps(
                {
                    "pull_request": PR_NUMBER,
                    "head_sha": HEAD_A,
                    "capabilities": ["pull_requests:write"],
                }
            ).encode("utf-8"),
            method="POST",
        )
        with self.assertRaises(HTTPError) as store_bad:
            coord_store.opener(raw_req)
        self.assertEqual(store_bad.exception.code, 400)
        parsed_err = V6CoordinatorClient._parse_http_error(
            store_bad.exception, correlation_id=None
        )
        self.assertEqual(parsed_err.error, "broker_capability_invalid")
        self.assertEqual(parsed_err.diagnostic, "broker_capability_invalid")
        self.assertEqual(parsed_err.slot_state, MappingProxyType({"state": "IDLE"}))

        # Client + store accept both v6 capability list and GitHub permission mapping.
        grant_list = coord_client.acquire(
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            capabilities=("review_publish",),
            operation_id="op-list",
        )
        self.assertEqual(grant_list.generation, 1)
        self.assertEqual(coord_store.calls[-1][1]["capabilities"], ["review_publish"])

        map_store = _SimulatedCoordinatorStore(clock=lambda: now)
        map_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=map_store.opener,
            clock=lambda: now,
        )
        grant_map = map_client.acquire(
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            capabilities={"contents": "read", "pull_requests": "write"},
            operation_id="op-map",
        )
        self.assertEqual(grant_map.generation, 1)
        self.assertEqual(
            map_store.calls[-1][1]["capabilities"],
            {"contents": "read", "pull_requests": "write"},
        )

        # String slot_state ("HOLD") from real Worker diagnosticResponse normalizes cleanly.
        hold_store = _SimulatedCoordinatorStore(clock=lambda: now)
        hold_store.state = "HOLD"
        hold_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=hold_store.opener,
            clock=lambda: now,
        )
        with self.assertRaises(V6CoordinatorError) as hold_ctx:
            hold_client.acquire(
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                capabilities=("review_publish",),
            )
        self.assertIsNotNone(hold_ctx.exception.slot_state)
        assert hold_ctx.exception.slot_state is not None
        self.assertEqual(hold_ctx.exception.slot_state["state"], "HOLD")
        self.assertEqual(
            hold_ctx.exception.slot_state, MappingProxyType({"state": "HOLD"})
        )

        # Dict slot_state backwards compatibility remains intact.
        dict_err = HTTPError(
            "https://coordinator.invalid",
            409,
            "v6_lease_hold",
            {},  # type: ignore[arg-type]
            io.BytesIO(
                json.dumps(
                    {
                        "error": "v6_lease_hold",
                        "diagnostic": {"code": "v6_lease_hold"},
                        "slot_state": {
                            "slot_key": hold_store.slot_key,
                            "state": "HOLD",
                        },
                    }
                ).encode("utf-8")
            ),
        )
        parsed_dict_err = V6CoordinatorClient._parse_http_error(
            dict_err, correlation_id=None
        )
        assert parsed_dict_err.slot_state is not None
        self.assertEqual(parsed_dict_err.slot_state["state"], "HOLD")
        self.assertEqual(parsed_dict_err.slot_state["slot_key"], hold_store.slot_key)

    def test_fresh_pr_initial_result_loader_persists_result_before_intent_and_reports_one_model_call(
        self,
    ) -> None:
        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )
        loader_calls = 0

        def _load_initial() -> tuple[list[dict[str, Any]], list[str]]:
            nonlocal loader_calls
            loader_calls += 1
            return (
                [
                    {
                        "path": "src/app.py",
                        "line": 10,
                        "body": "Initial fresh-PR finding.",
                    }
                ],
                ["diff_sha256:" + ("e" * 64)],
            )

        runner = V6PilotRunner(
            coordinator=coord_client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-fresh-1",
                run_id=5002,
                workflow_sha=WORKFLOW_SHA,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=_load_initial,
            )
        )
        self.assertEqual(loader_calls, 1)
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(outcome.model_calls_started, 1)
        self.assertTrue(outcome.lease_released)
        self.assertEqual(outcome.coordinator_state, "IDLE")
        assert isinstance(outcome.recovery_outcome, RecoveryCompleted)
        self.assertEqual(outcome.recovery_outcome.model_calls_started, 1)
        self.assertFalse(outcome.recovery_outcome.used_pr_resident_result)
        self.assertEqual(len(pr.reviews), 1)

        schemas_in_order = [
            rec.schema
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
        ]
        self.assertEqual(
            schemas_in_order,
            [
                OWNER_SCHEMA,
                "reviewsensei:v6:unresolved:v1",
                "reviewsensei:v6:intent:v1",
                "reviewsensei:v6:receipt:v1",
            ],
        )

        # CLI --help exits cleanly before GITHUB_TOKEN or network checks.
        with redirect_stdout(io.StringIO()) as help_out:
            with self.assertRaises(SystemExit) as help_exc:
                github_main(["v6-pilot-run", "--help"])
            self.assertEqual(help_exc.exception.code, 0)
        self.assertIn("--initial-findings-json", help_out.getvalue())

    def test_rerun_after_intent_refuses_initial_result_loader_with_zero_model_calls(
        self,
    ) -> None:
        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        unresolved = _make_unresolved(operation_id="op-rerun-1")
        pr.add_comment(format_v6_record_marker(unresolved), is_app=True)
        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )
        grant_1 = coord_client.acquire(
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            capabilities=("review_publish",),
            operation_id="op-rerun-1",
        )
        owner_1 = _make_owner_record(
            slot_key=grant_1.slot_key,
            generation=1,
            lease_epoch=grant_1.lease_epoch,
            reservation_id=grant_1.reservation_id,
            operation_id="op-rerun-1",
            pr_head_sha=HEAD_A,
        )
        owner_1_c = pr.add_comment(format_v6_record_marker(owner_1), is_app=True)
        coord_store.owner_comment_id = owner_1_c["id"]
        intent_1 = WriteIntentRecord(
            record_id="intent:op-rerun-1:1",
            operation_id="op-rerun-1",
            writer_epoch=grant_1.lease_epoch,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=unresolved.payload_sha256,
            target_digest=canonical_sha256(
                {"repo": REPO_ID, "pr": PR_NUMBER, "head": HEAD_A}
            ),
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        pr.add_comment(format_v6_record_marker(intent_1), is_app=True)
        # Simulate crash before review publish (0 reviews landed) and slot drained to RECONCILING -> HOLD.
        coord_client.drain(
            slot_key=grant_1.slot_key,
            expected_generation=1,
            expected_lease_epoch=grant_1.lease_epoch,
            predecessor_anchor_comment_id=owner_1_c["id"],
        )

        def _forbidden_loader() -> tuple[list[dict[str, Any]], list[str]]:
            raise AssertionError("initial_result_loader must NEVER run on rerun")

        runner = V6PilotRunner(
            coordinator=coord_client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )
        hold_outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-rerun-1",
                run_id=6002,
                workflow_sha=WORKFLOW_SHA,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=_forbidden_loader,
            )
        )
        self.assertEqual(hold_outcome.status, "hold")
        self.assertEqual(hold_outcome.model_calls_started, 0)
        self.assertEqual(len(pr.reviews), 0)

        # Also verify direct V6RecoveryEngine.recover_and_publish refuses initial_result_loader
        # when existing_intent is present even if result:v1 is missing.
        pr_missing_res = _SimulatedPRSurface(head_sha=HEAD_A)
        pr_missing_res.add_comment(format_v6_record_marker(intent_1), is_app=True)
        direct_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr_missing_res.handle_wf),
            broker_app_transport=_ScriptedTransport(pr_missing_res.handle_app),
        )
        direct_engine = V6RecoveryEngine(
            direct_client,
            now_fn=lambda: now,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": 2,
                "active_run_id": 6003,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        direct_req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-rerun-1",
            ownership_proof=WriterOwnershipProof(
                operation_id="op-rerun-1",
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                pr_head_sha=HEAD_A,
                writer_epoch=2,
                run_id=6003,
                run_attempt=1,
                verified_by_broker=True,
            ),
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            slot_key=grant_1.slot_key,
            generation=2,
            token_expires_at_ms=int((now + 3600) * 1000),
            initial_result_loader=_forbidden_loader,
        )
        direct_outcome = direct_engine.recover_and_publish(direct_req)
        self.assertEqual(direct_outcome.blocker, "missing_pr_unresolved_result")
        self.assertTrue(direct_outcome.zero_model_calls_started)

        # If target_result_record_id already exists on the PR (even if head mismatch triggers
        # missing_pr_unresolved_result), initial_result_loader MUST NOT be invoked.
        pr_colliding_res = _SimulatedPRSurface(head_sha=HEAD_A)
        colliding_result = UnresolvedResultRecord(
            record_id=f"result:op-collide-1:{HEAD_A[:12]}",
            operation_id="op-collide-1",
            pr_head_sha=HEAD_B,
            payload_sha256=unresolved.payload_sha256,
            findings_payload=unresolved.findings_payload,
            required_evidence_digests=(),
        )
        pr_colliding_res.add_comment(
            format_v6_record_marker(colliding_result), is_app=True
        )
        collide_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr_colliding_res.handle_wf),
            broker_app_transport=_ScriptedTransport(pr_colliding_res.handle_app),
        )
        collide_engine = V6RecoveryEngine(
            collide_client,
            now_fn=lambda: now,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": 2,
                "active_run_id": 6003,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        collide_req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-collide-1",
            ownership_proof=WriterOwnershipProof(
                operation_id="op-collide-1",
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                pr_head_sha=HEAD_A,
                writer_epoch=2,
                run_id=6003,
                run_attempt=1,
                verified_by_broker=True,
            ),
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            slot_key=grant_1.slot_key,
            generation=2,
            token_expires_at_ms=int((now + 3600) * 1000),
            initial_result_loader=_forbidden_loader,
        )
        collide_outcome = collide_engine.recover_and_publish(collide_req)
        self.assertEqual(collide_outcome.blocker, "missing_pr_unresolved_result")
        self.assertTrue(collide_outcome.zero_model_calls_started)

    def test_same_run_lost_reply_after_fresh_analysis_reconciles_to_idle(self) -> None:
        now = 1_700_050_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        client = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run1",
            opener=coord.opener,
            clock=lambda: now,
        )

        findings = ({"path": "src/app.py", "line": 4, "body": "Bounds check"},)
        loader_calls = 0

        def _initial_loader() -> tuple[tuple[dict[str, Any], ...], tuple[str, ...]]:
            nonlocal loader_calls
            loader_calls += 1
            return findings, ("ev-diff-lost-reply",)

        dropped_once = False

        def _app_with_lost_reply(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            nonlocal dropped_once
            if (
                call["method"] == "POST"
                and call["path"] == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
                and not dropped_once
            ):
                dropped_once = True
                status, headers, body = pr.handle_app(call)
                assert status in (200, 201) and body is not None
                pr.reviews[-1].pop("performed_via_github_app")
                raise GitHubHTTPTransientError("simulated dropped HTTP reply")
            return pr.handle_app(call)

        runner = V6PilotRunner(
            coordinator=client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(
                _app_with_lost_reply
            ),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord.lease_epoch,
                "active_run_id": 5002,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-lost-reply-same-run",
                run_id=5002,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                initial_result_loader=_initial_loader,
            )
        )
        self.assertTrue(dropped_once)
        self.assertEqual(loader_calls, 1)
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(outcome.coordinator_state, "IDLE")
        self.assertTrue(outcome.lease_released)
        self.assertEqual(outcome.model_calls_started, 1)
        self.assertIsInstance(outcome.recovery_outcome, RecoveryCompleted)
        assert isinstance(outcome.recovery_outcome, RecoveryCompleted)
        self.assertTrue(outcome.recovery_outcome.reconciled_from_existing_effect)
        self.assertTrue(outcome.recovery_outcome.reconciled_after_lost_write)
        self.assertEqual(outcome.to_dict()["reconciled_after_lost_write"], True)
        self.assertEqual(len(pr.reviews), 1)
        receipts = [
            rec
            for comment in pr.comments
            for rec in extract_v6_record_markers(comment["body"], strict=True)
            if isinstance(rec, CompletionReceiptRecord)
            and rec.operation_id == "op-lost-reply-same-run"
        ]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0].github_effect_id, pr.reviews[0]["id"])
        self.assertNotIn("performed_via_github_app", pr.reviews[0])
        intent_records = [
            (comment, rec)
            for comment in pr.comments
            for rec in extract_v6_record_markers(comment["body"])
            if isinstance(rec, WriteIntentRecord)
            and rec.operation_id == receipts[0].operation_id
        ]
        self.assertEqual(len(intent_records), 1)
        intent_comment, intent = intent_records[0]
        self.assertEqual(intent_comment["performed_via_github_app"]["id"], APP_ID)
        self.assertEqual(intent.payload_sha256, receipts[0].payload_sha256)
        self.assertEqual(intent.writer_epoch, receipts[0].writer_epoch)

    def test_mixed_adopted_effect_and_proved_not_submitted_passes_gate2_and_rejects_hold(
        self,
    ) -> None:
        now = 1_700_060_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        client = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run2",
            opener=coord.opener,
            clock=lambda: now,
        )

        # Simulate crashed Gen 1 ACTIVE slot with 1 adopted review + 1 proved_not_submitted intent.
        coord.state = "ACTIVE"
        coord.generation = 1
        coord.lease_epoch = 1
        coord.reservation_id = "res-1-1"
        coord.owner_head_sha = HEAD_A
        coord.owner_run_id = "5001"
        coord.owner_run_attempt = 1

        owner1 = _make_owner_record(
            slot_key=coord.slot_key,
            generation=1,
            lease_epoch=1,
            operation_id="op-gen1-a",
            pr_head_sha=HEAD_A,
        )
        owner_comment = pr.add_comment(format_v6_record_marker(owner1), is_app=True)
        coord.owner_comment_id = owner_comment["id"]

        sha_a = canonical_sha256(({"path": "a.py", "line": 1, "body": "A"},))
        sha_b = canonical_sha256(({"path": "b.py", "line": 2, "body": "B"},))
        intent_a = WriteIntentRecord(
            record_id="intent:op-gen1-a:1",
            operation_id="op-gen1-a",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=sha_a,
            target_digest=canonical_sha256({"pr": PR_NUMBER, "op": "a"}),
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        intent_a_comment = pr.add_comment(
            format_v6_record_marker(intent_a), is_app=True
        )
        review_a = pr.add_review(
            f"Adopted review\n{_effect_tag('op-gen1-a', sha_a)}",
            commit_id=HEAD_A,
            is_app=True,
        )

        intent_b = WriteIntentRecord(
            record_id="intent:op-gen1-b:1",
            operation_id="op-gen1-b",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=sha_b,
            target_digest=canonical_sha256({"pr": PR_NUMBER, "op": "b"}),
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        intent_b_comment = pr.add_comment(
            format_v6_record_marker(intent_b), is_app=True
        )
        proof_b = NonSubmissionProofRecord(
            record_id="nonsub:op-gen1-b:1",
            slot_key=coord.slot_key,
            generation=1,
            operation_id="op-gen1-b",
            pr_head_sha=HEAD_A,
            proof_kind="definitive_github_rejection",
            payload_sha256=sha_b,
            recorded_at="2026-11-27T00:05:00Z",
            http_status=422,
            diagnostic="definitive_github_rejection_422",
        )
        proof_b_comment = pr.add_comment(format_v6_record_marker(proof_b), is_app=True)

        # Adding an unproved intent C -> ambiguous_hold must fail closed to HOLD
        sha_c = canonical_sha256(({"path": "c.py", "line": 3, "body": "C"},))
        intent_c = WriteIntentRecord(
            record_id="intent:op-gen1-c:1",
            operation_id="op-gen1-c",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=sha_c,
            target_digest=canonical_sha256({"pr": PR_NUMBER, "op": "c"}),
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        intent_c_comment = pr.add_comment(
            format_v6_record_marker(intent_c), is_app=True
        )

        client.drain(
            slot_key=coord.slot_key,
            expected_generation=1,
            expected_lease_epoch=1,
            predecessor_anchor_comment_id=owner_comment["id"],
        )
        with self.assertRaises(V6CoordinatorError):
            client.complete_reconcile(
                slot_key=coord.slot_key,
                generation=1,
                reconciliation_outcome="adopted_missing_receipt",
                reconciliation_evidence={
                    "old_generation": 1,
                    "old_owner_comment_id": owner_comment["id"],
                    "intent_resolutions": [
                        {
                            "operation_id": "op-gen1-a",
                            "intent_comment_id": intent_a_comment["id"],
                            "resolution": "adopted_effect",
                            "native_effect_kind": "pull_request_review",
                            "native_effect_id": review_a["id"],
                        },
                        {
                            "operation_id": "op-gen1-b",
                            "intent_comment_id": intent_b_comment["id"],
                            "resolution": "proved_not_submitted",
                            "proof_comment_id": proof_b_comment["id"],
                        },
                        {
                            "operation_id": "op-gen1-c",
                            "intent_comment_id": intent_c_comment["id"],
                            "resolution": "ambiguous_hold",
                        },
                    ],
                },
                anchor_comment_id=owner_comment["id"],
                head_sha=HEAD_A,
            )
        self.assertEqual(coord.state, "HOLD")

        # Remove ambiguous intent C, restore RECONCILING, and verify read_only_engine + complete_reconcile reach IDLE
        pr.comments.remove(intent_c_comment)
        coord.state = "RECONCILING"
        coord.last_reason_code = None

        ro_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(pr.handle_app),
        )
        ro_engine = V6RecoveryEngine(ro_client, now_fn=lambda: now)
        recon = ro_engine.reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=coord.slot_key,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            old_generation=1,
            old_lease_epoch=1,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            operation_id="op-gen1-a",
        )
        self.assertEqual(recon.reconciliation_outcome, "adopted_missing_receipt")
        self.assertEqual(len(recon.adopted_effects), 1)
        self.assertEqual(len(recon.unsubmitted_intents), 1)
        assert recon.reconciliation_evidence is not None
        comp = client.complete_reconcile(
            slot_key=coord.slot_key,
            generation=1,
            reconciliation_outcome=recon.reconciliation_outcome,
            reconciliation_evidence=recon.reconciliation_evidence,
            anchor_comment_id=owner_comment["id"],
            head_sha=HEAD_A,
        )
        self.assertEqual(comp.state, "IDLE")
        self.assertEqual(coord.state, "IDLE")

    def test_default_operation_id_and_cli_override_invariants(self) -> None:
        from unittest import mock

        from review_sensei_github.v6_pilot_runner import V6PilotRunOutcome

        from review_sensei.errors import ReviewInputError

        op1 = default_v6_operation_id(
            repository_id=REPO_ID, pull_request=PR_NUMBER, head_sha=HEAD_A
        )
        op2 = default_v6_operation_id(
            repository_id=REPO_ID, pull_request=PR_NUMBER, head_sha=HEAD_A
        )
        op_b = default_v6_operation_id(
            repository_id=REPO_ID, pull_request=PR_NUMBER, head_sha=HEAD_B
        )
        self.assertEqual(
            op1, f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        )
        self.assertEqual(op1, op2)
        self.assertNotEqual(op1, op_b)

        cfg_no_transport = V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=op1,
            analyze_fresh_pr=True,
            policy_commit=HEAD_B,
        )
        with self.assertRaises(ReviewInputError) as missing_tok:
            _build_initial_result_loader(
                cfg_no_transport, workflow_token_transport=None
            )
        self.assertEqual(missing_tok.exception.diagnostic, "v6_missing_github_token")

        wf_transport = _ScriptedTransport(lambda _call: (404, {}, {}))
        loader = _build_initial_result_loader(
            cfg_no_transport, workflow_token_transport=wf_transport
        )
        self.assertIsNotNone(loader)
        self.assertEqual(wf_transport.calls, [])
        with mock.patch(
            "review_sensei_github.v6_pilot_runner.run_v6_fresh_pr_analysis",
            return_value=(({"path": "a.py", "line": 1, "body": "x"},), ()),
        ) as fake_analyze:
            assert loader is not None
            loader()
            fake_analyze.assert_called_once()
            self.assertEqual(fake_analyze.call_args.kwargs["policy_commit"], HEAD_B)

        captured_configs: list[V6PilotRunConfig] = []

        def _fake_run_v6_pilot(
            config: V6PilotRunConfig, **_kwargs: Any
        ) -> V6PilotRunOutcome:
            captured_configs.append(config)
            return V6PilotRunOutcome(status="completed", coordinator_state="IDLE")

        with tempfile.TemporaryDirectory() as tmpdir:
            policy_dir = Path(tmpdir) / "policy"
            policy_dir.mkdir()
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "GITHUB_TOKEN": "ghp_test_token",
                        "V6_EXPECTED_POLICY_COMMIT": HEAD_B,
                    },
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    side_effect=_fake_run_v6_pilot,
                ),
                redirect_stdout(io.StringIO()),
            ):
                rc_default = run_v6_pilot_cli(
                    [
                        "--repository",
                        f"{OWNER}/{REPO}",
                        "--repository-id",
                        str(REPO_ID),
                        "--pull-request",
                        str(PR_NUMBER),
                        "--head-sha",
                        HEAD_A,
                        "--run-id",
                        "111",
                        "--run-attempt",
                        "1",
                        "--analyze-fresh-pr",
                        "--policy-root",
                        str(policy_dir),
                        "--provider",
                        "openai-compatible",
                        "--model",
                        "gpt-4o-mini",
                        "--provider-base-url",
                        "https://127.0.0.1:8443/v1",
                        "--allow-custom-endpoint",
                    ]
                )
                rc_override = run_v6_pilot_cli(
                    [
                        "--repository",
                        f"{OWNER}/{REPO}",
                        "--repository-id",
                        str(REPO_ID),
                        "--pull-request",
                        str(PR_NUMBER),
                        "--head-sha",
                        HEAD_A,
                        "--operation-id",
                        "custom-op-id",
                    ]
                )
        self.assertEqual(rc_default, 0)
        self.assertEqual(rc_override, 0)
        self.assertEqual(captured_configs[0].operation_id, op1)
        self.assertTrue(captured_configs[0].analyze_fresh_pr)
        self.assertEqual(captured_configs[0].policy_root, policy_dir)
        self.assertEqual(captured_configs[0].policy_commit, HEAD_B)
        self.assertEqual(captured_configs[0].provider, "openai-compatible")
        self.assertEqual(captured_configs[0].model, "gpt-4o-mini")
        self.assertEqual(
            captured_configs[0].provider_base_url, "https://127.0.0.1:8443/v1"
        )
        self.assertTrue(captured_configs[0].allow_custom_endpoint)
        self.assertEqual(captured_configs[1].operation_id, "custom-op-id")

    def test_format_compare_file_diff_preserves_no_newline_verbatim(self) -> None:
        patch_with_no_nl = (
            "@@ -1 +1 @@\n-old\n\\ No newline at end of file\n+new\n"
            "\\ No newline at end of file"
        )
        reconstructed = _format_compare_file_diff(
            {
                "filename": "a.py",
                "status": "modified",
                "patch": patch_with_no_nl,
            }
        )
        self.assertIn("\\ No newline at end of file\n", reconstructed)

    def test_urllib_transport_rejects_oversized_diff_body(self) -> None:
        class _OversizedResponse:
            status = 200
            headers = {"Content-Type": "text/plain; charset=utf-8"}

            def read(self, n: int = -1) -> bytes:
                size = _MAX_GITHUB_BODY_BYTES + 1 if n < 0 else n
                return b"x" * size

            def __enter__(self) -> _OversizedResponse:
                return self

            def __exit__(self, *args: Any) -> None:
                return None

        transport = UrllibGitHubTransport(
            token="ghp_test_token",
            opener=lambda _req, timeout=None: _OversizedResponse(),
        )
        with self.assertRaises(GitHubResponseTooLargeError) as exc:
            transport.request(
                "GET",
                f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}",
                headers={"Accept": "application/vnd.github.v3.diff"},
            )
        self.assertEqual(exc.exception.diagnostic, "v6_response_too_large")

    def test_review_envelope_rendering_and_malformed_validation(self) -> None:
        from review_sensei.errors import ReviewInputError

        now = 1_700_070_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        client = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run1",
            opener=coord.opener,
            clock=lambda: now,
        )

        # 1. Valid anchored envelope renders review_body and inline comments.
        valid_envelope = (
            {
                "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                "review_body": "Real formatted summary",
                "event": "COMMENT",
                "finding_classification": "external-note",
                "comments": [
                    {"path": "src/a.py", "line": 3, "side": "RIGHT", "body": "Fix"}
                ],
                "findings": [],
                "provider": "openai-compatible",
                "model": "gpt-4o-mini",
                "review_status": "complete",
                "content_digest": "e" * 64,
            },
        )
        runner = V6PilotRunner(
            coordinator=client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord.lease_epoch,
                "active_run_id": 5002,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-envelope-valid",
                run_id=5002,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (valid_envelope, ()),
            )
        )
        self.assertEqual(outcome.status, "completed")
        self.assertIn("Real formatted summary", pr.reviews[-1]["body"])
        self.assertEqual([review["state"] for review in pr.reviews], ["COMMENTED"])
        self.assertIn("v6_batch_findings_unverified", outcome.post_delivery_diagnostics)
        self.assertIsNone(outcome.approval_review_id)

        # 2. Anchored envelope with non-Mapping comments fails closed.
        bad_envelope = (
            {
                "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                "review_body": "Body",
                "event": "COMMENT",
                "comments": ["not-a-mapping"],
            },
        )
        bad_outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-envelope-bad",
                run_id=5002,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (bad_envelope, ()),
            )
        )
        self.assertEqual(bad_outcome.status, "hold")
        self.assertEqual(bad_outcome.diagnostic, "v6_invalid_review_envelope")
        del ReviewInputError  # imported for diagnostic assertion

    def test_simulated_coordinator_requires_native_review_actor_for_adoption(
        self,
    ) -> None:
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: 100, pr=pr)
        coord.generation = 1
        digest = canonical_sha256({"body": "Review"})
        intent = WriteIntentRecord(
            record_id="intent:op-actor:1",
            operation_id="op-actor",
            generation=1,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=digest,
            target_digest=digest,
        )
        anchor = pr.add_comment(format_v6_record_marker(intent))
        review = pr.add_review(
            _effect_tag(intent.operation_id, digest), commit_id=HEAD_A
        )
        evidence = {
            "old_generation": 1,
            "intent_resolutions": [
                {
                    "operation_id": intent.operation_id,
                    "intent_comment_id": anchor["id"],
                    "resolution": "adopted_effect",
                    "native_effect_kind": "pull_request_review",
                    "native_effect_id": review["id"],
                }
            ],
        }
        actor = review["user"]
        for attributed in (True, False):
            for name, user in (
                ("intact", actor),
                ("missing author", None),
                ("missing type", {k: v for k, v in actor.items() if k != "type"}),
                ("different bot", {**actor, "id": BOT_USER_ID + 1}),
            ):
                with self.subTest(attributed=attributed, actor=name):
                    observed = {**review, "user": user}
                    if not attributed:
                        del observed["performed_via_github_app"]
                    if user is None:
                        del observed["user"]
                    pr.reviews = [observed]
                    self.assertEqual(
                        coord._verify_pr_reconciliation_evidence(
                            pr=pr, outcome="adopted_missing_receipt", evidence=evidence
                        ),
                        None
                        if name == "intact"
                        else "v6_lease_reconciliation_evidence_invalid",
                    )

    def test_simulated_coordinator_rejects_empty_resolutions_and_ambiguous_hold(
        self,
    ) -> None:
        now = 1_700_080_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        coord.state = "RECONCILING"
        coord.generation = 1
        coord.lease_epoch = 1
        coord.token_cleared = True

        self.assertEqual(
            coord._verify_pr_reconciliation_evidence(
                pr=pr,
                outcome="adopted_missing_receipt",
                evidence={"old_generation": 1, "intent_resolutions": []},
            ),
            "v6_lease_reconciliation_evidence_invalid",
        )
        self.assertEqual(
            coord._verify_pr_reconciliation_evidence(
                pr=pr,
                outcome="proved_not_submitted",
                evidence={"old_generation": 1, "intent_resolutions": []},
            ),
            "v6_lease_reconciliation_evidence_invalid",
        )

    def test_run_v6_fresh_pr_analysis_splits_oversized_compare_tree_blobs_and_subdivides_hunks(
        self,
    ) -> None:
        import base64
        import hashlib
        from unittest import mock

        from review_sensei.models import ReviewComment, ReviewResult

        base_sha = "1" * 40
        merge_base_sha = "2" * 40
        dir_sha_base = "3" * 40
        dir_sha_head = "4" * 40
        blob_a_base = "5" * 40
        blob_a_head = "6" * 40
        blob_bin_head = "7" * 40
        blob_ren = "8" * 40
        big_lines = [f"line_{i} = {i}" for i in range(60)]
        big_lines_head = [f"line_{i} = {i + 1000}" for i in range(60)]

        blobs = {
            blob_a_base: "\n".join(big_lines).encode("utf-8"),
            blob_a_head: "\n".join(big_lines_head).encode("utf-8"),
            blob_bin_head: b"\x00\x01binary-payload\xff",
            blob_ren: b"renamed content\n",
        }

        def _wf_handler(call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
            path = call["path"]
            headers = call.get("headers") or {}
            if path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}":
                return (
                    200,
                    {},
                    {
                        "state": "open",
                        "title": "Large tree split PR",
                        "head": {"sha": HEAD_A},
                        "base": {"sha": base_sha},
                    },
                )
            if path == f"/repos/{OWNER}/{REPO}/compare/{base_sha}...{HEAD_A}":
                if "v3.diff" in str(headers.get("Accept", "")):
                    raise GitHubResponseTooLargeError()
                raise GitHubResponseTooLargeError()
            if (
                path
                == f"/repos/{OWNER}/{REPO}/compare/{base_sha}...{HEAD_A}?per_page=1"
            ):
                raise AssertionError("page 1 ?per_page=1 must never be retried")
            if (
                path
                == f"/repos/{OWNER}/{REPO}/compare/{base_sha}...{HEAD_A}?per_page=1&page=2"
            ):
                return 200, {}, {"merge_base_commit": {"sha": merge_base_sha}}
            if path == f"/repos/{OWNER}/{REPO}/git/trees/{merge_base_sha}?recursive=1":
                raise GitHubResponseTooLargeError()
            if path == f"/repos/{OWNER}/{REPO}/git/trees/{head_sha_val}?recursive=1":
                raise GitHubResponseTooLargeError()
            if path == f"/repos/{OWNER}/{REPO}/git/trees/{merge_base_sha}":
                return (
                    200,
                    {},
                    {
                        "truncated": False,
                        "tree": [
                            {
                                "path": "src",
                                "type": "tree",
                                "sha": dir_sha_base,
                                "mode": "040000",
                            },
                            {
                                "path": "old_name.txt",
                                "type": "blob",
                                "sha": blob_ren,
                                "mode": "100644",
                            },
                        ],
                    },
                )
            if path == f"/repos/{OWNER}/{REPO}/git/trees/{dir_sha_base}":
                return (
                    200,
                    {},
                    {
                        "truncated": False,
                        "tree": [
                            {
                                "path": "big.py",
                                "type": "blob",
                                "sha": blob_a_base,
                                "mode": "100644",
                            },
                        ],
                    },
                )
            if path == f"/repos/{OWNER}/{REPO}/git/trees/{HEAD_A}":
                return (
                    200,
                    {},
                    {
                        "truncated": False,
                        "tree": [
                            {
                                "path": "src",
                                "type": "tree",
                                "sha": dir_sha_head,
                                "mode": "040000",
                            },
                            {
                                "path": "new_name.txt",
                                "type": "blob",
                                "sha": blob_ren,
                                "mode": "100644",
                            },
                            {
                                "path": "assets.bin",
                                "type": "blob",
                                "sha": blob_bin_head,
                                "mode": "100644",
                            },
                        ],
                    },
                )
            if path == f"/repos/{OWNER}/{REPO}/git/trees/{dir_sha_head}":
                return (
                    200,
                    {},
                    {
                        "truncated": False,
                        "tree": [
                            {
                                "path": "big.py",
                                "type": "blob",
                                "sha": blob_a_head,
                                "mode": "100644",
                            },
                        ],
                    },
                )
            if path.startswith(f"/repos/{OWNER}/{REPO}/git/blobs/"):
                sha = path.rsplit("/", 1)[-1]
                raw = blobs[sha]
                return (
                    200,
                    {},
                    {
                        "sha": sha,
                        "size": len(raw),
                        "encoding": "base64",
                        "content": base64.b64encode(raw).decode("ascii"),
                    },
                )
            if path.startswith(
                (
                    f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments",
                    f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
                    f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/comments",
                )
            ):
                return 200, {}, []
            raise AssertionError(f"unexpected call: {call}")

        head_sha_val = HEAD_A
        review_calls: list[str] = []

        class _FakeService:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                pass

            def review(self, req: Any) -> ReviewResult:
                review_calls.append(req.diff)
                return ReviewResult(
                    summary=f"Batch {len(review_calls)}",
                    comments=(
                        ReviewComment(
                            path="src/big.py",
                            line=2,
                            side="RIGHT",
                            body="Shared finding",
                        ),
                        ReviewComment(
                            path="src/big.py",
                            line=2 + len(review_calls),
                            side="RIGHT",
                            body=f"Batch {len(review_calls)} finding",
                        ),
                    ),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                )

        with (
            mock.patch.dict(
                os.environ, {"OPENAI_COMPATIBLE_API_KEY": "synthetic-gateway"}
            ),
            mock.patch(
                "review_sensei_github.v6_fresh_analysis.ReviewService",
                _FakeService,
            ),
        ):
            payloads, digests = run_v6_fresh_pr_analysis(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                workflow_token_transport=_ScriptedTransport(_wf_handler),
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                provider="openai-compatible",
                model="gpt-4o-mini",
                policy_root=self._gateway_policy(),
                provider_base_url="https://127.0.0.1:8443/v1",
                allow_custom_endpoint=True,
                batch_max_bytes=700,
            )

        self.assertGreater(len(review_calls), 1)
        self.assertEqual(len(payloads), 1)
        envelope = payloads[0]
        self.assertEqual(
            envelope["_v6_review_envelope"], "reviewsensei:v6:review_envelope:v1"
        )
        inv_by_path = {row["path"]: row for row in envelope["file_inventory"]}
        self.assertEqual(inv_by_path["src/big.py"]["disposition"], "text")
        self.assertEqual(inv_by_path["assets.bin"]["disposition"], "binary")
        self.assertEqual(inv_by_path["new_name.txt"]["disposition"], "rename_only")
        # Shared finding across batches must be deduplicated cleanly.
        bodies = [c["body"] for c in envelope["comments"]]
        self.assertEqual(bodies.count("Shared finding"), 1)
        self.assertTrue(digests[0].startswith("diff:sha256:"))
        del hashlib

    def test_partitioned_result_recovery_orphan_hold_and_413_size_refused(self) -> None:
        from review_sensei_github.v6_recovery_ledger import (
            NonSubmissionProofRecord,
            ResultManifestRecord,
            ResultPartRecord,
        )

        now = 1_700_090_000.0
        large_body = "Summary detail " + ("x" * 70_000)
        oversized_envelope = (
            {
                "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                "review_body": large_body,
                "event": "COMMENT",
                "comments": [
                    {"path": "src/a.py", "line": 3, "side": "RIGHT", "body": "Fix"}
                ],
                "findings": [],
                "provider": "openai-compatible",
                "model": "gpt-4o-mini",
                "review_status": "complete",
                "content_digest": "f" * 64,
            },
        )

        # 1. Oversized (>64 KiB) result splits into result-part:v1 + result-manifest:v1
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        client = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run1",
            opener=coord.opener,
            clock=lambda: now,
        )
        runner = V6PilotRunner(
            coordinator=client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord.lease_epoch,
                "active_run_id": 5010,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-partition-1",
                run_id=5010,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (oversized_envelope, ()),
            )
        )
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(len(pr.reviews), 1)
        self.assertLessEqual(len(pr.reviews[0]["body"].encode("utf-8")), 65_536)
        self.assertIn(large_body[:1000], pr.reviews[0]["body"])
        detail_comments = [
            c for c in pr.comments if "## ReviewSensei Detail (" in c["body"]
        ]
        self.assertGreaterEqual(len(detail_comments), 1)
        for dc in detail_comments:
            self.assertLessEqual(len(dc["body"].encode("utf-8")), 65_536)
            self.assertIn(dc["html_url"], pr.reviews[0]["body"])
        self.assertIn(
            large_body[-500:], "\n".join(dc["body"] for dc in detail_comments)
        )
        self.assertIn(
            "<!-- reviewsensei:v6:effect op=op-partition-1 sha256=",
            pr.reviews[0]["body"],
        )
        all_recs = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
        ]
        parts = [r for r in all_recs if isinstance(r, ResultPartRecord)]
        manifests = [r for r in all_recs if isinstance(r, ResultManifestRecord)]
        self.assertGreaterEqual(len(parts), 1)
        self.assertEqual(len(manifests), 1)

        # 2. Cold recovery from partitioned result-part:v1 + result-manifest:v1 (0 model calls)
        pr_cold = _SimulatedPRSurface(head_sha=HEAD_A)
        for c in pr.comments:
            rec_list = extract_v6_record_markers(c["body"], strict=True)
            if any(
                isinstance(r, (ResultPartRecord, ResultManifestRecord))
                for r in rec_list
            ):
                pr_cold.comments.append(dict(c))
        coord_cold = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_cold)
        client_cold = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run2",
            opener=coord_cold.opener,
            clock=lambda: now,
        )
        loader_calls = 0

        def _should_not_run_loader() -> tuple[Any, Any]:
            nonlocal loader_calls
            loader_calls += 1
            return oversized_envelope, ()

        runner_cold = V6PilotRunner(
            coordinator=client_cold,
            workflow_token_transport=_ScriptedTransport(pr_cold.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr_cold.handle_app),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord_cold.lease_epoch,
                "active_run_id": 5011,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        cold_outcome = runner_cold.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-partition-1",
                run_id=5011,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=_should_not_run_loader,
            )
        )
        self.assertEqual(cold_outcome.status, "completed")
        self.assertEqual(loader_calls, 0)
        self.assertEqual(len(pr_cold.reviews), 1)
        self.assertEqual(len(pr_cold.reviews[0]["body"]), len(pr.reviews[0]["body"]))

        # 3. Orphan result-part:v1 without manifest -> HOLD incomplete_partitioned_result_missing_manifest (0 model calls)
        pr_orphan = _SimulatedPRSurface(head_sha=HEAD_A)
        for c in pr.comments:
            rec_list = extract_v6_record_markers(c["body"], strict=True)
            if any(isinstance(r, ResultPartRecord) for r in rec_list):
                pr_orphan.add_comment(c["body"], is_app=True)
        coord_orphan = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_orphan)
        client_orphan = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run3",
            opener=coord_orphan.opener,
            clock=lambda: now,
        )
        runner_orphan = V6PilotRunner(
            coordinator=client_orphan,
            workflow_token_transport=_ScriptedTransport(pr_orphan.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(
                pr_orphan.handle_app
            ),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord_orphan.lease_epoch,
                "active_run_id": 5012,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        orphan_outcome = runner_orphan.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-partition-1",
                run_id=5012,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=_should_not_run_loader,
            )
        )
        self.assertEqual(orphan_outcome.status, "hold")
        self.assertEqual(
            orphan_outcome.diagnostic, "incomplete_partitioned_result_missing_manifest"
        )
        self.assertEqual(loader_calls, 0)

        # 4. HTTP 413 on POST /pulls/{pr}/reviews persists NonSubmissionProofRecord(github_native_review_size_refused)
        pr_413 = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_413 = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_413)
        client_413 = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run4",
            opener=coord_413.opener,
            clock=lambda: now,
        )

        def _app_with_413(call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
            if call["method"] == "POST" and call["path"].endswith("/reviews"):
                return 413, {}, {"message": "Review payload too large"}
            return pr_413.handle_app(call)

        runner_413 = V6PilotRunner(
            coordinator=client_413,
            workflow_token_transport=_ScriptedTransport(pr_413.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(_app_with_413),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord_413.lease_epoch,
                "active_run_id": 5013,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out_413 = runner_413.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-413-refuse",
                run_id=5013,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (oversized_envelope, ()),
            )
        )
        self.assertEqual(out_413.status, "hold")
        self.assertEqual(out_413.diagnostic, "github_native_review_size_refused")
        proofs_413 = [
            rec
            for c in pr_413.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, NonSubmissionProofRecord)
        ]
        self.assertEqual(len(proofs_413), 1)
        self.assertEqual(proofs_413[0].diagnostic, "github_native_review_size_refused")

    def test_strict_comment_only_publisher_and_effect_payload_digest_bound(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_ledger import canonical_sha256

        now = 1_700_095_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        client = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run1",
            opener=coord.opener,
            clock=lambda: now,
        )
        runner = V6PilotRunner(
            coordinator=client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord.lease_epoch,
                "active_run_id": 5020,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        approve_envelope = (
            {
                "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                "review_body": "Should reject non-comment",
                "event": "APPROVE",
                "comments": [],
            },
        )
        out = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-no-approve",
                run_id=5020,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (approve_envelope, ()),
            )
        )
        self.assertEqual(out.status, "hold")
        self.assertEqual(out.diagnostic, "v6_unsupported_review_event")
        intents_bad = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, WriteIntentRecord)
        ]
        self.assertEqual(intents_bad, [])

        # Valid COMMENT envelope binds target_digest to exact canonical_sha256(effect_payload)
        valid_envelope = (
            {
                "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                "review_body": "Bound effect digest",
                "event": "COMMENT",
                "comments": [],
            },
        )
        pr_ok = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_ok = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_ok)
        client_ok = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run2",
            opener=coord_ok.opener,
            clock=lambda: now,
        )
        posted_bodies: list[dict[str, Any]] = []

        def _capture_app(call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
            if call["method"] == "POST" and call["path"].endswith("/reviews"):
                posted_bodies.append(dict(call["body"]))
            return pr_ok.handle_app(call)

        runner_ok = V6PilotRunner(
            coordinator=client_ok,
            workflow_token_transport=_ScriptedTransport(pr_ok.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(_capture_app),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord_ok.lease_epoch,
                "active_run_id": 5021,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        ok_outcome = runner_ok.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-bound-effect",
                run_id=5021,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (valid_envelope, ()),
            )
        )
        self.assertEqual(ok_outcome.status, "completed")
        intents_ok = [
            rec
            for c in pr_ok.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, WriteIntentRecord)
        ]
        self.assertEqual(len(intents_ok), 1)
        self.assertEqual(
            intents_ok[0].target_digest, canonical_sha256(posted_bodies[0])
        )

    def test_pre_publish_head_verifier_blocks_before_post_and_persists_non_submission(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_ledger import NonSubmissionProofRecord

        from review_sensei.errors import ReviewInputError

        now = 1_700_096_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        client = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run1",
            opener=coord.opener,
            clock=lambda: now,
        )
        checks = 0

        def _move_after_intent() -> None:
            nonlocal checks
            checks += 1
            if checks >= 2:
                raise ReviewInputError(
                    "PR head moved mid-run", diagnostic="v6_pr_head_mismatch"
                )

        runner = V6PilotRunner(
            coordinator=client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord.lease_epoch,
                "active_run_id": 5025,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-head-move",
                run_id=5025,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (
                    _make_unresolved(operation_id="op-head-move").findings_payload,
                    (),
                ),
                pre_publish_head_verifier=_move_after_intent,
            )
        )
        self.assertEqual(out.status, "hold")
        self.assertEqual(out.diagnostic, "v6_pr_head_mismatch")
        self.assertEqual(pr.reviews, [])
        proofs = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, NonSubmissionProofRecord)
        ]
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0].proof_kind, "pre_dispatch_terminal_abort")

    def test_head_move_persists_non_submission_proof_and_next_head_completes(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_ledger import (
            NonSubmissionProofRecord,
        )

        from review_sensei.errors import ReviewInputError

        now = 1_700_096_100.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        client = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run1",
            opener=coord.opener,
            clock=lambda: now,
        )
        checks = 0
        pr_state = "open"
        epoch_bump = 0

        def _move_head_after_intent() -> None:
            nonlocal checks
            checks += 1
            if checks >= 2:
                pr.head_sha = HEAD_B
                coord.live_head_sha = HEAD_B
                raise ReviewInputError(
                    "PR head moved mid-run", diagnostic="v6_pr_head_mismatch"
                )

        runner1 = V6PilotRunner(
            coordinator=client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": pr.head_sha,
                "pr_state": pr_state,
                "active_writer_epoch": coord.lease_epoch + epoch_bump,
                "active_run_id": 5026,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out1 = runner1.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-head-move-a",
                run_id=5026,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (
                    _make_unresolved(
                        operation_id="op-head-move-a", head_sha=HEAD_A
                    ).findings_payload,
                    (),
                ),
                pre_publish_head_verifier=_move_head_after_intent,
            )
        )
        self.assertEqual(out1.status, "hold")
        self.assertEqual(out1.diagnostic, "v6_pr_head_mismatch")
        self.assertIsNotNone(out1.recovery_outcome)
        self.assertIsNotNone(out1.recovery_outcome.non_submission_proof_comment_id)
        proofs = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, NonSubmissionProofRecord)
        ]
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0].proof_kind, "pre_dispatch_terminal_abort")
        self.assertEqual(proofs[0].diagnostic, "v6_pr_head_mismatch")
        self.assertEqual(proofs[0].pr_head_sha, HEAD_A)
        self.assertEqual(pr.reviews, [])

        # Subsequent run on HEAD_B cleanly reconciles generation 1 as proved_not_submitted and completes.
        runner2 = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.example",
                oidc_token_provider=lambda: "oidc.jwt.run2",
                opener=coord.opener,
                clock=lambda: now + 5.0,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
            clock=lambda: now + 5.0,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_B,
                "pr_state": "open",
                "active_writer_epoch": coord.lease_epoch,
                "active_run_id": 5027,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out2 = runner2.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_B,
                operation_id="op-head-move-b",
                run_id=5027,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (
                    _make_unresolved(
                        operation_id="op-head-move-b", head_sha=HEAD_B
                    ).findings_payload,
                    (),
                ),
            )
        )
        self.assertEqual(out2.status, "completed")
        self.assertEqual(len(pr.reviews), 1)
        self.assertEqual(pr.reviews[0]["commit_id"], HEAD_B)

        # Negative controls: superseded epoch or closed PR still fails closed even on pre_dispatch_terminal_abort,
        # and verify_writer_ownership without allow_head_mismatch still rejects head mismatch.
        from review_sensei_github.v6_recovery_engine import (
            StaleWriterOwnershipError,
            verify_writer_ownership,
        )
        from review_sensei_github.v6_recovery_ledger import WriterOwnershipProof

        proof_sample = WriterOwnershipProof(
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id="op-ctrl",
            run_id=5099,
            run_attempt=1,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            verified_by_broker=True,
        )
        with self.assertRaises(StaleWriterOwnershipError) as ctx_head:
            verify_writer_ownership(
                proof_sample,
                live_repository_id=REPO_ID,
                live_pull_request=PR_NUMBER,
                live_pr_head_sha=HEAD_B,
                active_writer_epoch=1,
                pr_state="open",
                active_run_id=5099,
                active_run_attempt=1,
                run_status="in_progress",
            )
        self.assertEqual(ctx_head.exception.diagnostic, "v6_stale_writer_head")

        # Superseded epoch during head mismatch must NOT persist NonSubmissionProofRecord.
        pr_sup = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_sup = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_sup)
        sup_checks = 0

        def _move_and_supersede() -> None:
            nonlocal sup_checks, epoch_bump
            sup_checks += 1
            if sup_checks >= 2:
                pr_sup.head_sha = HEAD_B
                coord_sup.live_head_sha = HEAD_B
                epoch_bump = 1
                raise ReviewInputError(
                    "PR head moved and epoch superseded",
                    diagnostic="v6_pr_head_mismatch",
                )

        epoch_bump = 0
        runner_sup = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.example",
                oidc_token_provider=lambda: "oidc.jwt.sup",
                opener=coord_sup.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr_sup.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr_sup.handle_app),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": pr_sup.head_sha,
                "pr_state": "open",
                "active_writer_epoch": coord_sup.lease_epoch + epoch_bump,
                "active_run_id": 5028,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out_sup = runner_sup.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-sup-head",
                run_id=5028,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (
                    _make_unresolved(
                        operation_id="op-sup-head", head_sha=HEAD_A
                    ).findings_payload,
                    (),
                ),
                pre_publish_head_verifier=_move_and_supersede,
            )
        )
        self.assertEqual(out_sup.status, "hold")
        self.assertIsNone(out_sup.recovery_outcome.non_submission_proof_comment_id)
        self.assertEqual(
            [
                rec
                for c in pr_sup.comments
                for rec in extract_v6_record_markers(c["body"], strict=True)
                if isinstance(rec, NonSubmissionProofRecord)
            ],
            [],
        )

        # Closed PR during head mismatch must NOT persist NonSubmissionProofRecord.
        epoch_bump = 0
        pr_closed = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_closed = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_closed)
        closed_checks = 0
        closed_state = "open"

        def _move_and_close() -> None:
            nonlocal closed_checks, closed_state
            closed_checks += 1
            if closed_checks >= 2:
                pr_closed.head_sha = HEAD_B
                coord_closed.live_head_sha = HEAD_B
                closed_state = "closed"
                raise ReviewInputError(
                    "PR moved and closed", diagnostic="v6_pr_head_mismatch"
                )

        runner_closed = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.example",
                oidc_token_provider=lambda: "oidc.jwt.closed",
                opener=coord_closed.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr_closed.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(
                pr_closed.handle_app
            ),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": pr_closed.head_sha,
                "pr_state": closed_state,
                "active_writer_epoch": coord_closed.lease_epoch,
                "active_run_id": 5029,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out_closed = runner_closed.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-closed-head",
                run_id=5029,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                initial_result_loader=lambda: (
                    _make_unresolved(
                        operation_id="op-closed-head", head_sha=HEAD_A
                    ).findings_payload,
                    (),
                ),
                pre_publish_head_verifier=_move_and_close,
            )
        )
        self.assertEqual(out_closed.status, "hold")
        self.assertIsNone(out_closed.recovery_outcome.non_submission_proof_comment_id)
        self.assertEqual(
            [
                rec
                for c in pr_closed.comments
                for rec in extract_v6_record_markers(c["body"], strict=True)
                if isinstance(rec, NonSubmissionProofRecord)
            ],
            [],
        )

    def test_trusted_policy_enforcement_skips_before_coordinator(self) -> None:
        from unittest import mock

        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_calls: list[str] = []

        class _FailIfCalledCoord:
            def status(self, **_kw: Any) -> Any:
                coord_calls.append("status")
                raise AssertionError("coordinator must not be called when skipped")

        runner = V6PilotRunner(
            coordinator=_FailIfCalledCoord(),  # type: ignore[arg-type]
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            pdir = Path(tmpdir)
            (pdir / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: false\n  automatic_reviews: true\n",
                encoding="utf-8",
            )
            out_writes_off = runner.run(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="op-skip-w",
                    policy_root=pdir,
                )
            )
            self.assertEqual(out_writes_off.status, "skipped")
            self.assertEqual(out_writes_off.diagnostic, "v6_policy_writes_disabled")
            self.assertEqual(coord_calls, [])

            (pdir / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  automatic_reviews: false\n",
                encoding="utf-8",
            )
            out_auto_off = runner.run(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="op-skip-a",
                    event=GitHubEventKind.PULL_REQUEST,
                    policy_root=pdir,
                )
            )
            self.assertEqual(out_auto_off.status, "skipped")
            self.assertEqual(
                out_auto_off.diagnostic, "v6_policy_automatic_reviews_disabled"
            )
            self.assertEqual(coord_calls, [])

            # operation_entry: disabled skips even when writes=false & analyze_fresh_pr=True
            (pdir / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  operation_entry: disabled\n  writes: false\n  automatic_reviews: true\n",
                encoding="utf-8",
            )
            out_entry_off = runner.run(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="op-skip-entry",
                    event=GitHubEventKind.PULL_REQUEST,
                    analyze_fresh_pr=True,
                    policy_root=pdir,
                )
            )
            self.assertEqual(out_entry_off.status, "skipped")
            self.assertEqual(
                out_entry_off.diagnostic, "v6_policy_operation_entry_disabled"
            )
            self.assertEqual(coord_calls, [])

            # mentions: false skips reply operations, not explicit issue_comment rescans.
            (pdir / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  mentions: false\n",
                encoding="utf-8",
            )
            out_reply_off = runner.run(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:issue_reply:18",
                    event=GitHubEventKind.ISSUE_COMMENT,
                    effect_kind="issue_reply",
                    effect_endpoint_id="issue_reply",
                    policy_root=pdir,
                )
            )
            self.assertEqual(out_reply_off.status, "skipped")
            self.assertEqual(out_reply_off.diagnostic, "v6_policy_mentions_disabled")
            self.assertEqual(coord_calls, [])

            with self.assertRaises(AssertionError):
                runner.run(
                    V6PilotRunConfig(
                        owner=OWNER,
                        repo=REPO,
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        head_sha=HEAD_A,
                        operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:18",
                        event=GitHubEventKind.ISSUE_COMMENT,
                        effect_kind="pr_review_publish",
                        effect_endpoint_id="pr_review_publish",
                        policy_root=pdir,
                    )
                )
            self.assertEqual(coord_calls, ["status"])
            coord_calls.clear()

            # Non-reply operation on PULL_REQUEST_REVIEW_COMMENT is NOT skipped
            # when mentions=false and does NOT emit an eyes reaction.
            pr_review_on_rc = _SimulatedPRSurface(head_sha=HEAD_A)
            now = 1_764_200_000.0
            coord_store = _SimulatedCoordinatorStore(
                clock=lambda: now, pr=pr_review_on_rc
            )
            coord_client = V6CoordinatorClient(
                base_url="https://coordinator.example",
                oidc_token_provider=lambda: "oidc.jwt.nonreply",
                opener=coord_store.opener,
                clock=lambda: now,
            )
            app_transport_nonreply = _ScriptedTransport(pr_review_on_rc.handle_app)
            nonreply_runner = V6PilotRunner(
                coordinator=coord_client,
                workflow_token_transport=_ScriptedTransport(pr_review_on_rc.handle_wf),
                app_transport_factory=lambda _grant: app_transport_nonreply,
                clock=lambda: now,
            )
            out_nonreply = nonreply_runner.run(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="pr_review_publish",
                    event=GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT,
                    effect_kind="pr_review_publish",
                    effect_endpoint_id="pr_review_publish",
                    workflow_operation=None,
                    run_id=5002,
                    run_attempt=1,
                    workflow_sha=WORKFLOW_SHA,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    policy_root=pdir,
                    initial_result_loader=lambda: (
                        _make_unresolved(
                            operation_id="pr_review_publish"
                        ).findings_payload,
                        (),
                    ),
                )
            )
            self.assertNotEqual(out_nonreply.status, "skipped")
            self.assertNotEqual(out_nonreply.diagnostic, "v6_policy_mentions_disabled")
            self.assertEqual(out_nonreply.diagnostic, "v6_unsupported_event")
            self.assertTrue(coord_store.calls)
            self.assertEqual(pr_review_on_rc.reaction_log, [])
            self.assertEqual(pr_review_on_rc.reactions, [])
            self.assertFalse(
                any(
                    "/reactions" in call["path"]
                    for call in app_transport_nonreply.calls
                )
            )

            # CLI returns exit code 0 when outcome is skipped.
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_test_token"}),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    return_value=out_writes_off,
                ),
                redirect_stdout(io.StringIO()),
            ):
                rc = run_v6_pilot_cli(
                    [
                        "--repository",
                        f"{OWNER}/{REPO}",
                        "--repository-id",
                        str(REPO_ID),
                        "--pull-request",
                        str(PR_NUMBER),
                        "--head-sha",
                        HEAD_A,
                        "--policy-root",
                        str(pdir),
                    ]
                )
            self.assertEqual(rc, 0)

    def test_adaptive_rest_pagination_step_down_deduplicates_across_restarts(
        self,
    ) -> None:
        from review_sensei_github.v6_pagination import (
            NoProgressGuard,
            StabilityVerifiedPaginator,
        )

        items = [{"id": idx + 1, "body": f"c-{idx + 1}"} for idx in range(15)]
        requested_urls: list[str] = []

        def _wf_paged(call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
            url = call["path"]
            requested_urls.append(url)
            parsed = urlsplit(url)
            qs = parse_qs(parsed.query)
            per_page = int(qs.get("per_page", ["100"])[0])
            page = int(qs.get("page", ["1"])[0])
            if per_page == 100:
                raise GitHubResponseTooLargeError()
            if per_page == 12 and page == 2:
                raise GitHubResponseTooLargeError()
            start = (page - 1) * per_page
            chunk = items[start : start + per_page]
            headers: dict[str, str] = {}
            if start + per_page < len(items):
                headers["Link"] = (
                    f'<https://api.github.com{parsed.path}?per_page={per_page}&page={page + 1}&sort=created&direction=asc>; rel="next"'
                )
            return 200, headers, chunk

        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(_wf_paged),
            broker_app_transport=_ScriptedTransport(lambda _c: (403, {}, {})),
        )
        paginator = StabilityVerifiedPaginator(client)
        res = paginator.scan_rest(
            endpoint_id="pr_issue_comments",
            path=f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments?per_page=100",
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            progress_guard=NoProgressGuard(operation_id="op-adapt"),
        )
        self.assertEqual([r.record_id for r in res.records], [i + 1 for i in range(15)])
        self.assertTrue(any("per_page=12" in u for u in requested_urls))
        self.assertTrue(any("per_page=5" in u for u in requested_urls))

    def test_merge_base_resolution_page2_git_commit_lca_and_fail_closed(self) -> None:
        import base64
        from unittest import mock

        from review_sensei.errors import ReviewInputError
        from review_sensei.models import ReviewResult

        base_sha = "1" * 40
        head_sha = "a" * 40
        mid_head = "9" * 40
        lca_sha = "2" * 40
        older_sha = "3" * 40
        blob_base = "4" * 40
        blob_head = "5" * 40

        seen_compare_paths: list[str] = []

        class _FakeService:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                pass

            def review(self, _req: Any) -> ReviewResult:
                return ReviewResult(
                    summary="Clean",
                    comments=(),
                    provider="openai-compatible",
                    model="gpt-4o-mini",
                    review_status="complete",
                )

        def _base_tree_and_blobs(
            path: str,
        ) -> tuple[int, Mapping[str, str], Any] | None:
            if path == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}":
                return (
                    200,
                    {},
                    {
                        "state": "open",
                        "title": "Merge-base resolution",
                        "head": {"sha": head_sha},
                        "base": {"sha": base_sha},
                    },
                )
            if path == f"/repos/{OWNER}/{REPO}/git/trees/{lca_sha}?recursive=1":
                return (
                    200,
                    {},
                    {
                        "truncated": False,
                        "tree": [
                            {
                                "path": "f.py",
                                "type": "blob",
                                "sha": blob_base,
                                "mode": "100644",
                            }
                        ],
                    },
                )
            if path == f"/repos/{OWNER}/{REPO}/git/trees/{head_sha}?recursive=1":
                return (
                    200,
                    {},
                    {
                        "truncated": False,
                        "tree": [
                            {
                                "path": "f.py",
                                "type": "blob",
                                "sha": blob_head,
                                "mode": "100644",
                            }
                        ],
                    },
                )
            if path == f"/repos/{OWNER}/{REPO}/git/blobs/{blob_base}":
                return (
                    200,
                    {},
                    {
                        "sha": blob_base,
                        "encoding": "base64",
                        "content": base64.b64encode(b"x = 1\n").decode("ascii"),
                    },
                )
            if path == f"/repos/{OWNER}/{REPO}/git/blobs/{blob_head}":
                return (
                    200,
                    {},
                    {
                        "sha": blob_head,
                        "encoding": "base64",
                        "content": base64.b64encode(b"x = 2\n").decode("ascii"),
                    },
                )
            return None

        # 1. Compare page=1 >512 KiB -> resolves via page=2 (never refetching page=1 ?per_page=1)
        def _page2_handler(call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
            path = call["path"]
            common = _base_tree_and_blobs(path)
            if common is not None:
                return common
            if "/compare/" in path:
                seen_compare_paths.append(path)
                if path == f"/repos/{OWNER}/{REPO}/compare/{base_sha}...{head_sha}":
                    raise GitHubResponseTooLargeError()
                if path == (
                    f"/repos/{OWNER}/{REPO}/compare/{base_sha}...{head_sha}?per_page=1&page=2"
                ):
                    return 200, {}, {"merge_base_commit": {"sha": lca_sha}}
            if path.startswith(
                (
                    f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments",
                    f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
                    f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/comments",
                )
            ):
                return 200, {}, []
            raise AssertionError(f"unexpected call: {call}")

        with (
            mock.patch.dict(
                os.environ, {"OPENAI_COMPATIBLE_API_KEY": "synthetic-gateway"}
            ),
            mock.patch(
                "review_sensei_github.v6_fresh_analysis.ReviewService", _FakeService
            ),
        ):
            payloads, _ = run_v6_fresh_pr_analysis(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                head_sha=head_sha,
                workflow_token_transport=_ScriptedTransport(_page2_handler),
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                provider="openai-compatible",
                model="gpt-4o-mini",
                policy_root=self._gateway_policy(),
                provider_base_url="https://127.0.0.1:8443/v1",
                allow_custom_endpoint=True,
            )
        self.assertEqual(len(payloads), 1)
        self.assertEqual(
            seen_compare_paths,
            [
                f"/repos/{OWNER}/{REPO}/compare/{base_sha}...{head_sha}",
                f"/repos/{OWNER}/{REPO}/compare/{base_sha}...{head_sha}?per_page=1&page=2",
            ],
        )

        # 2. Compare page=1 and page=2 both fail -> resolves exact maximal LCA via git_commit
        commit_parents = {
            base_sha: [lca_sha],
            head_sha: [mid_head],
            mid_head: [lca_sha],
            lca_sha: [older_sha],
            older_sha: [],
        }

        def _lca_handler(call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
            path = call["path"]
            common = _base_tree_and_blobs(path)
            if common is not None:
                return common
            if "/compare/" in path:
                return 500, {}, {"message": "Compare failed"}
            if path.startswith(f"/repos/{OWNER}/{REPO}/git/commits/"):
                sha = path.rsplit("/", 1)[-1]
                return (
                    200,
                    {},
                    {
                        "sha": sha,
                        "parents": [{"sha": p} for p in commit_parents[sha]],
                    },
                )
            if path.startswith(
                (
                    f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments",
                    f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
                    f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/comments",
                )
            ):
                return 200, {}, []
            raise AssertionError(f"unexpected call: {call}")

        with (
            mock.patch.dict(
                os.environ, {"OPENAI_COMPATIBLE_API_KEY": "synthetic-gateway"}
            ),
            mock.patch(
                "review_sensei_github.v6_fresh_analysis.ReviewService", _FakeService
            ),
        ):
            payloads_lca, _ = run_v6_fresh_pr_analysis(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                head_sha=head_sha,
                workflow_token_transport=_ScriptedTransport(_lca_handler),
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                provider="openai-compatible",
                model="gpt-4o-mini",
                policy_root=self._gateway_policy(),
                provider_base_url="https://127.0.0.1:8443/v1",
                allow_custom_endpoint=True,
            )
        self.assertEqual(len(payloads_lca), 1)

        # 3. Disjoint commit graphs -> fails closed with v6_merge_base_unavailable
        def _disjoint_handler(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            path = call["path"]
            common = _base_tree_and_blobs(path)
            if common is not None:
                return common
            if "/compare/" in path:
                raise GitHubResponseTooLargeError()
            if path.startswith(f"/repos/{OWNER}/{REPO}/git/commits/"):
                sha = path.rsplit("/", 1)[-1]
                return 200, {}, {"sha": sha, "parents": []}
            raise AssertionError(f"unexpected call: {call}")

        with (
            mock.patch.dict(
                os.environ, {"OPENAI_COMPATIBLE_API_KEY": "synthetic-gateway"}
            ),
            self.assertRaises(ReviewInputError) as mb_exc,
        ):
            run_v6_fresh_pr_analysis(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                head_sha=head_sha,
                workflow_token_transport=_ScriptedTransport(_disjoint_handler),
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                provider="openai-compatible",
                model="gpt-4o-mini",
                policy_root=self._gateway_policy(),
                provider_base_url="https://127.0.0.1:8443/v1",
                allow_custom_endpoint=True,
            )
        self.assertEqual(mb_exc.exception.diagnostic, "v6_merge_base_unavailable")

    def test_v6_post_delivery_runner_integration_and_cli_paused_exit_zero(self) -> None:
        from unittest import mock

        from review_sensei_github.v6_pilot_runner import V6PilotRunOutcome
        from review_sensei_github.v6_recovery_engine import RecoveryPaused
        from review_sensei_github.v6_recovery_ledger import AdvisoryProgressHint

        now = 1_764_200_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A, enable_v6_post_delivery_graphql=True)
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )
        runner = V6PilotRunner(
            coordinator=coord_client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
            sleeper=lambda _s: None,
            broker_fence_verifier=lambda _p: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord_store.lease_epoch,
                "active_run_id": 5002,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        envelope = (
            {
                "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                "review_body": "Everything looks clean.",
                "event": "COMMENT",
                "comments": [],
                "findings": [],
                "finding_classification": V6_FINDING_CLASSIFICATION,
                "provider": "openai-compatible",
                "model": "gpt-4o-mini",
                "review_status": "complete",
                "content_digest": "e" * 64,
            },
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_dir = Path(tmpdir)
            (policy_dir / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  reviews: auto-approve\n",
                encoding="utf-8",
            )
            outcome = runner.run(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="op-wave2a-e2e",
                    base_sha=pr.base_sha,
                    capabilities=("review_publish", "check_publish", "thread_resolve"),
                    run_id=5002,
                    run_attempt=1,
                    workflow_sha=WORKFLOW_SHA,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    policy_root=policy_dir,
                    initial_result_loader=lambda: (envelope, ()),
                )
            )
        self.assertEqual(outcome.status, "completed")
        self.assertTrue(outcome.lease_released)
        self.assertIsNotNone(outcome.check_run_id)
        self.assertEqual(outcome.check_conclusion, "success")
        self.assertIsNotNone(outcome.approval_review_id)
        self.assertEqual(len(pr.check_runs), 1)
        self.assertEqual(pr.check_runs[0]["conclusion"], "success")
        self.assertEqual([r["state"] for r in pr.reviews], ["COMMENTED", "APPROVED"])
        serialized = outcome.to_dict()
        self.assertEqual(serialized["check_conclusion"], "success")
        self.assertEqual(serialized["approval_review_id"], outcome.approval_review_id)

        # CLI exit code: 0 on paused, 1 on hold; capabilities dynamically include check_publish + thread_resolve.
        captured_configs: list[V6PilotRunConfig] = []
        paused_outcome = V6PilotRunOutcome(
            status="paused",
            coordinator_state="IDLE",
            diagnostic="rate_limit_wait_exceeds_in_job_cap",
            recovery_outcome=RecoveryPaused(
                operation_id="op-paused-cli",
                resume_after_epoch=now + 3600,
                checkpoint_state=AdvisoryProgressHint(
                    operation_id="op-paused-cli",
                    recovery_phase="batch_inference",
                    cursor_hint=None,
                    verified_prefix_count=0,
                    verified_prefix_digest="a" * 64,
                    last_verified_id=None,
                    stall_count=0,
                    last_progress_digest="a" * 64,
                    transient_error_count=0,
                ),
                reason="rate_limit_wait_exceeds_in_job_cap",
            ),
        )
        hold_outcome = V6PilotRunOutcome(
            status="hold",
            coordinator_state="HOLD",
            diagnostic="v6_lease_hold",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_dir = Path(tmpdir)
            (policy_dir / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n",
                encoding="utf-8",
            )
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_test_token"}),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    side_effect=lambda cfg, **_kw: (
                        captured_configs.append(cfg),
                        paused_outcome,
                    )[1],
                ),
                redirect_stdout(io.StringIO()),
            ):
                rc_paused = run_v6_pilot_cli(
                    [
                        "--repository",
                        f"{OWNER}/{REPO}",
                        "--repository-id",
                        str(REPO_ID),
                        "--pull-request",
                        str(PR_NUMBER),
                        "--head-sha",
                        HEAD_A,
                        "--policy-root",
                        str(policy_dir),
                    ]
                )
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_test_token"}),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    return_value=hold_outcome,
                ),
                redirect_stdout(io.StringIO()),
            ):
                rc_hold = run_v6_pilot_cli(
                    [
                        "--repository",
                        f"{OWNER}/{REPO}",
                        "--repository-id",
                        str(REPO_ID),
                        "--pull-request",
                        str(PR_NUMBER),
                        "--head-sha",
                        HEAD_A,
                        "--policy-root",
                        str(policy_dir),
                    ]
                )
        self.assertEqual(rc_paused, 0)
        self.assertEqual(rc_hold, 1)
        self.assertEqual(
            captured_configs[0].capabilities,
            ("review_publish", "check_publish", "thread_resolve"),
        )

    def test_admission_pause_writes_step_summary_and_fails_cli_without_check_run(
        self,
    ) -> None:
        from unittest import mock

        from review_sensei_github.v6_pilot_runner import V6PilotRunOutcome
        from review_sensei_github.v6_recovery_engine import RecoveryPaused

        now = 1_798_786_436.0
        resume_epoch = 1_798_788_498.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        coord_client = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "oidc-jwt-token",
            opener=coord_store.opener,
            clock=lambda: now,
        )

        class _ThrottledAdmissionTransport(_ScriptedTransport):
            def request(
                self,
                method: str,
                path: str,
                **kwargs: Any,
            ) -> tuple[int, Mapping[str, str], Any]:
                if method == "GET" and path.startswith(
                    f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments"
                ):
                    return (
                        403,
                        {
                            "x-ratelimit-remaining": "0",
                            "x-ratelimit-reset": str(int(resume_epoch)),
                        },
                        {"message": "API rate limit exceeded"},
                    )
                return super().request(method, path, **kwargs)

        class _ThrottledReviewsTransport(_ScriptedTransport):
            def request(
                self,
                method: str,
                path: str,
                **kwargs: Any,
            ) -> tuple[int, Mapping[str, str], Any]:
                if method == "GET" and path.startswith(
                    f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews"
                ):
                    return (
                        403,
                        {
                            "x-ratelimit-remaining": "0",
                            "x-ratelimit-reset": str(int(resume_epoch)),
                        },
                        {"message": "API rate limit exceeded"},
                    )
                return super().request(method, path, **kwargs)

        class _UnavailableCheckPatchTransport(_ScriptedTransport):
            def request(
                self,
                method: str,
                path: str,
                **kwargs: Any,
            ) -> tuple[int, Mapping[str, str], Any]:
                if method == "PATCH" and "/check-runs/" in path:
                    return (503, {}, {"message": "service unavailable"})
                return super().request(method, path, **kwargs)

        with tempfile.TemporaryDirectory() as tmpdir:
            summary_path = Path(tmpdir) / "step-summary.md"
            summary_confirmed_path = Path(tmpdir) / "step-summary-confirmed.md"
            summary_stale_path = Path(tmpdir) / "step-summary-stale.md"
            runner = V6PilotRunner(
                coordinator=coord_client,
                workflow_token_transport=_ThrottledAdmissionTransport(pr.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
                clock=lambda: now,
            )
            policy_dir = Path(tmpdir) / "policy"
            policy_dir.mkdir()
            (policy_dir / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n"
                "github:\n  writes: true\n  reviews: auto-approve\n",
                encoding="utf-8",
            )
            event_path = Path(tmpdir) / "pr-event.json"
            event_path.write_text(
                json.dumps(
                    {
                        "action": "synchronize",
                        "repository": {
                            "id": REPO_ID,
                            "full_name": f"{OWNER}/{REPO}",
                            "owner": {"login": OWNER},
                            "name": REPO,
                            "private": True,
                        },
                        "pull_request": {
                            "number": PR_NUMBER,
                            "head": {
                                "sha": HEAD_A,
                                "ref": "feat/test",
                                "repo": {"id": REPO_ID, "full_name": f"{OWNER}/{REPO}"},
                            },
                            "base": {
                                "sha": pr.base_sha,
                                "ref": "main",
                                "repo": {"id": REPO_ID, "full_name": f"{OWNER}/{REPO}"},
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            base_cli_args = [
                "--repository",
                f"{OWNER}/{REPO}",
                "--repository-id",
                str(REPO_ID),
                "--pull-request",
                str(PR_NUMBER),
                "--head-sha",
                HEAD_A,
                "--expected-app-id",
                str(APP_ID),
                "--step-summary-path",
                str(summary_path),
                "--policy-root",
                str(policy_dir),
                "--workflow-event-path",
                str(event_path),
                "--analyze-fresh-pr",
            ]
            cli_args = [*base_cli_args, "--require-published-verdict"]
            fake_op = mock.Mock(
                operation="review",
                head_sha=HEAD_A,
                base_sha=pr.base_sha,
                source_id=None,
                full_rescan=False,
                review_remaining=False,
                targeted_reassessment=False,
                conversation=None,
                verify=lambda: None,
            )
            cli_env = {
                "GITHUB_TOKEN": "ghp_test_token",
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_REPOSITORY": f"{OWNER}/{REPO}",
                "GITHUB_REPOSITORY_ID": str(REPO_ID),
                "GITHUB_RUN_ID": "1",
                "GITHUB_RUN_ATTEMPT": "1",
            }

            # 1. Admission throttle: no check published -> exit 1 under strict mode, 0 otherwise.
            with (
                mock.patch.dict(os.environ, cli_env),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
                    return_value=_ThrottledAdmissionTransport(pr.handle_wf),
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.read_workflow_event",
                    return_value=fake_op,
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    side_effect=lambda cfg, **_kw: runner.run(cfg),
                ),
                redirect_stdout(io.StringIO()),
            ):
                rc_no_check = run_v6_pilot_cli(cli_args)
            self.assertEqual(rc_no_check, 1)
            self.assertEqual(pr.check_runs, [])
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("### ReviewSensei: GitHub throttle", summary)
            self.assertIn("rate_limit_wait_exceeds_in_job_cap", summary)
            self.assertIn("workflow_github_token", summary)
            self.assertIn("2027-01-01T07:28:18Z", summary)
            self.assertIn("No ReviewSensei check run was published", summary)
            self.assertIn("re-run failed jobs", summary)

            with (
                mock.patch.dict(os.environ, cli_env),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
                    return_value=_ThrottledAdmissionTransport(pr.handle_wf),
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.read_workflow_event",
                    return_value=fake_op,
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    side_effect=lambda cfg, **_kw: runner.run(cfg),
                ),
                redirect_stdout(io.StringIO()),
            ):
                rc_without_req = run_v6_pilot_cli(base_cli_args)
            self.assertEqual(rc_without_req, 0)

            # 2. Confirmed non-passing pause check via simulated GitHub surface -> exit 0.
            pr_pos = _SimulatedPRSurface(
                head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
            )
            coord_pos = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_pos)
            coord_pos_client = V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-jwt-token",
                opener=coord_pos.opener,
                clock=lambda: now,
            )
            runner_pos = V6PilotRunner(
                coordinator=coord_pos_client,
                workflow_token_transport=_ThrottledReviewsTransport(pr_pos.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(pr_pos.handle_app),
                clock=lambda: now,
                sleeper=lambda _s: None,
                broker_fence_verifier=lambda _p: {
                    "repository_id": REPO_ID,
                    "pull_request": PR_NUMBER,
                    "pr_head_sha": HEAD_A,
                    "pr_state": "open",
                    "active_writer_epoch": coord_pos.lease_epoch,
                    "active_run_id": 5002,
                    "active_run_attempt": 1,
                    "run_status": "in_progress",
                    "verified_by_broker": True,
                },
            )
            pos_outcomes: list[V6PilotRunOutcome] = []
            with (
                mock.patch.dict(os.environ, cli_env),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
                    return_value=_ThrottledReviewsTransport(pr_pos.handle_wf),
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.read_workflow_event",
                    return_value=fake_op,
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    side_effect=lambda cfg, **_kw: (
                        pos_outcomes.append(
                            runner_pos.run(
                                replace(
                                    cfg,
                                    expected_bot_login=BOT_LOGIN,
                                    expected_bot_user_id=BOT_USER_ID,
                                    run_id=5002,
                                    run_attempt=1,
                                    workflow_sha=WORKFLOW_SHA,
                                )
                            )
                        )
                        or pos_outcomes[-1]
                    ),
                ),
                redirect_stdout(io.StringIO()),
            ):
                rc_confirmed = run_v6_pilot_cli(cli_args)
            self.assertEqual(rc_confirmed, 0)
            self.assertEqual(len(pos_outcomes), 1)
            self.assertEqual(pos_outcomes[0].status, "paused")
            self.assertEqual(pos_outcomes[0].check_conclusion, "action_required")
            self.assertEqual(len(pr_pos.check_runs), 1)
            self.assertEqual(pr_pos.check_runs[0]["conclusion"], "action_required")
            self.assertEqual(pr_pos.check_runs[0]["head_sha"], HEAD_A)
            self.assertEqual(pr_pos.check_runs[0]["app"]["id"], APP_ID)

            paused_confirmed_no_ckpt = V6PilotRunOutcome(
                status="paused",
                diagnostic="rate_limit_wait_exceeds_in_job_cap",
                check_run_id=pos_outcomes[0].check_run_id,
                check_conclusion="action_required",
                recovery_outcome=RecoveryPaused(
                    operation_id="op-adm-pause",
                    resume_after_epoch=resume_epoch,
                    checkpoint_state=None,
                    reason="rate_limit_wait_exceeds_in_job_cap",
                    throttled_credential="workflow_github_token",
                    operation_model_calls_unknown=True,
                ),
                operation_model_calls_total="unknown",
            )
            runner_pos._write_outcome(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="op-adm-pause",
                    step_summary_sink=summary_confirmed_path,
                ),
                paused_confirmed_no_ckpt,
            )
            summary_confirmed = summary_confirmed_path.read_text(encoding="utf-8")
            self.assertIn("### ReviewSensei: GitHub throttle", summary_confirmed)
            self.assertIn("@reviewsensei review", summary_confirmed)
            self.assertNotIn("re-run failed jobs", summary_confirmed)

            # 3. Unconfirmed update to an earlier success check via simulated GitHub surface -> exit 1.
            pr_stale = _SimulatedPRSurface(
                head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
            )
            coord_stale = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_stale)
            coord_stale_client = V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-jwt-token",
                opener=coord_stale.opener,
                clock=lambda: now,
            )
            runner_stale_seed = V6PilotRunner(
                coordinator=coord_stale_client,
                workflow_token_transport=_ScriptedTransport(pr_stale.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(
                    pr_stale.handle_app
                ),
                clock=lambda: now,
                sleeper=lambda _s: None,
                broker_fence_verifier=lambda _p: {
                    "repository_id": REPO_ID,
                    "pull_request": PR_NUMBER,
                    "pr_head_sha": HEAD_A,
                    "pr_state": "open",
                    "active_writer_epoch": coord_stale.lease_epoch,
                    "active_run_id": 5003,
                    "active_run_attempt": 1,
                    "run_status": "in_progress",
                    "verified_by_broker": True,
                },
            )
            clean_envelope = (
                {
                    "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                    "review_body": "Everything looks clean.",
                    "event": "COMMENT",
                    "comments": [],
                    "findings": [],
                    "finding_classification": V6_FINDING_CLASSIFICATION,
                    "provider": "openai-compatible",
                    "model": "gpt-4o-mini",
                    "review_status": "complete",
                    "content_digest": "e" * 64,
                },
            )
            seed_outcome = runner_stale_seed.run(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="op-seed-success",
                    base_sha=pr_stale.base_sha,
                    capabilities=("review_publish", "check_publish", "thread_resolve"),
                    run_id=5003,
                    run_attempt=1,
                    workflow_sha=WORKFLOW_SHA,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    policy_root=policy_dir,
                    initial_result_loader=lambda: (clean_envelope, ()),
                )
            )
            self.assertEqual(seed_outcome.status, "completed")
            self.assertEqual(len(pr_stale.check_runs), 1)
            self.assertEqual(pr_stale.check_runs[0]["conclusion"], "success")

            runner_stale_pause = V6PilotRunner(
                coordinator=coord_stale_client,
                workflow_token_transport=_ThrottledReviewsTransport(pr_stale.handle_wf),
                app_transport_factory=lambda _g: _UnavailableCheckPatchTransport(
                    pr_stale.handle_app
                ),
                clock=lambda: now,
                sleeper=lambda _s: None,
                broker_fence_verifier=lambda _p: {
                    "repository_id": REPO_ID,
                    "pull_request": PR_NUMBER,
                    "pr_head_sha": HEAD_A,
                    "pr_state": "open",
                    "active_writer_epoch": coord_stale.lease_epoch,
                    "active_run_id": 5004,
                    "active_run_attempt": 1,
                    "run_status": "in_progress",
                    "verified_by_broker": True,
                },
            )
            rescan_op = mock.Mock(
                operation="review",
                head_sha=HEAD_A,
                base_sha=pr_stale.base_sha,
                source_id=None,
                full_rescan=True,
                review_remaining=False,
                targeted_reassessment=False,
                conversation=None,
                verify=lambda: None,
            )
            stale_outcomes: list[V6PilotRunOutcome] = []
            with (
                mock.patch.dict(os.environ, cli_env),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
                    return_value=_ThrottledReviewsTransport(pr_stale.handle_wf),
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.read_workflow_event",
                    return_value=rescan_op,
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    side_effect=lambda cfg, **_kw: (
                        stale_outcomes.append(
                            runner_stale_pause.run(
                                replace(
                                    cfg,
                                    expected_bot_login=BOT_LOGIN,
                                    expected_bot_user_id=BOT_USER_ID,
                                    run_id=5004,
                                    run_attempt=1,
                                    workflow_sha=WORKFLOW_SHA,
                                )
                            )
                        )
                        or stale_outcomes[-1]
                    ),
                ),
                redirect_stdout(io.StringIO()),
            ):
                rc_unconfirmed = run_v6_pilot_cli(cli_args)
            self.assertEqual(rc_unconfirmed, 1)
            self.assertEqual(len(stale_outcomes), 1)
            self.assertEqual(stale_outcomes[0].status, "paused")
            self.assertIsNone(stale_outcomes[0].check_conclusion)
            self.assertEqual(pr_stale.check_runs[0]["conclusion"], "success")

            # 4. Paused outcome carrying a check_run_id with conclusion="success" -> exit 1.
            paused_with_success_check = V6PilotRunOutcome(
                status="paused",
                diagnostic="rate_limit_wait_exceeds_in_job_cap",
                check_run_id=pr_stale.check_runs[0]["id"],
                check_conclusion="success",
                recovery_outcome=RecoveryPaused(
                    operation_id="op-adm-pause",
                    resume_after_epoch=resume_epoch,
                    checkpoint_state=None,
                    reason="rate_limit_wait_exceeds_in_job_cap",
                    throttled_credential="workflow_github_token",
                    operation_model_calls_unknown=True,
                ),
                operation_model_calls_total="unknown",
            )
            runner_stale_pause._write_outcome(
                V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id="op-adm-pause",
                    step_summary_sink=summary_stale_path,
                ),
                paused_with_success_check,
            )
            summary_stale = summary_stale_path.read_text(encoding="utf-8")
            self.assertIn("could not confirm a non-passing check run", summary_stale)
            self.assertIn("re-run failed jobs", summary_stale)
            with (
                mock.patch.dict(os.environ, cli_env),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
                    return_value=_ScriptedTransport(pr_stale.handle_wf),
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.read_workflow_event",
                    return_value=fake_op,
                ),
                mock.patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                    return_value=paused_with_success_check,
                ),
                redirect_stdout(io.StringIO()),
            ):
                rc_stale_success = run_v6_pilot_cli(cli_args)
            self.assertEqual(rc_stale_success, 1)

    def test_stale_head_orphaned_intent_recovers_across_push_and_rescan_and_fails_closed(
        self,
    ) -> None:
        from unittest import mock

        now = 1_764_250_000.0

        def _setup_held_orphaned_pr(
            *,
            live_head_sha: str,
            token_cleared: bool = True,
            landed_review: bool = False,
        ) -> tuple[
            _SimulatedPRSurface, _SimulatedCoordinatorStore, int, WriteIntentRecord
        ]:
            pr = _SimulatedPRSurface(head_sha=live_head_sha)
            coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
            coord.state = "HOLD"
            coord.last_reason_code = "v6_lease_hold"
            coord.token_cleared = token_cleared
            coord.generation = 1
            coord.lease_epoch = 1
            coord.owner_head_sha = HEAD_A
            coord.live_head_sha = live_head_sha
            owner = _make_owner_record(
                slot_key=coord.slot_key,
                operation_id="op-old-gen1",
                generation=1,
                lease_epoch=1,
                pr_head_sha=HEAD_A,
            )
            owner_cid = pr.add_comment(format_v6_record_marker(owner), is_app=True)[
                "id"
            ]
            coord.owner_comment_id = owner_cid
            unresolved = _make_unresolved(operation_id="op-old-gen1", head_sha=HEAD_A)
            pr.add_comment(format_v6_record_marker(unresolved), is_app=True)
            intent = WriteIntentRecord(
                record_id="intent:op-old-gen1:1",
                operation_id="op-old-gen1",
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                effect_kind="pr_review_publish",
                payload_sha256=unresolved.payload_sha256,
                target_digest="td-1",
                generation=1,
                target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
            )
            pr.add_comment(format_v6_record_marker(intent), is_app=True)
            if landed_review:
                pr.reviews.append(
                    {
                        "id": 9101,
                        "commit_id": HEAD_A,
                        "state": "COMMENTED",
                        "user": {
                            "login": BOT_LOGIN,
                            "id": BOT_USER_ID,
                            "type": "Bot",
                        },
                        "performed_via_github_app": {"id": APP_ID},
                        "body": f"Prior review\n{_effect_tag('op-old-gen1', unresolved.payload_sha256)}",
                    }
                )
            return pr, coord, owner_cid, intent

        def _make_runner(
            pr: _SimulatedPRSurface, coord: _SimulatedCoordinatorStore
        ) -> V6PilotRunner:
            return V6PilotRunner(
                coordinator=V6CoordinatorClient(
                    base_url="https://coordinator.invalid",
                    oidc_token_provider=lambda: "oidc-jwt-token",
                    opener=coord.opener,
                    clock=lambda: now,
                ),
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
                clock=lambda: now,
                sleeper=lambda _sec: None,
                broker_fence_verifier=lambda _proof: {
                    "repository_id": REPO_ID,
                    "pull_request": PR_NUMBER,
                    "pr_head_sha": pr.head_sha,
                    "pr_state": "open",
                    "active_writer_epoch": coord.lease_epoch,
                    "active_run_id": pr.run_id,
                    "active_run_attempt": pr.run_attempt,
                    "run_status": "in_progress",
                    "verified_by_broker": True,
                },
            )

        # 1 & 2. Positive recovery on HEAD_B for pull_request push, @reviewsensei rescan (issue_comment), and manual workflow_dispatch.
        for trigger_mode, event, full_rescan in (
            ("pull_request_push", GitHubEventKind.PULL_REQUEST, False),
            ("explicit_full_rescan", GitHubEventKind.ISSUE_COMMENT, True),
            ("workflow_dispatch_full_rescan", GitHubEventKind.WORKFLOW_DISPATCH, True),
        ):
            with self.subTest(trigger_mode=trigger_mode):
                pr, coord, owner_cid, intent = _setup_held_orphaned_pr(
                    live_head_sha=HEAD_B
                )
                runner = _make_runner(pr, coord)

                def _fake_recover(
                    _self: Any, req: Any, **_kwargs: Any
                ) -> RecoveryCompleted:
                    g2_owner = _make_owner_record(
                        slot_key=req.slot_key,
                        operation_id=req.operation_id,
                        generation=req.generation,
                        lease_epoch=req.ownership_proof.writer_epoch,
                        pr_head_sha=HEAD_B,
                    )
                    g2_owner_cid = pr.add_comment(
                        format_v6_record_marker(g2_owner), is_app=True
                    )["id"]
                    receipt = CompletionReceiptRecord(
                        record_id=f"receipt:{req.operation_id}:1",
                        operation_id=req.operation_id,
                        writer_epoch=req.ownership_proof.writer_epoch,
                        github_effect_id="rev-201",
                        payload_sha256="1" * 64,
                        completed_at="2026-12-05T17:00:00Z",
                    )
                    receipt_cid = pr.add_comment(
                        format_v6_record_marker(receipt), is_app=True
                    )["id"]
                    return RecoveryCompleted(
                        operation_id=req.operation_id,
                        pr_head_sha=HEAD_B,
                        receipt=receipt,
                        github_effect_id="rev-201",
                        reconciled_from_existing_effect=False,
                        used_pr_resident_result=False,
                        owner_comment_id=g2_owner_cid,
                        receipt_comment_id=receipt_cid,
                        model_calls_started=1,
                    )

                with mock.patch.object(
                    V6RecoveryEngine, "recover_and_publish", new=_fake_recover
                ):
                    outcome = runner.run(
                        V6PilotRunConfig(
                            provider="local-ollama",
                            model="qwen3.5:4b",
                            owner=OWNER,
                            repo=REPO,
                            repository_id=REPO_ID,
                            pull_request=PR_NUMBER,
                            head_sha=HEAD_B,
                            operation_id=f"op-{trigger_mode}",
                            event=event,
                            workflow_sha=WORKFLOW_SHA,
                            expected_app_id=APP_ID,
                            expected_bot_login=BOT_LOGIN,
                            expected_bot_user_id=BOT_USER_ID,
                            analyze_fresh_pr=True,
                            workflow_operation=WorkflowOperation(
                                HEAD_B,
                                "review",
                                lambda: None,
                                full_rescan=full_rescan,
                            ),
                            initial_result_loader=lambda: (
                                _make_unresolved(
                                    operation_id=f"op-{trigger_mode}",
                                    head_sha=HEAD_B,
                                ).findings_payload,
                                (),
                            ),
                        )
                    )
                self.assertEqual(outcome.status, "completed")
                self.assertTrue(outcome.lease_released)
                self.assertEqual(coord.state, "IDLE")
                self.assertEqual(coord.generation, 2)
                resolve_calls = [
                    p for r, p in coord.calls if r == "/github/v6/lease/resolve-hold"
                ]
                self.assertEqual(len(resolve_calls), 1)
                self.assertNotIn("hold_record_comment_id", resolve_calls[0])
                self.assertEqual(resolve_calls[0]["resolution_kind"], "enter_reconcile")
                self.assertEqual(resolve_calls[0]["anchor_comment_id"], owner_cid)
                reconcile_calls = [
                    p
                    for r, p in coord.calls
                    if r == "/github/v6/lease/complete-reconcile"
                ]
                self.assertEqual(
                    reconcile_calls[0]["reconciliation_outcome"],
                    "proved_not_submitted",
                )
                first_res = reconcile_calls[0]["reconciliation_evidence"][
                    "intent_resolutions"
                ][0]
                self.assertEqual(
                    first_res,
                    {
                        "operation_id": intent.operation_id,
                        "intent_comment_id": first_res["intent_comment_id"],
                        "resolution": "proved_not_submitted",
                        "stale_head_zero_effect": True,
                    },
                )

        # 3. Negative: same-head (HEAD_A) rescan MUST stay HOLD without resolve-hold or acquire.
        pr_same, coord_same, _, _ = _setup_held_orphaned_pr(live_head_sha=HEAD_A)
        out_same = _make_runner(pr_same, coord_same).run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-same-head-rescan",
                event=GitHubEventKind.ISSUE_COMMENT,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                analyze_fresh_pr=True,
                workflow_operation=WorkflowOperation(
                    HEAD_A, "review", lambda: None, full_rescan=True
                ),
            )
        )
        self.assertEqual(out_same.status, "hold")
        self.assertEqual(out_same.diagnostic, "unproved_non_submission_after_intent")
        self.assertEqual(coord_same.state, "HOLD")
        self.assertFalse(
            any(r == "/github/v6/lease/resolve-hold" for r, _ in coord_same.calls)
        )
        self.assertFalse(
            any(r == "/github/v6/lease/acquire" for r, _ in coord_same.calls)
        )

        # 4. Negative: token_cleared=False on HEAD_B MUST fail closed without resolve-hold or acquire.
        pr_uncl, coord_uncl, _, _ = _setup_held_orphaned_pr(
            live_head_sha=HEAD_B, token_cleared=False
        )
        out_uncl = _make_runner(pr_uncl, coord_uncl).run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_B,
                operation_id="op-uncleared",
                event=GitHubEventKind.ISSUE_COMMENT,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                analyze_fresh_pr=True,
                workflow_operation=WorkflowOperation(
                    HEAD_B, "review", lambda: None, full_rescan=True
                ),
            )
        )
        self.assertEqual(out_uncl.status, "hold")
        self.assertEqual(out_uncl.diagnostic, "unproved_non_submission_after_intent")
        self.assertEqual(coord_uncl.state, "HOLD")
        self.assertFalse(
            any(r == "/github/v6/lease/resolve-hold" for r, _ in coord_uncl.calls)
        )
        self.assertFalse(
            any(r == "/github/v6/lease/acquire" for r, _ in coord_uncl.calls)
        )

        # 5. Negative: when a review landed on HEAD_A, HEAD_B adopts it instead of claiming stale_head_zero_effect.
        pr_land, coord_land, _, _ = _setup_held_orphaned_pr(
            live_head_sha=HEAD_B, landed_review=True
        )
        runner_land = _make_runner(pr_land, coord_land)

        def _fake_recover_landed(
            _self: Any, req: Any, **_kwargs: Any
        ) -> RecoveryCompleted:
            g2_owner = _make_owner_record(
                slot_key=req.slot_key,
                operation_id=req.operation_id,
                generation=req.generation,
                lease_epoch=req.ownership_proof.writer_epoch,
                pr_head_sha=HEAD_B,
            )
            g2_owner_cid = pr_land.add_comment(
                format_v6_record_marker(g2_owner), is_app=True
            )["id"]
            receipt = CompletionReceiptRecord(
                record_id=f"receipt:{req.operation_id}:1",
                operation_id=req.operation_id,
                writer_epoch=req.ownership_proof.writer_epoch,
                github_effect_id="rev-202",
                payload_sha256="2" * 64,
                completed_at="2026-12-05T17:01:00Z",
            )
            receipt_cid = pr_land.add_comment(
                format_v6_record_marker(receipt), is_app=True
            )["id"]
            return RecoveryCompleted(
                operation_id=req.operation_id,
                pr_head_sha=HEAD_B,
                receipt=receipt,
                github_effect_id="rev-202",
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                owner_comment_id=g2_owner_cid,
                receipt_comment_id=receipt_cid,
                model_calls_started=1,
            )

        with mock.patch.object(
            V6RecoveryEngine, "recover_and_publish", new=_fake_recover_landed
        ):
            out_land = runner_land.run(
                V6PilotRunConfig(
                    provider="local-ollama",
                    model="qwen3.5:4b",
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_B,
                    operation_id="op-landed-next",
                    run_id=pr_land.run_id,
                    run_attempt=pr_land.run_attempt,
                    event=GitHubEventKind.PULL_REQUEST,
                    workflow_sha=WORKFLOW_SHA,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    analyze_fresh_pr=True,
                    workflow_operation=WorkflowOperation(
                        HEAD_B, "review", lambda: None
                    ),
                    initial_result_loader=lambda: (
                        _make_unresolved(
                            operation_id="op-landed-next", head_sha=HEAD_B
                        ).findings_payload,
                        (),
                    ),
                )
            )
        self.assertEqual(out_land.status, "completed")
        land_reconcile = [
            p for r, p in coord_land.calls if r == "/github/v6/lease/complete-reconcile"
        ]
        self.assertEqual(
            land_reconcile[0]["reconciliation_outcome"], "adopted_missing_receipt"
        )
        self.assertEqual(
            land_reconcile[0]["reconciliation_evidence"]["intent_resolutions"][0][
                "resolution"
            ],
            "adopted_effect",
        )

    def test_workflow_dispatch_full_rescan_clears_prior_head_analysis_hold(
        self,
    ) -> None:
        from unittest import mock

        now = 1_764_250_000.0

        def _setup_held_prior_head_analysis_hold() -> tuple[
            _SimulatedPRSurface, _SimulatedCoordinatorStore
        ]:
            pr = _SimulatedPRSurface(head_sha=HEAD_B)
            coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
            coord.state = "HOLD"
            coord.last_reason_code = "v6_lease_hold"
            coord.token_cleared = True
            coord.generation = 1
            coord.lease_epoch = 1
            coord.owner_head_sha = HEAD_A
            coord.live_head_sha = HEAD_B
            prior_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
            owner = _make_owner_record(
                slot_key=coord.slot_key,
                operation_id=prior_op,
                generation=1,
                lease_epoch=1,
                pr_head_sha=HEAD_A,
            )
            coord.owner_comment_id = pr.add_comment(
                format_v6_record_marker(owner), is_app=True
            )["id"]
            plan = BatchPlanRecord(
                record_id=f"batch-plan:{prior_op}",
                operation_id=prior_op,
                base_sha="0" * 40,
                merge_base_sha="0" * 40,
                pr_head_sha=HEAD_A,
                inventory_sha256="d" * 64,
                policy_digest="e" * 64,
                configuration_digest="f" * 64,
                batches=({"batch_id": "old", "primary_hunk_ids": ["hunk"]},),
                max_provider_calls=3,
            )
            plan_sha = canonical_sha256(record_to_dict(plan))
            pr.add_comment(format_v6_record_marker(plan), is_app=True)
            dispatch = BatchDispatchRecord(
                record_id=f"batch-dispatch:{prior_op}:old:1",
                operation_id=prior_op,
                generation=1,
                batch_id="old",
                attempt=1,
                plan_sha256=plan_sha,
                prompt_sha256=canonical_sha256(dict(plan.batches[0])),
            )
            pr.add_comment(format_v6_record_marker(dispatch), is_app=True)
            attempt = BatchAttemptRecord(
                record_id=f"batch-attempt:{prior_op}:old:1",
                operation_id=prior_op,
                batch_id="old",
                attempt=1,
                plan_sha256=plan_sha,
                status="partial",
                provider_calls=1,
                diagnostic="v6_batch_unverified:mandatory-context-and-evidence-oversized",
            )
            pr.add_comment(format_v6_record_marker(attempt), is_app=True)
            hold = DurableHoldRecord(
                record_id=f"hold:{prior_op}:1:1",
                operation_id=prior_op,
                slot_key=coord.slot_key,
                generation=1,
                lease_epoch=1,
                pr_head_sha=HEAD_A,
                held_at=owner.acquired_at,
                reason_code="v6_batch_unverified:mandatory-context-and-evidence-oversized",
                missing_evidence=(
                    "batch_attempt:old:attempt:1:calls:1:status:partial",
                ),
            )
            pr.add_comment(format_v6_record_marker(hold), is_app=True)
            return pr, coord

        def _make_runner(
            pr: _SimulatedPRSurface, coord: _SimulatedCoordinatorStore
        ) -> V6PilotRunner:
            return V6PilotRunner(
                coordinator=V6CoordinatorClient(
                    base_url="https://coordinator.invalid",
                    oidc_token_provider=lambda: "oidc-jwt-token",
                    opener=coord.opener,
                    clock=lambda: now,
                ),
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
                clock=lambda: now,
                sleeper=lambda _sec: None,
                broker_fence_verifier=lambda _proof: {
                    "repository_id": REPO_ID,
                    "pull_request": PR_NUMBER,
                    "pr_head_sha": pr.head_sha,
                    "pr_state": "open",
                    "active_writer_epoch": coord.lease_epoch,
                    "active_run_id": pr.run_id,
                    "active_run_attempt": pr.run_attempt,
                    "run_status": "in_progress",
                    "verified_by_broker": True,
                },
            )

        # 1. Negative: workflow_dispatch with review_remaining=True on a moved head stays held.
        pr_rem, coord_rem = _setup_held_prior_head_analysis_hold()
        out_rem = _make_runner(pr_rem, coord_rem).run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_B,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:9001",
                event=GitHubEventKind.WORKFLOW_DISPATCH,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                analyze_fresh_pr=True,
                review_remaining=True,
                workflow_operation=WorkflowOperation(
                    HEAD_B,
                    "review",
                    lambda: None,
                    review_remaining=True,
                    full_rescan=False,
                ),
            )
        )
        self.assertEqual(out_rem.status, "hold")
        self.assertEqual(out_rem.diagnostic, "v6_lease_hold")

        # 2. Positive: full manual workflow_dispatch clears the prior-head analysis hold.
        pr_full, coord_full = _setup_held_prior_head_analysis_hold()

        def _fake_recover(_self: Any, req: Any, **_kwargs: Any) -> RecoveryCompleted:
            g2_owner = _make_owner_record(
                slot_key=req.slot_key,
                operation_id=req.operation_id,
                generation=req.generation,
                lease_epoch=req.ownership_proof.writer_epoch,
                pr_head_sha=HEAD_B,
            )
            g2_owner_cid = pr_full.add_comment(
                format_v6_record_marker(g2_owner), is_app=True
            )["id"]
            receipt = CompletionReceiptRecord(
                record_id=f"receipt:{req.operation_id}:1",
                operation_id=req.operation_id,
                writer_epoch=req.ownership_proof.writer_epoch,
                github_effect_id="rev-301",
                payload_sha256="1" * 64,
                completed_at="2026-12-12T23:45:00Z",
            )
            receipt_cid = pr_full.add_comment(
                format_v6_record_marker(receipt), is_app=True
            )["id"]
            return RecoveryCompleted(
                operation_id=req.operation_id,
                pr_head_sha=HEAD_B,
                receipt=receipt,
                github_effect_id="rev-301",
                reconciled_from_existing_effect=False,
                used_pr_resident_result=False,
                owner_comment_id=g2_owner_cid,
                receipt_comment_id=receipt_cid,
                model_calls_started=1,
            )

        with mock.patch.object(
            V6RecoveryEngine, "recover_and_publish", new=_fake_recover
        ):
            out_full = _make_runner(pr_full, coord_full).run(
                V6PilotRunConfig(
                    provider="local-ollama",
                    model="qwen3.5:4b",
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_B,
                    operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:9002",
                    event=GitHubEventKind.WORKFLOW_DISPATCH,
                    workflow_sha=WORKFLOW_SHA,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    analyze_fresh_pr=True,
                    workflow_operation=WorkflowOperation(
                        HEAD_B,
                        "review",
                        lambda: None,
                        review_remaining=False,
                        full_rescan=True,
                    ),
                    initial_result_loader=lambda: (
                        _make_unresolved(
                            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:dispatch:9002",
                            head_sha=HEAD_B,
                        ).findings_payload,
                        (),
                    ),
                )
            )
        self.assertEqual(out_full.status, "completed")
        self.assertTrue(out_full.lease_released)
        self.assertEqual(coord_full.state, "IDLE")
        self.assertEqual(coord_full.generation, 2)

    def test_issue_comment_pre_attempt_hook_abort_persists_non_submission_and_resumes(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_ledger import (
            NonSubmissionProofRecord,
        )

        from review_sensei.errors import ReviewInputError

        now = 1_700_096_500.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        coord = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        client = V6CoordinatorClient(
            base_url="https://coordinator.example",
            oidc_token_provider=lambda: "oidc.jwt.run1",
            opener=coord.opener,
            clock=lambda: now,
        )
        calls = 0

        def _fail_in_pre_attempt_hook() -> None:
            nonlocal calls
            calls += 1
            if calls >= 3:
                raise ReviewInputError(
                    "permission lookup transiently failed",
                    diagnostic="v6_rescan_permission_unverified",
                )

        runner1 = V6PilotRunner(
            coordinator=client,
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord.lease_epoch,
                "active_run_id": 5091,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out1 = runner1.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="v6:1:1:rescan:7001",
                event=GitHubEventKind.ISSUE_COMMENT,
                run_id=5091,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                workflow_operation=WorkflowOperation(
                    HEAD_A,
                    "review",
                    lambda: None,
                    review_remaining=False,
                    full_rescan=True,
                ),
                initial_result_loader=lambda: (
                    _make_unresolved(
                        operation_id="v6:1:1:rescan:7001"
                    ).findings_payload,
                    (),
                ),
                pre_publish_head_verifier=_fail_in_pre_attempt_hook,
            )
        )
        self.assertGreaterEqual(calls, 3)
        self.assertEqual(out1.status, "hold")
        self.assertEqual(out1.diagnostic, "v6_rescan_permission_unverified")
        self.assertEqual(pr.reviews, [])
        proofs = [
            rec
            for c in pr.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, NonSubmissionProofRecord)
        ]
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0].proof_kind, "pre_dispatch_terminal_abort")
        self.assertEqual(proofs[0].diagnostic, "v6_rescan_permission_unverified")

        # Same-head retry cleanly reconciles generation 1 as proved_not_submitted and publishes.
        runner2 = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.example",
                oidc_token_provider=lambda: "oidc.jwt.run2",
                opener=coord.opener,
                clock=lambda: now + 5.0,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
            clock=lambda: now + 5.0,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord.lease_epoch,
                "active_run_id": 5092,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out2 = runner2.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="v6:1:1:rescan:7002",
                event=GitHubEventKind.ISSUE_COMMENT,
                run_id=5092,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                workflow_operation=WorkflowOperation(
                    HEAD_A,
                    "review",
                    lambda: None,
                    review_remaining=False,
                    full_rescan=True,
                ),
                initial_result_loader=lambda: (
                    _make_unresolved(
                        operation_id="v6:1:1:rescan:7002"
                    ).findings_payload,
                    (),
                ),
            )
        )
        self.assertEqual(out2.status, "completed")
        self.assertEqual(len(pr.reviews), 1)

        # Negative control: once an attempt has dispatched on the wire (e.g. 429 retry),
        # a subsequent pre_attempt_hook ReviewInputError must NOT fabricate pre_dispatch_terminal_abort.
        pr_neg = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_neg = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_neg)
        neg_hook_calls = 0

        def _fail_after_dispatch() -> None:
            nonlocal neg_hook_calls
            neg_hook_calls += 1
            if neg_hook_calls >= 4:
                raise ReviewInputError(
                    "transient lookup error after retry",
                    diagnostic="v6_rescan_permission_unverified",
                )

        class _RateLimitOnceTransport(_ScriptedTransport):
            def __init__(self, handler: Any) -> None:
                super().__init__(handler)
                self._rate_limited_once = False

            def request(
                self,
                method: str,
                path: str,
                **kwargs: Any,
            ) -> tuple[int, Mapping[str, str], Any]:
                if (
                    method == "POST"
                    and path.endswith(f"/pulls/{PR_NUMBER}/reviews")
                    and not self._rate_limited_once
                ):
                    self._rate_limited_once = True
                    return (
                        429,
                        {"retry-after": "1"},
                        {"message": "secondary rate limit"},
                    )
                return super().request(method, path, **kwargs)

        runner_neg = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.example",
                oidc_token_provider=lambda: "oidc.jwt.neg",
                opener=coord_neg.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr_neg.handle_wf),
            app_transport_factory=lambda _grant: _RateLimitOnceTransport(
                pr_neg.handle_app
            ),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord_neg.lease_epoch,
                "active_run_id": 5093,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out_neg = runner_neg.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="v6:1:1:rescan:7003",
                event=GitHubEventKind.ISSUE_COMMENT,
                run_id=5093,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                workflow_operation=WorkflowOperation(
                    HEAD_A,
                    "review",
                    lambda: None,
                    review_remaining=False,
                    full_rescan=True,
                ),
                initial_result_loader=lambda: (
                    _make_unresolved(
                        operation_id="v6:1:1:rescan:7003"
                    ).findings_payload,
                    (),
                ),
                pre_publish_head_verifier=_fail_after_dispatch,
            )
        )
        self.assertEqual(out_neg.status, "hold")
        self.assertEqual(out_neg.diagnostic, "lost_write_outcome_unverified")
        neg_proofs = [
            rec
            for c in pr_neg.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, NonSubmissionProofRecord)
        ]
        self.assertEqual(neg_proofs, [])

        # Negative control 2: GitHubResponseTooLargeError (a ReviewInputError subclass raised
        # inside client.execute/transport) must NOT fabricate pre_dispatch_terminal_abort.
        pr_big = _SimulatedPRSurface(head_sha=HEAD_A)
        coord_big = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr_big)

        class _OversizedPostTransport(_ScriptedTransport):
            def request(
                self,
                method: str,
                path: str,
                **kwargs: Any,
            ) -> tuple[int, Mapping[str, str], Any]:
                if method == "POST" and path.endswith(f"/pulls/{PR_NUMBER}/reviews"):
                    raise GitHubResponseTooLargeError("oversized POST reply")
                return super().request(method, path, **kwargs)

        runner_big = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.example",
                oidc_token_provider=lambda: "oidc.jwt.big",
                opener=coord_big.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr_big.handle_wf),
            app_transport_factory=lambda _grant: _OversizedPostTransport(
                pr_big.handle_app
            ),
            clock=lambda: now,
            sleeper=lambda _sec: None,
            broker_fence_verifier=lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": coord_big.lease_epoch,
                "active_run_id": 5094,
                "active_run_attempt": 1,
                "run_status": "in_progress",
                "verified_by_broker": True,
            },
        )
        out_big = runner_big.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="v6:1:1:rescan:7004",
                event=GitHubEventKind.ISSUE_COMMENT,
                run_id=5094,
                run_attempt=1,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
                workflow_operation=WorkflowOperation(
                    HEAD_A,
                    "review",
                    lambda: None,
                    review_remaining=False,
                    full_rescan=True,
                ),
                initial_result_loader=lambda: (
                    _make_unresolved(
                        operation_id="v6:1:1:rescan:7004"
                    ).findings_payload,
                    (),
                ),
            )
        )
        self.assertEqual(out_big.status, "hold")
        big_proofs = [
            rec
            for c in pr_big.comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, NonSubmissionProofRecord)
        ]
        self.assertEqual(big_proofs, [])

    def test_workflow_event_transient_5xx_retries_while_403_fails_closed(self) -> None:
        from unittest import mock

        from review_sensei_github.v6_workflow_event import (
            resolve_workflow_event,
        )

        from review_sensei.errors import ReviewInputError

        class _StubHttp:
            def __init__(self, responses: dict[str, list[tuple[int, Any]]]) -> None:
                self.responses = responses
                self.calls: list[str] = []

            def repository_path(self, repo: str, suffix: str) -> str:
                return f"/repos/{repo}{suffix}"

            def request(
                self, _method: str, path: str, *, token: str
            ) -> tuple[int, Any]:
                self.calls.append(path)
                queue = self.responses[path]
                return queue.pop(0) if len(queue) > 1 else queue[0]

        pr_payload = {
            "number": PR_NUMBER,
            "state": "open",
            "draft": False,
            "head": {
                "sha": HEAD_A,
                "repo": {"id": REPO_ID, "full_name": f"{OWNER}/{REPO}", "fork": False},
            },
            "base": {
                "sha": "c" * 40,
                "repo": {"id": REPO_ID, "full_name": f"{OWNER}/{REPO}", "fork": False},
            },
        }
        event_payload = {
            "repository": {
                "full_name": f"{OWNER}/{REPO}",
                "id": REPO_ID,
                "fork": False,
                "default_branch": "main",
            },
            "sender": {"type": "User", "id": 9001, "login": "maintainer"},
            "inputs": {"pull_request_number": str(PR_NUMBER), "operation": "review"},
        }
        http_retry = _StubHttp(
            {
                f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}": [
                    (503, {"message": "upstream"}),
                    (200, pr_payload),
                ],
                f"/repos/{OWNER}/{REPO}/collaborators/maintainer/permission": [
                    (502, {"message": "bad gateway"}),
                    (200, {"permission": "maintain", "user": {"id": 9001}}),
                ],
            }
        )
        with (
            mock.patch.dict(
                os.environ,
                {
                    "GITHUB_ACTOR": "maintainer",
                    "GITHUB_ACTOR_ID": "9001",
                    "GITHUB_TRIGGERING_ACTOR": "maintainer",
                },
            ),
            mock.patch(
                "review_sensei_github.v6_workflow_event._TRANSIENT_RETRY_SLEEP"
            ) as sleep_mock,
        ):
            op = resolve_workflow_event(
                event=GitHubEventKind.WORKFLOW_DISPATCH,
                payload=event_payload,
                repository=f"{OWNER}/{REPO}",
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                expected_head=HEAD_A,
                ref="refs/heads/main",
                http=http_retry,  # type: ignore[arg-type]
                token="tok",
            )
            op.verify()
        self.assertEqual(op.head_sha, HEAD_A)
        self.assertEqual(sleep_mock.call_count, 2)

        http_403 = _StubHttp(
            {
                f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}": [(200, pr_payload)],
                f"/repos/{OWNER}/{REPO}/collaborators/maintainer/permission": [
                    (403, {"message": "denied"})
                ],
            }
        )
        with (
            mock.patch.dict(
                os.environ,
                {
                    "GITHUB_ACTOR": "maintainer",
                    "GITHUB_ACTOR_ID": "9001",
                    "GITHUB_TRIGGERING_ACTOR": "maintainer",
                },
            ),
            mock.patch(
                "review_sensei_github.v6_workflow_event._TRANSIENT_RETRY_SLEEP"
            ) as sleep_403,
        ):
            with self.assertRaises(ReviewInputError) as exc_ctx:
                resolve_workflow_event(
                    event=GitHubEventKind.WORKFLOW_DISPATCH,
                    payload=event_payload,
                    repository=f"{OWNER}/{REPO}",
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    expected_head=HEAD_A,
                    ref="refs/heads/main",
                    http=http_403,  # type: ignore[arg-type]
                    token="tok",
                )
        self.assertEqual(
            exc_ctx.exception.diagnostic, "v6_rescan_permission_unverified"
        )
        sleep_403.assert_not_called()

    def test_complete_reconcile_resumes_worker_cursor_and_fails_closed_on_budget(
        self,
    ) -> None:
        now = 1_764_200_000.0

        def _reconciling_409(pause: Mapping[str, Any]) -> None:
            raw = json.dumps(
                {
                    "error": "v6_lease_reconciling",
                    "diagnostic": {"code": "v6_lease_reconciling"},
                    "slot_state": "RECONCILING",
                    **pause,
                }
            ).encode("utf-8")
            raise HTTPError(
                "https://coordinator.invalid",
                409,
                "Conflict",
                hdrs={},  # type: ignore[arg-type]
                fp=io.BytesIO(raw),
            )

        def _make_cursor_opener(
            store: _SimulatedCoordinatorStore,
            pauses: list[dict[str, Any]],
            *,
            pauses_by_gen: dict[int, list[dict[str, Any]]] | None = None,
        ):
            def _open(request: Any, timeout: float | None = None) -> Any:
                route = urlsplit(request.full_url).path
                if route == "/github/v6/lease/complete-reconcile":
                    body = json.loads(request.data.decode("utf-8"))
                    gen_pauses = (
                        pauses_by_gen.get(body.get("generation"), [])
                        if pauses_by_gen is not None
                        else pauses
                    )
                    if gen_pauses:
                        store.calls.append((route, body))
                        _reconciling_409(gen_pauses.pop(0))
                return store.opener(request, timeout=timeout)

            return _open

        # 1 & 2. Seed RECONCILING predecessor (pre-publish failure), then verify BOTH
        # takeover complete_reconcile (gen 1: 2 advancing pauses @ 500ms) and
        # post-release complete_reconcile (gen 2: 1 pause @ 250ms) resume to IDLE cleanly.
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        pr.fail_review_status = 422
        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        sleeps: list[float] = []
        pauses_by_gen: dict[int, list[dict[str, Any]]] = {1: [], 2: []}
        unresolved = _make_unresolved(operation_id="op-cursor-resume")
        seed_runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.example",
                oidc_token_provider=lambda: "oidc.jwt.cursor",
                opener=_make_cursor_opener(
                    coord_store, [], pauses_by_gen=pauses_by_gen
                ),
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
            sleeper=sleeps.append,
        )
        first_out = seed_runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-cursor-resume",
                run_id=5101,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                initial_result_loader=lambda: (
                    unresolved.findings_payload,
                    (),
                ),
            )
        )
        self.assertEqual(first_out.status, "hold")
        self.assertEqual(coord_store.state, "RECONCILING")

        pr.fail_review_status = None
        pr.run_id = 5102
        pauses_by_gen[1].extend(
            [
                {
                    "reconcile_cursor_next_page": 14,
                    "reconcile_cursor_page_size": 12,
                    "retry_after_ms": 500,
                },
                {
                    "reconcile_cursor_next_page": 28,
                    "reconcile_cursor_page_size": 12,
                    "retry_after_ms": 500,
                },
            ]
        )
        pauses_by_gen[2].extend(
            [
                {
                    "reconcile_cursor_next_page": 2,
                    "reconcile_cursor_page_size": 12,
                    "retry_after_ms": 250,
                },
            ]
        )
        second_out = seed_runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-cursor-resume",
                run_id=5102,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                initial_result_loader=lambda: (
                    unresolved.findings_payload,
                    (),
                ),
            )
        )
        self.assertEqual(second_out.status, "completed")
        self.assertTrue(second_out.lease_released)
        self.assertEqual(second_out.coordinator_state, "IDLE")
        self.assertEqual(second_out.generation, 2)
        self.assertEqual(sleeps, [0.5, 0.5, 0.25])
        self.assertEqual(pauses_by_gen[1], [])
        self.assertEqual(pauses_by_gen[2], [])
        self.assertEqual(len(pr.reviews), 1)

        # 3. Fail closed when cursor metadata is absent, stalled, >30s, or exhausted.
        pr2 = _SimulatedPRSurface(head_sha=HEAD_A)
        pr2.fail_review_status = 422
        store_budget = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr2)
        budget_sleeps: list[float] = []
        budget_pauses: list[dict[str, Any]] = []
        budget_loader = lambda: (  # noqa: E731
            _make_unresolved(operation_id="op-cursor-budget").findings_payload,
            (),
        )
        budget_runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.example",
                oidc_token_provider=lambda: "oidc.jwt.budget",
                opener=_make_cursor_opener(store_budget, budget_pauses),
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr2.handle_wf),
            app_transport_factory=lambda _grant: _ScriptedTransport(pr2.handle_app),
            clock=lambda: now,
            sleeper=budget_sleeps.append,
        )
        seed_budget = budget_runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-cursor-budget",
                run_id=5103,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                initial_result_loader=budget_loader,
            )
        )
        self.assertEqual(seed_budget.status, "hold")
        self.assertEqual(store_budget.state, "RECONCILING")

        # 3a. Non-resumable 409 v6_lease_reconciling WITHOUT cursor metadata fails on attempt 1.
        store_budget.calls.clear()
        budget_pauses.extend([{"retry_after_ms": 500}])
        static_out = budget_runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-cursor-budget",
                run_id=5104,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                initial_result_loader=budget_loader,
            )
        )
        self.assertEqual(static_out.status, "hold")
        self.assertEqual(static_out.diagnostic, "v6_lease_reconciling")
        self.assertEqual(budget_sleeps, [])
        self.assertEqual(
            len(
                [
                    c
                    for c in store_budget.calls
                    if c[0] == "/github/v6/lease/complete-reconcile"
                ]
            ),
            1,
        )

        # 3b. Stalled unthrottled cursor (same page without retry_after_ms) fails closed on attempt 2.
        store_budget.calls.clear()
        budget_pauses.clear()
        budget_pauses.extend(
            [
                {"reconcile_cursor_next_page": 14, "reconcile_cursor_page_size": 12},
                {"reconcile_cursor_next_page": 14, "reconcile_cursor_page_size": 12},
            ]
        )
        stalled_out = budget_runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-cursor-budget",
                run_id=5105,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                initial_result_loader=budget_loader,
            )
        )
        self.assertEqual(stalled_out.status, "hold")
        self.assertEqual(stalled_out.diagnostic, "v6_lease_reconciling")
        self.assertEqual(
            len(
                [
                    c
                    for c in store_budget.calls
                    if c[0] == "/github/v6/lease/complete-reconcile"
                ]
            ),
            2,
        )

        # 3c. Single retry_after_ms > 30s must fail closed immediately without sleeping.
        budget_pauses.clear()
        budget_pauses.extend(
            [
                {
                    "reconcile_cursor_next_page": 14,
                    "reconcile_cursor_page_size": 12,
                    "retry_after_ms": 35_000,
                }
            ]
        )
        over_wait_out = budget_runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-cursor-budget",
                run_id=5106,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                initial_result_loader=budget_loader,
            )
        )
        self.assertEqual(over_wait_out.status, "hold")
        self.assertEqual(over_wait_out.diagnostic, "v6_lease_reconciling")
        self.assertEqual(budget_sleeps, [])

        # 3d. Exhausting 16 advancing continuations fails closed to HOLD v6_lease_reconciling.
        store_budget.calls.clear()
        budget_pauses.clear()
        budget_pauses.extend(
            [
                {
                    "reconcile_cursor_next_page": idx + 1,
                    "reconcile_cursor_page_size": 12,
                }
                for idx in range(20)
            ]
        )
        exhaust_out = budget_runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-cursor-budget",
                run_id=5107,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                initial_result_loader=budget_loader,
            )
        )
        self.assertEqual(exhaust_out.status, "hold")
        self.assertEqual(exhaust_out.diagnostic, "v6_lease_reconciling")
        complete_calls = [
            c
            for c in store_budget.calls
            if c[0] == "/github/v6/lease/complete-reconcile"
        ]
        self.assertEqual(len(complete_calls), 17)

    def test_sparse_owner_lineage_takeover_ignores_trailing_maintainer_state_comment(
        self,
    ) -> None:
        now = 1_764_200_000.0
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        o1 = _make_owner_record(
            slot_key=slot_key,
            generation=1,
            lease_epoch=1,
            operation_id="op-gen1",
        )
        # Generation 2 aborted pre-dispatch without writing an owner:v1 comment.
        o3 = _make_owner_record(
            slot_key=slot_key,
            generation=3,
            lease_epoch=3,
            operation_id="op-gen3",
            reservation_id="res-3-3",
        )
        ms = MaintainerStateRecord(
            record_id="maintainer-state:op-gen3:abc123",
            operation_id="op-gen3",
            pr_head_sha=HEAD_A,
            paused=False,
            dispositions=(),
            accepted_coverage_heads=(),
            accepted_media_heads=(),
            reassessed_human_fingerprints=(),
            actor="octo",
            updated_at="2026-11-27T00:05:00Z",
        )
        pr = _SimulatedPRSurface()
        pr.add_comment(format_v6_record_marker(o1), is_app=True)
        pr.add_comment(
            format_v6_record_marker(_make_unresolved(operation_id="op-gen4")),
            is_app=True,
        )
        o3_comment = pr.add_comment(format_v6_record_marker(o3), is_app=True)
        ms_comment = pr.add_comment(format_v6_record_marker(ms), is_app=True)
        self.assertGreater(ms_comment["id"], o3_comment["id"])

        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        coord_store.state = "RECONCILING"
        coord_store.generation = 3
        coord_store.lease_epoch = 3
        coord_store.token_cleared = True
        coord_store.owner_comment_id = o3_comment["id"]
        coord_store.owner_head_sha = HEAD_A

        read_only_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            broker_app_transport=_ScriptedTransport(pr.handle_app),
        )
        recon = V6RecoveryEngine(read_only_client).reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PRIVATE,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            old_generation=3,
            old_lease_epoch=3,
            expected_app_id=APP_ID,
            operation_id="op-gen4",
            current_head_sha=HEAD_A,
            token_cleared=True,
        )
        self.assertEqual(recon.reconciliation_outcome, "clean_receipts")
        self.assertIsNone(recon.blocker)
        self.assertEqual(recon.old_owner_comment_id, o3_comment["id"])
        self.assertEqual(len(recon.owner_lineage), 2)

        def strict_anchor_opener(req: Any, timeout: float = 0.0) -> Any:
            if req.full_url.endswith("/github/v6/lease/complete-reconcile"):
                body = json.loads((req.data or b"{}").decode("utf-8"))
                anchor_id = body.get("anchor_comment_id")
                if anchor_id is not None:
                    allowed = {
                        OWNER_SCHEMA,
                        INTENT_SCHEMA,
                        RECEIPT_SCHEMA,
                        NON_SUBMISSION_SCHEMA,
                        HOLD_SCHEMA,
                    }
                    c = next(
                        (item for item in pr.comments if item["id"] == anchor_id),
                        None,
                    )
                    parsed = (
                        extract_v6_record_markers(c["body"], strict=True)
                        if c is not None
                        else ()
                    )
                    if not parsed or getattr(parsed[0], "schema", None) not in allowed:
                        coord_store.state = "HOLD"
                        coord_store.last_reason_code = (
                            "v6_lease_slot_continuity_unproved"
                        )
                        return coord_store._err(
                            409,
                            "v6_lease_slot_continuity_unproved",
                            "v6_lease_slot_continuity_unproved",
                        )
            return coord_store.opener(req, timeout=timeout)

        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-jwt-token",
                opener=strict_anchor_opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-gen4",
                run_id=5002,
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
            )
        )
        self.assertEqual(outcome.status, "completed", outcome)
        self.assertEqual(outcome.coordinator_state, "IDLE")
        complete_calls = [
            p
            for path, p in coord_store.calls
            if path == "/github/v6/lease/complete-reconcile"
        ]
        self.assertEqual(complete_calls[0].get("anchor_comment_id"), o3_comment["id"])

    def test_early_integrity_holds_omit_non_owner_anchor_comment_id(self) -> None:
        now = 1_764_200_000.0
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER,
        )
        o1 = _make_owner_record(slot_key=slot_key, generation=1, lease_epoch=1)
        o1_competing = _make_owner_record(
            slot_key=slot_key,
            generation=1,
            lease_epoch=2,
            reservation_id="res-competing",
        )
        ms = MaintainerStateRecord(
            record_id="maintainer-state:op-1:def456",
            operation_id="op-1",
            pr_head_sha=HEAD_A,
            paused=False,
            dispositions=(),
            accepted_coverage_heads=(),
            accepted_media_heads=(),
            reassessed_human_fingerprints=(),
            actor="octo",
            updated_at="2026-11-27T00:05:00Z",
        )
        pr = _SimulatedPRSurface()
        pr.add_comment(format_v6_record_marker(o1), is_app=True)
        pr.add_comment(format_v6_record_marker(o1_competing), is_app=True)
        pr.add_comment(format_v6_record_marker(ms), is_app=True)

        coord_store = _SimulatedCoordinatorStore(clock=lambda: now, pr=pr)
        coord_store.state = "RECONCILING"
        coord_store.generation = 1
        coord_store.token_cleared = True

        def strict_anchor_opener(req: Any, timeout: float = 0.0) -> Any:
            if req.full_url.endswith("/github/v6/lease/complete-reconcile"):
                body = json.loads((req.data or b"{}").decode("utf-8"))
                anchor_id = body.get("anchor_comment_id")
                if anchor_id is not None:
                    allowed = {
                        OWNER_SCHEMA,
                        INTENT_SCHEMA,
                        RECEIPT_SCHEMA,
                        NON_SUBMISSION_SCHEMA,
                        HOLD_SCHEMA,
                    }
                    c = next(
                        (item for item in pr.comments if item["id"] == anchor_id),
                        None,
                    )
                    parsed = (
                        extract_v6_record_markers(c["body"], strict=True)
                        if c is not None
                        else ()
                    )
                    if not parsed or getattr(parsed[0], "schema", None) not in allowed:
                        coord_store.state = "HOLD"
                        coord_store.last_reason_code = (
                            "v6_lease_slot_continuity_unproved"
                        )
                        return coord_store._err(
                            409,
                            "v6_lease_slot_continuity_unproved",
                            "v6_lease_slot_continuity_unproved",
                        )
            return coord_store.opener(req, timeout=timeout)

        runner = V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "oidc-jwt-token",
                opener=strict_anchor_opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )
        outcome = runner.run(
            V6PilotRunConfig(
                provider="local-ollama",
                model="qwen3.5:4b",
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id="op-early-integrity",
                workflow_sha=WORKFLOW_SHA,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
            )
        )
        self.assertEqual(outcome.status, "hold")
        self.assertEqual(outcome.coordinator_state, "HOLD")
        self.assertEqual(outcome.diagnostic, "v6_competing_owner_marker")
        complete_calls = [
            p
            for path, p in coord_store.calls
            if path == "/github/v6/lease/complete-reconcile"
        ]
        self.assertEqual(len(complete_calls), 1)
        self.assertNotIn("anchor_comment_id", complete_calls[0])

        # Malformed App marker with a trailing maintainer-state:v1 comment also omits old_owner_comment_id.
        pr_malformed = _SimulatedPRSurface()
        pr_malformed.add_comment(
            '<!-- reviewsensei:v6:record sha256=deadbeef payload={"broken":true} -->',
            is_app=True,
        )
        pr_malformed.add_comment(format_v6_record_marker(ms), is_app=True)
        ro_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(pr_malformed.handle_wf),
            broker_app_transport=_ScriptedTransport(pr_malformed.handle_app),
        )
        recon = V6RecoveryEngine(ro_client).reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PRIVATE,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            old_generation=1,
            old_lease_epoch=1,
            expected_app_id=APP_ID,
            operation_id="op-malformed",
            current_head_sha=HEAD_A,
            token_cleared=True,
        )
        self.assertEqual(recon.blocker, "corrupted_app_ledger_marker")
        self.assertIsNone(recon.old_owner_comment_id)


if __name__ == "__main__":
    unittest.main()
