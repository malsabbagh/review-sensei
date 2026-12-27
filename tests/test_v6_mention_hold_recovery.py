"""Unit and integration tests for attested zero-call mention and reassessment hold recovery."""

from __future__ import annotations

import json
import unittest
from collections.abc import Mapping
from dataclasses import replace
from typing import Any
from unittest.mock import patch
from urllib.parse import urlsplit

from review_sensei_github.v6_coordinator_client import (
    V6CoordinatorClient,
    build_v6_slot_key,
)
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_mention_hold_recovery import (
    reconcile_zero_call_mention_binding_hold,
)
from review_sensei_github.v6_pilot_runner import V6PilotRunConfig, V6PilotRunner
from review_sensei_github.v6_recovery_engine import (
    RecoveryCompleted,
    TakeoverReconciliationResult,
    V6RecoveryEngine,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    OwnerMarkerRecord,
    ReassessmentPartRecord,
    ResultManifestRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient
from review_sensei_github.v6_workflow_event import WorkflowOperation

from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
    INSTALLATION_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    WORKFLOW_SHA,
    _make_owner_record,
    _ScriptedTransport,
    _SimulatedCoordinatorStore,
    _SimulatedPRSurface,
)

_MENTION_OP_ISSUE = f"v6:{REPO_ID}:{PR_NUMBER}:issue_reply:701"
_MENTION_OP_INLINE = f"v6:{REPO_ID}:{PR_NUMBER}:inline_reply:702"
_COMMAND_OP = f"v6:{REPO_ID}:{PR_NUMBER}:command:801"


def _slot_key() -> str:
    return build_v6_slot_key(
        host="github.com",
        app_id=APP_ID,
        installation_id=INSTALLATION_ID,
        base_repo_id=REPO_ID,
        pr_number=PR_NUMBER,
    )


def _make_mention_hold(
    *,
    slot_key: str,
    operation_id: str = _MENTION_OP_ISSUE,
    generation: int = 1,
    lease_epoch: int = 1,
    pr_head_sha: str = HEAD_A,
    reason_code: str = "v6_mention_binding_invalid",
    missing_evidence: tuple[str, ...] = ("retained_mention_result",),
    record_id: str | None = None,
) -> DurableHoldRecord:
    return DurableHoldRecord(
        record_id=record_id or f"hold:{operation_id}:{generation}:{lease_epoch}",
        slot_key=slot_key,
        generation=generation,
        lease_epoch=lease_epoch,
        operation_id=operation_id,
        pr_head_sha=pr_head_sha,
        reason_code=reason_code,
        missing_evidence=missing_evidence,
        held_at="2026-12-10T01:00:00Z",
    )


def _make_takeover_recon(
    *,
    hold: DurableHoldRecord,
    owner: OwnerMarkerRecord | None = None,
    owner_lineage: tuple[OwnerMarkerRecord, ...] | None = None,
    old_owner_comment_id: int | None = 100,
    blocker: str | None = "unresolved_durable_hold",
    reconciliation_outcome: str = "ambiguous_hold",
    unresolved_holds: tuple[DurableHoldRecord, ...] | None = None,
    reconciliation_evidence: dict[str, Any] | None = None,
) -> TakeoverReconciliationResult:
    holds = (hold,) if unresolved_holds is None else unresolved_holds
    lineage = (
        owner_lineage
        if owner_lineage is not None
        else ((owner,) if owner is not None else ())
    )
    ev = (
        {
            "old_generation": hold.generation,
            "intent_resolutions": [],
            **(
                {"old_owner_comment_id": old_owner_comment_id}
                if old_owner_comment_id is not None
                else {}
            ),
        }
        if reconciliation_evidence is None
        else reconciliation_evidence
    )
    return TakeoverReconciliationResult(
        reconciliation_outcome=reconciliation_outcome,
        adopted_effects=(),
        unsubmitted_intents=(),
        pending_unresolved_results=(),
        owner_lineage=lineage,
        unresolved_holds=holds,
        completed_operations=(),
        reconciliation_evidence=ev,
        old_owner_comment_id=old_owner_comment_id,
        blocker=blocker,
        missing_evidence=tuple(h.record_id for h in holds),
        anchor_comment_id=old_owner_comment_id,
    )


class _HoldResolvableStore(_SimulatedCoordinatorStore):
    def opener(self, request: Any, timeout: float | None = None) -> Any:
        if urlsplit(request.full_url).path == "/github/v6/lease/resolve-hold":
            payload = json.loads(request.data.decode("utf-8"))
            self.calls.append(("/github/v6/lease/resolve-hold", payload))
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
        return super().opener(request, timeout=timeout)


class ZeroCallMentionHoldRecoveryUnitTests(unittest.TestCase):
    def _ro_client(
        self, pr: _SimulatedPRSurface, *, call_counter: list[str] | None = None
    ) -> DualCredentialGitHubClient:
        def _handle(call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
            if call_counter is not None:
                call_counter.append(f"{call['method']}:{call['path']}")
            return pr.handle_wf(call)

        return DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(_handle),
            broker_app_transport=_ScriptedTransport(
                lambda _c: (
                    500,
                    {},
                    {"message": "read-only recovery must not call app"},
                )
            ),
        )

    def _call_reconcile(
        self,
        *,
        pr: _SimulatedPRSurface,
        recon: TakeoverReconciliationResult,
        slot_key: str,
        current_generation: int = 1,
        current_epoch: int = 1,
        current_operation_id: str = _COMMAND_OP,
        expected_app_id: int | None = APP_ID,
        call_counter: list[str] | None = None,
    ) -> TakeoverReconciliationResult:
        return reconcile_zero_call_mention_binding_hold(
            dual_client=self._ro_client(pr, call_counter=call_counter),
            takeover_recon=recon,
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            current_generation=current_generation,
            current_epoch=current_epoch,
            current_operation_id=current_operation_id,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=expected_app_id,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            now_epoch=1_765_000_000.0,
        )

    def test_attested_zero_call_mention_holds_reconcile_to_clean_receipts(self) -> None:
        slot_key = _slot_key()
        for op_id in (_MENTION_OP_ISSUE, _MENTION_OP_INLINE):
            with self.subTest(operation_id=op_id):
                pr = _SimulatedPRSurface(head_sha=HEAD_A)
                owner = _make_owner_record(
                    slot_key=slot_key,
                    operation_id=op_id,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
                owner_cid = pr.add_comment(format_v6_record_marker(owner), is_app=True)[
                    "id"
                ]
                hold = _make_mention_hold(slot_key=slot_key, operation_id=op_id)
                hold_cid = pr.add_comment(format_v6_record_marker(hold), is_app=True)[
                    "id"
                ]
                recon = _make_takeover_recon(
                    hold=hold, owner=owner, old_owner_comment_id=owner_cid
                )

                updated = self._call_reconcile(pr=pr, recon=recon, slot_key=slot_key)
                self.assertEqual(updated.reconciliation_outcome, "clean_receipts")
                self.assertIsNone(updated.blocker)
                self.assertEqual(updated.unresolved_holds, ())
                self.assertEqual(updated.missing_evidence, ())
                self.assertEqual(updated.prior_analysis_hold_comment_id, hold_cid)
                self.assertEqual(updated.old_owner_comment_id, owner_cid)

    def test_older_generation_zero_call_hold_fails_closed(self) -> None:
        slot_key = _slot_key()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        owner_gen1 = _make_owner_record(
            slot_key=slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        pr.add_comment(format_v6_record_marker(owner_gen1), is_app=True)
        hold_gen1 = _make_mention_hold(
            slot_key=slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
        )
        pr.add_comment(format_v6_record_marker(hold_gen1), is_app=True)
        owner_gen2 = _make_owner_record(
            slot_key=slot_key,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish",
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
        )
        owner2_cid = pr.add_comment(format_v6_record_marker(owner_gen2), is_app=True)[
            "id"
        ]
        recon = replace(
            _make_takeover_recon(
                hold=hold_gen1,
                owner_lineage=(owner_gen1, owner_gen2),
                old_owner_comment_id=owner2_cid,
                reconciliation_evidence={
                    "old_generation": 2,
                    "intent_resolutions": [],
                    "old_owner_comment_id": owner2_cid,
                },
            ),
            prior_analysis_hold_comment_id=None,
        )

        calls: list[str] = []
        updated = self._call_reconcile(
            pr=pr,
            recon=recon,
            slot_key=slot_key,
            current_generation=2,
            current_epoch=2,
            call_counter=calls,
        )
        self.assertEqual(updated, recon)
        self.assertEqual(calls, [])

    def test_noop_passthrough_makes_zero_github_api_calls(self) -> None:
        slot_key = _slot_key()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        hold = _make_mention_hold(slot_key=slot_key)
        cases = [
            (
                "blocker_none",
                replace(
                    _make_takeover_recon(hold=hold, blocker=None),
                    reconciliation_outcome="clean_receipts",
                    unresolved_holds=(),
                    missing_evidence=(),
                ),
                APP_ID,
            ),
            (
                "other_blocker",
                _make_takeover_recon(
                    hold=hold, blocker="ambiguous_batch_inference_outcome"
                ),
                APP_ID,
            ),
            (
                "empty_unresolved_holds",
                _make_takeover_recon(hold=hold, unresolved_holds=()),
                APP_ID,
            ),
            (
                "missing_expected_app_id",
                _make_takeover_recon(hold=hold),
                None,
            ),
        ]
        for label, recon, app_id in cases:
            with self.subTest(label=label):
                calls: list[str] = []
                out = self._call_reconcile(
                    pr=pr,
                    recon=recon,
                    slot_key=slot_key,
                    expected_app_id=app_id,
                    call_counter=calls,
                )
                self.assertEqual(out, recon)
                self.assertEqual(calls, [])

    def test_fail_closed_precheck_invariants(self) -> None:
        slot_key = _slot_key()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        owner_cid = pr.add_comment(format_v6_record_marker(owner), is_app=True)["id"]
        pr.add_comment(
            format_v6_record_marker(_make_mention_hold(slot_key=slot_key)),
            is_app=True,
        )

        base_hold = _make_mention_hold(slot_key=slot_key)
        other_slot = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER + 1,
        )
        other_hold = _make_mention_hold(
            slot_key=slot_key,
            operation_id=_MENTION_OP_INLINE,
            reason_code="v6_mention_analysis_failed",
        )

        bad_cases: list[tuple[str, TakeoverReconciliationResult, str, int, int]] = [
            (
                "after_provider_calls",
                _make_takeover_recon(
                    hold=replace(
                        base_hold,
                        missing_evidence=(
                            "retained_mention_result:after_provider_calls:1",
                        ),
                    ),
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "wrong_reason_mention_analysis_failed",
                _make_takeover_recon(
                    hold=replace(base_hold, reason_code="v6_mention_analysis_failed"),
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "wrong_reason_batch_unverified",
                _make_takeover_recon(
                    hold=replace(
                        base_hold,
                        reason_code="v6_batch_unverified:invalid_provider_output",
                    ),
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "non_mention_operation_id",
                _make_takeover_recon(
                    hold=replace(
                        base_hold,
                        operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish",
                    ),
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "wrong_slot_key",
                _make_takeover_recon(
                    hold=replace(base_hold, slot_key=other_slot),
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "future_generation",
                _make_takeover_recon(
                    hold=replace(base_hold, generation=2),
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "epoch_mismatch_same_generation",
                _make_takeover_recon(
                    hold=replace(base_hold, lease_epoch=2),
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "same_current_operation_id",
                _make_takeover_recon(
                    hold=base_hold,
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                ),
                _MENTION_OP_ISSUE,
                1,
                1,
            ),
            (
                "mixed_holds",
                _make_takeover_recon(
                    hold=base_hold,
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                    unresolved_holds=(base_hold, other_hold),
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "none_reconciliation_evidence",
                replace(
                    _make_takeover_recon(
                        hold=base_hold,
                        owner=owner,
                        old_owner_comment_id=owner_cid,
                    ),
                    reconciliation_evidence=None,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "non_empty_intent_resolutions",
                _make_takeover_recon(
                    hold=base_hold,
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                    reconciliation_evidence={
                        "old_generation": 1,
                        "intent_resolutions": [
                            {
                                "operation_id": _MENTION_OP_ISSUE,
                                "intent_comment_id": 102,
                                "resolution": "receipt_present",
                            }
                        ],
                    },
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "evidence_old_generation_mismatch",
                _make_takeover_recon(
                    hold=base_hold,
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                    reconciliation_evidence={
                        "old_generation": 2,
                        "intent_resolutions": [],
                        "old_owner_comment_id": owner_cid,
                    },
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "evidence_old_owner_comment_id_mismatch",
                _make_takeover_recon(
                    hold=base_hold,
                    owner=owner,
                    old_owner_comment_id=owner_cid,
                    reconciliation_evidence={
                        "old_generation": 1,
                        "intent_resolutions": [],
                        "old_owner_comment_id": owner_cid + 999,
                    },
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "owner_lineage_epoch_disagrees_with_hold",
                _make_takeover_recon(
                    hold=base_hold,
                    owner=replace(owner, lease_epoch=2),
                    old_owner_comment_id=owner_cid,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
            (
                "owner_lineage_empty",
                _make_takeover_recon(
                    hold=base_hold,
                    owner_lineage=(),
                    old_owner_comment_id=owner_cid,
                ),
                _COMMAND_OP,
                1,
                1,
            ),
        ]

        for label, recon, current_op, gen, epoch in bad_cases:
            with self.subTest(label=label):
                calls: list[str] = []
                out = self._call_reconcile(
                    pr=pr,
                    recon=recon,
                    slot_key=slot_key,
                    current_generation=gen,
                    current_epoch=epoch,
                    current_operation_id=current_op,
                    call_counter=calls,
                )
                self.assertEqual(out, recon)
                self.assertEqual(calls, [])

    def _base_valid_surface(
        self, *, app_owner: bool = True, app_hold: bool = True
    ) -> tuple[
        _SimulatedPRSurface, str, DurableHoldRecord, TakeoverReconciliationResult
    ]:
        slot_key = _slot_key()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        owner = _make_owner_record(
            slot_key=slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        owner_cid = pr.add_comment(format_v6_record_marker(owner), is_app=app_owner)[
            "id"
        ]
        hold = _make_mention_hold(slot_key=slot_key)
        pr.add_comment(format_v6_record_marker(hold), is_app=app_hold)
        recon = _make_takeover_recon(
            hold=hold, owner=owner, old_owner_comment_id=owner_cid
        )
        return pr, slot_key, hold, recon

    def test_fail_closed_on_missing_or_forged_markers(self) -> None:
        # Missing OwnerMarkerRecord
        pr_no_owner = _SimulatedPRSurface(head_sha=HEAD_A)
        slot_key = _slot_key()
        hold = _make_mention_hold(slot_key=slot_key)
        pr_no_owner.add_comment(format_v6_record_marker(hold), is_app=True)
        recon_no_owner = _make_takeover_recon(hold=hold, old_owner_comment_id=None)
        self.assertEqual(
            self._call_reconcile(
                pr=pr_no_owner, recon=recon_no_owner, slot_key=slot_key
            ),
            recon_no_owner,
        )

        # Forged non-App owner marker
        pr_forged_owner, slot_key, _, recon_forged_owner = self._base_valid_surface(
            app_owner=False, app_hold=True
        )
        self.assertEqual(
            self._call_reconcile(
                pr=pr_forged_owner, recon=recon_forged_owner, slot_key=slot_key
            ),
            recon_forged_owner,
        )

        # Forged non-App hold marker
        pr_forged_hold, slot_key, _, recon_forged_hold = self._base_valid_surface(
            app_owner=True, app_hold=False
        )
        self.assertEqual(
            self._call_reconcile(
                pr=pr_forged_hold, recon=recon_forged_hold, slot_key=slot_key
            ),
            recon_forged_hold,
        )

    def test_fail_closed_on_present_intents_results_or_batches(self) -> None:
        digest = "a" * 64
        plan = BatchPlanRecord(
            record_id=f"batch-plan:{_MENTION_OP_ISSUE}",
            operation_id=_MENTION_OP_ISSUE,
            base_sha="0" * 40,
            merge_base_sha="0" * 40,
            pr_head_sha=HEAD_A,
            inventory_sha256="d" * 64,
            policy_digest="e" * 64,
            configuration_digest="f" * 64,
            batches=({"batch_id": "b0", "primary_hunk_ids": ["a.py#h0"]},),
            max_provider_calls=1,
        )
        plan_sha = canonical_sha256(record_to_dict(plan))

        extra_records: list[tuple[str, Any]] = [
            (
                "write_intent_exact_op",
                WriteIntentRecord(
                    record_id=f"intent:{_MENTION_OP_ISSUE}:1",
                    operation_id=_MENTION_OP_ISSUE,
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="issue_reply",
                    payload_sha256=digest,
                    target_digest=digest,
                    generation=1,
                    target_location=f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments",
                ),
            ),
            (
                "write_intent_detail_op",
                WriteIntentRecord(
                    record_id=f"intent:{_MENTION_OP_ISSUE}:detail:0",
                    operation_id=f"{_MENTION_OP_ISSUE}:detail:0",
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="issue_comment",
                    payload_sha256=digest,
                    target_digest=digest,
                    generation=1,
                    target_location=f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments",
                ),
            ),
            (
                "write_intent_other_op_in_current_gen",
                WriteIntentRecord(
                    record_id="intent:other-op:1",
                    operation_id="other-op",
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="issue_comment",
                    payload_sha256=digest,
                    target_digest=digest,
                    generation=1,
                    target_location=f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments",
                ),
            ),
            (
                "write_intent_null_gen_matching_epoch",
                WriteIntentRecord(
                    record_id="intent:null-gen:1",
                    operation_id="other-op-null-gen",
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="issue_comment",
                    payload_sha256=digest,
                    target_digest=digest,
                    generation=None,
                    target_location=f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments",
                ),
            ),
            (
                "unresolved_result",
                UnresolvedResultRecord(
                    record_id=f"unresolved:{_MENTION_OP_ISSUE}",
                    operation_id=_MENTION_OP_ISSUE,
                    pr_head_sha=HEAD_A,
                    payload_sha256=digest,
                    findings_payload=(),
                    required_evidence_digests=(digest,),
                ),
            ),
            (
                "result_manifest",
                ResultManifestRecord(
                    record_id=f"manifest:{_MENTION_OP_ISSUE}",
                    operation_id=_MENTION_OP_ISSUE,
                    pr_head_sha=HEAD_A,
                    payload_sha256=digest,
                    part_record_ids=("part-0",),
                    part_comment_ids=(999,),
                    manifest={"total_parts": 1},
                ),
            ),
            (
                "reassessment_part",
                ReassessmentPartRecord(
                    record_id=f"reassessment-part:{_MENTION_OP_ISSUE}:0",
                    operation_id=_MENTION_OP_ISSUE,
                    pr_head_sha=HEAD_A,
                    binding=digest,
                    part_payload={"step": "anchor"},
                ),
            ),
            ("batch_plan", plan),
            (
                "batch_plan_manifest",
                BatchPlanManifestRecord(
                    record_id=f"batch-plan-manifest:{_MENTION_OP_ISSUE}",
                    operation_id=_MENTION_OP_ISSUE,
                    base_sha="0" * 40,
                    merge_base_sha="0" * 40,
                    pr_head_sha=HEAD_A,
                    inventory_sha256="d" * 64,
                    policy_digest="e" * 64,
                    configuration_digest="f" * 64,
                    max_provider_calls=1,
                    plan_sha256=plan_sha,
                    total_parts=1,
                    part_record_ids=("plan-part-0",),
                    part_sha256s=(digest,),
                    batch_count=1,
                ),
            ),
            (
                "batch_dispatch_mention_op",
                BatchDispatchRecord(
                    record_id=f"batch-dispatch:{_MENTION_OP_ISSUE}:b0:1",
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    batch_id="b0",
                    attempt=1,
                    plan_sha256=plan_sha,
                    prompt_sha256=digest,
                ),
            ),
            (
                "batch_dispatch_other_op_in_current_gen",
                BatchDispatchRecord(
                    record_id="batch-dispatch:other-op:b0:1",
                    operation_id="other-op",
                    generation=1,
                    batch_id="b0",
                    attempt=1,
                    plan_sha256=plan_sha,
                    prompt_sha256=digest,
                ),
            ),
            (
                "batch_attempt",
                BatchAttemptRecord(
                    record_id=f"batch-attempt:{_MENTION_OP_ISSUE}:b0:1",
                    operation_id=_MENTION_OP_ISSUE,
                    batch_id="b0",
                    attempt=1,
                    plan_sha256=plan_sha,
                    status="failed",
                    provider_calls=1,
                    diagnostic="provider_failed",
                ),
            ),
            (
                "batch_output",
                BatchOutputRecord(
                    record_id=f"batch-output:{_MENTION_OP_ISSUE}:b0:1",
                    operation_id=_MENTION_OP_ISSUE,
                    batch_id="b0",
                    plan_sha256=plan_sha,
                    hunk_ids_reviewed=("a.py#h0",),
                    findings=(),
                    summary="done",
                    provider="fixture",
                ),
            ),
            (
                "secondary_hold_after_provider_calls",
                _make_mention_hold(
                    slot_key=_slot_key(),
                    record_id=f"hold:{_MENTION_OP_ISSUE}:1:1:extra",
                    missing_evidence=(
                        "retained_mention_result:after_provider_calls:1",
                    ),
                ),
            ),
        ]

        for label, extra in extra_records:
            with self.subTest(label=label):
                pr, slot_key, _, recon = self._base_valid_surface()
                pr.add_comment(format_v6_record_marker(extra), is_app=True)
                out = self._call_reconcile(pr=pr, recon=recon, slot_key=slot_key)
                self.assertEqual(out, recon)

    def test_fail_closed_on_github_http_error(self) -> None:
        pr, slot_key, _, recon = self._base_valid_surface()

        def _failing_wf(_call: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
            return 500, {}, {"message": "internal error"}

        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(_failing_wf),
            broker_app_transport=_ScriptedTransport(
                lambda _c: (500, {}, {"message": "unused"})
            ),
        )
        out = reconcile_zero_call_mention_binding_hold(
            dual_client=client,
            takeover_recon=recon,
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            slot_key=slot_key,
            current_generation=1,
            current_epoch=1,
            current_operation_id=_COMMAND_OP,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            now_epoch=1_765_000_000.0,
        )
        self.assertEqual(out, recon)


class ZeroCallMentionHoldRunnerIntegrationTests(unittest.TestCase):
    def _setup_mention_hold_pr(
        self,
        *,
        slot_state: str,
        last_reason_code: str | None,
        hold_reason_code: str = "v6_mention_binding_invalid",
        hold_missing_evidence: tuple[str, ...] = ("retained_mention_result",),
        hold_op: str = _MENTION_OP_ISSUE,
    ) -> tuple[_SimulatedPRSurface, _HoldResolvableStore, int, int]:
        now = 1_765_000_000.0
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        store = _HoldResolvableStore(clock=lambda: now, pr=pr)
        store.state = slot_state
        store.last_reason_code = last_reason_code
        store.token_cleared = True
        store.drain_revocation_outcome = "204"
        store.generation = 1
        store.lease_epoch = 1
        store.owner_head_sha = HEAD_A
        store.live_head_sha = HEAD_A

        owner = _make_owner_record(
            slot_key=store.slot_key,
            operation_id=hold_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        owner_cid = pr.add_comment(format_v6_record_marker(owner), is_app=True)["id"]
        store.owner_comment_id = owner_cid

        hold = _make_mention_hold(
            slot_key=store.slot_key,
            operation_id=hold_op,
            reason_code=hold_reason_code,
            missing_evidence=hold_missing_evidence,
        )
        hold_cid = pr.add_comment(format_v6_record_marker(hold), is_app=True)["id"]
        return pr, store, owner_cid, hold_cid

    def _command_config(self) -> V6PilotRunConfig:
        return V6PilotRunConfig(
            provider="local-ollama",
            model="qwen3.5:4b",
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=_COMMAND_OP,
            workflow_sha=WORKFLOW_SHA,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            event=GitHubEventKind.ISSUE_COMMENT,
            analyze_fresh_pr=False,
            workflow_operation=WorkflowOperation(
                HEAD_A,
                "command",
                lambda: None,
                source_id=801,
                command_body="@reviewsensei override RS-123456 acceptable risk",
                command_actor="maintainer",
            ),
        )

    def _make_runner(
        self, pr: _SimulatedPRSurface, store: _HoldResolvableStore
    ) -> V6PilotRunner:
        now = 1_765_000_000.0
        return V6PilotRunner(
            coordinator=V6CoordinatorClient(
                base_url="https://coordinator.invalid",
                oidc_token_provider=lambda: "fixture",
                opener=store.opener,
                clock=lambda: now,
            ),
            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(pr.handle_app),
            clock=lambda: now,
        )

    def _fake_cmd_return(self) -> tuple[Any, ...]:
        fake_receipt = CompletionReceiptRecord(
            record_id=f"receipt:{_COMMAND_OP}:2",
            operation_id=_COMMAND_OP,
            writer_epoch=2,
            github_effect_id=9001,
            payload_sha256="a" * 64,
            completed_at="2026-12-10T01:05:00Z",
        )
        fake_outcome = RecoveryCompleted(
            operation_id=_COMMAND_OP,
            pr_head_sha=HEAD_A,
            receipt=fake_receipt,
            github_effect_id=9001,
            reconciled_from_existing_effect=False,
            used_pr_resident_result=False,
            model_calls_started=0,
            operation_model_calls_total=0,
        )
        return (
            fake_outcome,
            "completed",
            None,
            None,
            [],
            True,
            None,
            None,
            (),
            None,
        )

    def test_reconciling_zero_call_mention_hold_recovers_and_executes_command(
        self,
    ) -> None:
        pr, store, owner_cid, hold_cid = self._setup_mention_hold_pr(
            slot_state="RECONCILING",
            last_reason_code=None,
        )
        runner = self._make_runner(pr, store)
        with patch.object(
            runner,
            "_execute_maintainer_command",
            return_value=self._fake_cmd_return(),
        ) as cmd_mock:
            out = runner.run(self._command_config())

        self.assertEqual(out.status, "completed", out)
        cmd_mock.assert_called_once()
        self.assertIsNotNone(out.takeover_reconciliation)
        assert out.takeover_reconciliation is not None
        self.assertEqual(
            out.takeover_reconciliation.reconciliation_outcome, "clean_receipts"
        )
        self.assertIsNone(out.takeover_reconciliation.blocker)
        self.assertEqual(
            out.takeover_reconciliation.prior_analysis_hold_comment_id, hold_cid
        )

        resolve_calls = [
            payload
            for path, payload in store.calls
            if path == "/github/v6/lease/resolve-hold"
        ]
        self.assertEqual(resolve_calls, [])
        reconcile_calls = [
            payload
            for path, payload in store.calls
            if path == "/github/v6/lease/complete-reconcile"
            and payload.get("generation") == 1
        ]
        self.assertEqual(len(reconcile_calls), 1)
        self.assertEqual(reconcile_calls[0]["reconciliation_outcome"], "clean_receipts")
        self.assertEqual(reconcile_calls[0]["anchor_comment_id"], owner_cid)

    def test_hold_state_zero_call_mention_hold_resolves_and_executes_command(
        self,
    ) -> None:
        for reason_code in (
            "v6_lease_hold",
            "v6_lease_reconciliation_evidence_invalid",
        ):
            with self.subTest(last_reason_code=reason_code):
                pr, store, owner_cid, hold_cid = self._setup_mention_hold_pr(
                    slot_state="HOLD",
                    last_reason_code=reason_code,
                    hold_op=_MENTION_OP_INLINE,
                )
                runner = self._make_runner(pr, store)
                with patch.object(
                    runner,
                    "_execute_maintainer_command",
                    return_value=self._fake_cmd_return(),
                ) as cmd_mock:
                    out = runner.run(self._command_config())

                self.assertEqual(out.status, "completed", out)
                cmd_mock.assert_called_once()
                resolve_calls = [
                    payload
                    for path, payload in store.calls
                    if path == "/github/v6/lease/resolve-hold"
                ]
                self.assertEqual(len(resolve_calls), 1)
                self.assertEqual(resolve_calls[0]["hold_record_comment_id"], hold_cid)
                self.assertEqual(resolve_calls[0]["resolution_kind"], "enter_reconcile")
                self.assertEqual(resolve_calls[0]["anchor_comment_id"], owner_cid)
                reconcile_calls = [
                    payload
                    for path, payload in store.calls
                    if path == "/github/v6/lease/complete-reconcile"
                    and payload.get("generation") == 1
                ]
                self.assertEqual(len(reconcile_calls), 1)
                self.assertEqual(
                    reconcile_calls[0]["reconciliation_outcome"], "clean_receipts"
                )
                self.assertEqual(reconcile_calls[0]["anchor_comment_id"], owner_cid)

    def test_same_head_maintainer_command_keeps_normal_review_hold_fail_closed(
        self,
    ) -> None:
        review_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        now = 1_765_000_000.0
        store = _HoldResolvableStore(clock=lambda: now, pr=pr)
        store.state = "HOLD"
        store.last_reason_code = "v6_lease_hold"
        store.token_cleared = True
        store.drain_revocation_outcome = "204"
        store.generation = 1
        store.lease_epoch = 1
        store.owner_head_sha = HEAD_A
        store.live_head_sha = HEAD_A

        owner = _make_owner_record(
            slot_key=store.slot_key,
            operation_id=review_op,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        store.owner_comment_id = pr.add_comment(
            format_v6_record_marker(owner), is_app=True
        )["id"]
        plan = BatchPlanRecord(
            record_id=f"batch-plan:{review_op}",
            operation_id=review_op,
            base_sha="0" * 40,
            merge_base_sha="0" * 40,
            pr_head_sha=HEAD_A,
            inventory_sha256="d" * 64,
            policy_digest="e" * 64,
            configuration_digest="f" * 64,
            batches=({"batch_id": "b0", "primary_hunk_ids": ["a.py#h0"]},),
            max_provider_calls=2,
        )
        plan_sha = canonical_sha256(record_to_dict(plan))
        pr.add_comment(format_v6_record_marker(plan), is_app=True)
        pr.add_comment(
            format_v6_record_marker(
                BatchDispatchRecord(
                    record_id=f"batch-dispatch:{review_op}:b0:1",
                    operation_id=review_op,
                    generation=1,
                    batch_id="b0",
                    attempt=1,
                    plan_sha256=plan_sha,
                    prompt_sha256=canonical_sha256(dict(plan.batches[0])),
                )
            ),
            is_app=True,
        )
        pr.add_comment(
            format_v6_record_marker(
                BatchAttemptRecord(
                    record_id=f"batch-attempt:{review_op}:b0:1",
                    operation_id=review_op,
                    batch_id="b0",
                    attempt=1,
                    plan_sha256=plan_sha,
                    status="partial",
                    provider_calls=1,
                    diagnostic="v6_batch_unverified:invalid_provider_output",
                )
            ),
            is_app=True,
        )
        pr.add_comment(
            format_v6_record_marker(
                DurableHoldRecord(
                    record_id=f"hold:{review_op}:1:1",
                    slot_key=store.slot_key,
                    generation=1,
                    lease_epoch=1,
                    operation_id=review_op,
                    pr_head_sha=HEAD_A,
                    reason_code="v6_batch_unverified:invalid_provider_output",
                    missing_evidence=(
                        "batch_attempt:b0:attempt:1:calls:1:status:partial",
                    ),
                    held_at="2026-12-10T01:00:00Z",
                )
            ),
            is_app=True,
        )

        runner = self._make_runner(pr, store)
        with patch.object(runner, "_execute_maintainer_command") as cmd_mock:
            out = runner.run(self._command_config())

        self.assertEqual(out.status, "hold")
        cmd_mock.assert_not_called()
        self.assertFalse(
            any(path == "/github/v6/lease/resolve-hold" for path, _ in store.calls)
        )

    def test_same_head_maintainer_command_keeps_paid_mention_hold_fail_closed(
        self,
    ) -> None:
        pr, store, _owner_cid, _hold_cid = self._setup_mention_hold_pr(
            slot_state="HOLD",
            last_reason_code="v6_lease_hold",
            hold_missing_evidence=("retained_mention_result:after_provider_calls:1",),
        )
        runner = self._make_runner(pr, store)
        with patch.object(runner, "_execute_maintainer_command") as cmd_mock:
            out = runner.run(self._command_config())

        self.assertEqual(out.status, "hold")
        cmd_mock.assert_not_called()
        self.assertFalse(
            any(path == "/github/v6/lease/resolve-hold" for path, _ in store.calls)
        )

    def test_hold_state_with_uncleared_token_stays_fail_closed(self) -> None:
        pr, store, _owner_cid, _hold_cid = self._setup_mention_hold_pr(
            slot_state="HOLD",
            last_reason_code="v6_lease_hold",
        )
        store.token_cleared = False
        runner = self._make_runner(pr, store)
        with patch.object(runner, "_execute_maintainer_command") as cmd_mock:
            out = runner.run(self._command_config())

        self.assertEqual(out.status, "hold")
        cmd_mock.assert_not_called()
        self.assertFalse(
            any(path == "/github/v6/lease/resolve-hold" for path, _ in store.calls)
        )

    def test_runner_fails_closed_when_owner_generation_or_epoch_disagrees_with_hold(
        self,
    ) -> None:
        now = 1_765_000_000.0
        for owner_gen, owner_epoch in ((1, 2), (2, 1)):
            with self.subTest(owner_gen=owner_gen, owner_epoch=owner_epoch):
                pr = _SimulatedPRSurface(head_sha=HEAD_A)
                store = _HoldResolvableStore(clock=lambda: now, pr=pr)
                store.state = "HOLD"
                store.last_reason_code = "v6_lease_hold"
                store.token_cleared = True
                store.generation = 1
                store.lease_epoch = 1
                store.owner_head_sha = HEAD_A
                store.live_head_sha = HEAD_A

                owner = _make_owner_record(
                    slot_key=store.slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=owner_gen,
                    lease_epoch=owner_epoch,
                    pr_head_sha=HEAD_A,
                )
                store.owner_comment_id = pr.add_comment(
                    format_v6_record_marker(owner), is_app=True
                )["id"]
                hold = _make_mention_hold(
                    slot_key=store.slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                )
                pr.add_comment(format_v6_record_marker(hold), is_app=True)

                runner = self._make_runner(pr, store)
                with patch.object(runner, "_execute_maintainer_command") as cmd_mock:
                    out = runner.run(self._command_config())

                self.assertEqual(out.status, "hold")
                cmd_mock.assert_not_called()
                self.assertFalse(
                    any(
                        path == "/github/v6/lease/resolve-hold"
                        for path, _ in store.calls
                    )
                )

    def test_runner_fails_closed_on_future_or_unlinked_older_hold(self) -> None:
        now = 1_765_000_000.0

        # Future hold (hold.generation > current_generation) must fail closed.
        pr_future = _SimulatedPRSurface(head_sha=HEAD_A)
        store_future = _HoldResolvableStore(clock=lambda: now, pr=pr_future)
        store_future.state = "HOLD"
        store_future.last_reason_code = "v6_lease_hold"
        store_future.token_cleared = True
        store_future.generation = 1
        store_future.lease_epoch = 1
        store_future.owner_head_sha = HEAD_A
        store_future.live_head_sha = HEAD_A
        owner_gen1 = _make_owner_record(
            slot_key=store_future.slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        store_future.owner_comment_id = pr_future.add_comment(
            format_v6_record_marker(owner_gen1), is_app=True
        )["id"]
        future_hold = _make_mention_hold(
            slot_key=store_future.slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=2,
            lease_epoch=2,
        )
        pr_future.add_comment(format_v6_record_marker(future_hold), is_app=True)

        runner_future = self._make_runner(pr_future, store_future)
        with patch.object(runner_future, "_execute_maintainer_command") as cmd_mock:
            out_future = runner_future.run(self._command_config())
        self.assertEqual(out_future.status, "hold")
        cmd_mock.assert_not_called()
        self.assertFalse(
            any(
                path == "/github/v6/lease/resolve-hold"
                for path, _ in store_future.calls
            )
        )

        # Older hold (generation < current_generation) without current-gen lineage fails closed.
        pr_old = _SimulatedPRSurface(head_sha=HEAD_A)
        store_old = _HoldResolvableStore(clock=lambda: now, pr=pr_old)
        store_old.state = "HOLD"
        store_old.last_reason_code = "v6_lease_hold"
        store_old.token_cleared = True
        store_old.generation = 2
        store_old.lease_epoch = 2
        store_old.owner_head_sha = HEAD_A
        store_old.live_head_sha = HEAD_A
        owner_old = _make_owner_record(
            slot_key=store_old.slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        owner_old_cid = pr_old.add_comment(
            format_v6_record_marker(owner_old), is_app=True
        )["id"]
        store_old.owner_comment_id = owner_old_cid
        old_hold = _make_mention_hold(
            slot_key=store_old.slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
        )
        pr_old.add_comment(format_v6_record_marker(old_hold), is_app=True)

        runner_old = self._make_runner(pr_old, store_old)
        with patch.object(runner_old, "_execute_maintainer_command") as cmd_mock_old:
            out_old = runner_old.run(self._command_config())
        self.assertEqual(out_old.status, "hold")
        cmd_mock_old.assert_not_called()
        self.assertFalse(
            any(path == "/github/v6/lease/resolve-hold" for path, _ in store_old.calls)
        )

    def test_same_head_command_v6_lease_hold_fails_closed_on_invalid_lineage_or_evidence(
        self,
    ) -> None:
        now = 1_765_000_000.0
        pr, store, owner_cid, hold_cid = self._setup_mention_hold_pr(
            slot_state="HOLD",
            last_reason_code="v6_lease_hold",
        )
        owner = _make_owner_record(
            slot_key=store.slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        other_slot = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=PR_NUMBER + 1,
        )
        bad_recons = [
            (
                "evidence_old_generation_mismatch",
                TakeoverReconciliationResult(
                    reconciliation_outcome="clean_receipts",
                    adopted_effects=(),
                    unsubmitted_intents=(),
                    pending_unresolved_results=(),
                    owner_lineage=(owner,),
                    unresolved_holds=(),
                    completed_operations=(),
                    reconciliation_evidence={
                        "old_generation": 2,
                        "intent_resolutions": [],
                        "old_owner_comment_id": owner_cid,
                    },
                    old_owner_comment_id=owner_cid,
                    prior_analysis_hold_comment_id=hold_cid,
                    blocker=None,
                    anchor_comment_id=owner_cid,
                ),
            ),
            (
                "owner_lineage_wrong_slot_key",
                TakeoverReconciliationResult(
                    reconciliation_outcome="clean_receipts",
                    adopted_effects=(),
                    unsubmitted_intents=(),
                    pending_unresolved_results=(),
                    owner_lineage=(replace(owner, slot_key=other_slot),),
                    unresolved_holds=(),
                    completed_operations=(),
                    reconciliation_evidence={
                        "old_generation": 1,
                        "intent_resolutions": [],
                        "old_owner_comment_id": owner_cid,
                    },
                    old_owner_comment_id=owner_cid,
                    prior_analysis_hold_comment_id=hold_cid,
                    blocker=None,
                    anchor_comment_id=owner_cid,
                ),
            ),
            (
                "missing_current_gen_owner_in_lineage",
                TakeoverReconciliationResult(
                    reconciliation_outcome="clean_receipts",
                    adopted_effects=(),
                    unsubmitted_intents=(),
                    pending_unresolved_results=(),
                    owner_lineage=(),
                    unresolved_holds=(),
                    completed_operations=(),
                    reconciliation_evidence={
                        "old_generation": 1,
                        "intent_resolutions": [],
                        "old_owner_comment_id": owner_cid,
                    },
                    old_owner_comment_id=owner_cid,
                    prior_analysis_hold_comment_id=hold_cid,
                    blocker=None,
                    anchor_comment_id=owner_cid,
                ),
            ),
            (
                "missing_hold_cid",
                TakeoverReconciliationResult(
                    reconciliation_outcome="clean_receipts",
                    adopted_effects=(),
                    unsubmitted_intents=(),
                    pending_unresolved_results=(),
                    owner_lineage=(owner,),
                    unresolved_holds=(),
                    completed_operations=(),
                    reconciliation_evidence={
                        "old_generation": 1,
                        "intent_resolutions": [],
                        "old_owner_comment_id": owner_cid,
                    },
                    old_owner_comment_id=owner_cid,
                    prior_analysis_hold_comment_id=None,
                    blocker=None,
                    anchor_comment_id=owner_cid,
                ),
            ),
            (
                "owner_lineage_wrong_generation",
                TakeoverReconciliationResult(
                    reconciliation_outcome="ambiguous_hold",
                    adopted_effects=(),
                    unsubmitted_intents=(),
                    pending_unresolved_results=(),
                    owner_lineage=(replace(owner, generation=2),),
                    unresolved_holds=(
                        _make_mention_hold(
                            slot_key=store.slot_key,
                            operation_id=_MENTION_OP_ISSUE,
                            generation=1,
                            lease_epoch=1,
                        ),
                    ),
                    completed_operations=(),
                    reconciliation_evidence={
                        "old_generation": 1,
                        "intent_resolutions": [],
                        "old_owner_comment_id": owner_cid,
                    },
                    old_owner_comment_id=owner_cid,
                    blocker="unresolved_durable_hold",
                    missing_evidence=(f"hold:{_MENTION_OP_ISSUE}:1:1",),
                    anchor_comment_id=owner_cid,
                ),
            ),
        ]

        for label, bad_recon in bad_recons:
            with self.subTest(label=label):
                store_case = _HoldResolvableStore(clock=lambda: now, pr=pr)
                store_case.state = "HOLD"
                store_case.last_reason_code = "v6_lease_hold"
                store_case.token_cleared = True
                store_case.generation = 1
                store_case.lease_epoch = 1
                store_case.owner_head_sha = HEAD_A
                store_case.live_head_sha = HEAD_A
                store_case.owner_comment_id = owner_cid
                runner = self._make_runner(pr, store_case)
                with (
                    patch.object(
                        V6RecoveryEngine,
                        "reconcile_takeover_read_only",
                        return_value=bad_recon,
                    ),
                    patch.object(runner, "_execute_maintainer_command") as cmd_mock,
                ):
                    out = runner.run(self._command_config())

                self.assertEqual(out.status, "hold")
                cmd_mock.assert_not_called()
                self.assertFalse(
                    any(
                        path == "/github/v6/lease/resolve-hold"
                        for path, _ in store_case.calls
                    )
                )

    def test_same_head_command_v6_lease_hold_fails_closed_without_attested_mention_hold(
        self,
    ) -> None:
        now = 1_765_000_000.0
        review_op = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A[:12]}:pr_review_publish"

        # (a) Non-mention review op in v6_lease_hold with zero batch records stays fail-closed.
        pr_review = _SimulatedPRSurface(head_sha=HEAD_A)
        store_review = _HoldResolvableStore(clock=lambda: now, pr=pr_review)
        store_review.state = "HOLD"
        store_review.last_reason_code = "v6_lease_hold"
        store_review.token_cleared = True
        store_review.generation = 1
        store_review.lease_epoch = 1
        store_review.owner_head_sha = HEAD_A
        store_review.live_head_sha = HEAD_A
        store_review.owner_comment_id = pr_review.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=store_review.slot_key,
                    operation_id=review_op,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )["id"]
        runner_review = self._make_runner(pr_review, store_review)
        with patch.object(runner_review, "_execute_maintainer_command") as cmd_mock:
            out_review = runner_review.run(self._command_config())
        self.assertEqual(out_review.status, "hold")
        self.assertEqual(out_review.diagnostic, "v6_lease_hold")
        cmd_mock.assert_not_called()
        self.assertFalse(
            any(
                path == "/github/v6/lease/resolve-hold"
                for path, _ in store_review.calls
            )
        )

        # (b) Mention op that wrote OwnerMarkerRecord and crashed without DurableHoldRecord stays fail-closed.
        pr_no_hold = _SimulatedPRSurface(head_sha=HEAD_A)
        store_no_hold = _HoldResolvableStore(clock=lambda: now, pr=pr_no_hold)
        store_no_hold.state = "HOLD"
        store_no_hold.last_reason_code = "v6_lease_hold"
        store_no_hold.token_cleared = True
        store_no_hold.generation = 1
        store_no_hold.lease_epoch = 1
        store_no_hold.owner_head_sha = HEAD_A
        store_no_hold.live_head_sha = HEAD_A
        store_no_hold.owner_comment_id = pr_no_hold.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=store_no_hold.slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )["id"]
        runner_no_hold = self._make_runner(pr_no_hold, store_no_hold)
        with patch.object(runner_no_hold, "_execute_maintainer_command") as cmd_mock:
            out_no_hold = runner_no_hold.run(self._command_config())
        self.assertEqual(out_no_hold.status, "hold")
        self.assertEqual(out_no_hold.diagnostic, "v6_lease_hold")
        cmd_mock.assert_not_called()
        self.assertFalse(
            any(
                path == "/github/v6/lease/resolve-hold"
                for path, _ in store_no_hold.calls
            )
        )

        # (c) Non-mention op with after_provider_calls: in v6_lease_hold stays fail-closed.
        pr_paid_non_mention, store_paid_non_mention, _, _ = self._setup_mention_hold_pr(
            slot_state="HOLD",
            last_reason_code="v6_lease_hold",
            hold_op=review_op,
            hold_missing_evidence=("retained_mention_result:after_provider_calls:1",),
        )
        runner_paid_non_mention = self._make_runner(
            pr_paid_non_mention, store_paid_non_mention
        )
        with patch.object(
            runner_paid_non_mention, "_execute_maintainer_command"
        ) as cmd_mock:
            out_paid_non_mention = runner_paid_non_mention.run(self._command_config())
        self.assertEqual(out_paid_non_mention.status, "hold")
        cmd_mock.assert_not_called()
        self.assertFalse(
            any(
                path == "/github/v6/lease/resolve-hold"
                for path, _ in store_paid_non_mention.calls
            )
        )

    def test_zero_call_reassessment_target_rejections_reconcile_while_inventory_errors_fail_closed(
        self,
    ) -> None:
        unit_suite = ZeroCallMentionHoldRecoveryUnitTests()
        slot_key = _slot_key()

        for reason_code in (
            "v6_reassessment_target_not_pending",
            "v6_reassessment_target_ambiguous",
            "v6_reassessment_target_request_invalid",
        ):
            with self.subTest(recoverable_reason=reason_code):
                pr, store, owner_cid, hold_cid = self._setup_mention_hold_pr(
                    slot_state="HOLD",
                    last_reason_code=reason_code,
                    hold_reason_code=reason_code,
                )
                runner = self._make_runner(pr, store)
                with patch.object(
                    runner,
                    "_execute_maintainer_command",
                    return_value=self._fake_cmd_return(),
                ) as cmd_mock:
                    out = runner.run(self._command_config())

                self.assertEqual(out.status, "completed", out)
                cmd_mock.assert_called_once()
                resolve_calls = [
                    payload
                    for path, payload in store.calls
                    if path == "/github/v6/lease/resolve-hold"
                ]
                self.assertEqual(len(resolve_calls), 1)
                self.assertEqual(resolve_calls[0]["hold_record_comment_id"], hold_cid)
                self.assertEqual(resolve_calls[0]["anchor_comment_id"], owner_cid)

        # Matches PR #742 slot state: last_reason_code="v6_lease_hold" wrapping a
        # current-generation zero-call v6_reassessment_target_not_pending hold.
        pr_wrapped, store_wrapped, owner_cid_w, hold_cid_w = (
            self._setup_mention_hold_pr(
                slot_state="HOLD",
                last_reason_code="v6_lease_hold",
                hold_reason_code="v6_reassessment_target_not_pending",
            )
        )
        runner_wrapped = self._make_runner(pr_wrapped, store_wrapped)
        with patch.object(
            runner_wrapped,
            "_execute_maintainer_command",
            return_value=self._fake_cmd_return(),
        ) as cmd_mock:
            out_wrapped = runner_wrapped.run(self._command_config())
        self.assertEqual(out_wrapped.status, "completed", out_wrapped)
        cmd_mock.assert_called_once()
        resolve_calls_w = [
            payload
            for path, payload in store_wrapped.calls
            if path == "/github/v6/lease/resolve-hold"
        ]
        self.assertEqual(len(resolve_calls_w), 1)
        self.assertEqual(resolve_calls_w[0]["hold_record_comment_id"], hold_cid_w)
        self.assertEqual(resolve_calls_w[0]["anchor_comment_id"], owner_cid_w)

        # Inventory integrity failure stays strictly fail-closed end-to-end.
        pr_inv, store_inv, _, _ = self._setup_mention_hold_pr(
            slot_state="HOLD",
            last_reason_code="v6_reassessment_target_inventory_unverified",
            hold_reason_code="v6_reassessment_target_inventory_unverified",
        )
        runner_inv = self._make_runner(pr_inv, store_inv)
        with patch.object(runner_inv, "_execute_maintainer_command") as cmd_mock:
            out_inv = runner_inv.run(self._command_config())
        self.assertEqual(out_inv.status, "hold")
        cmd_mock.assert_not_called()
        self.assertFalse(
            any(path == "/github/v6/lease/resolve-hold" for path, _ in store_inv.calls)
        )

        # Unit-level fail-closed guards on v6_reassessment_target_not_pending:
        # wrong missing_evidence, after_provider_calls, reassessment part, older gen.
        for label, hold_kwargs, extra in [
            (
                "wrong_missing_evidence",
                {
                    "reason_code": "v6_reassessment_target_not_pending",
                    "missing_evidence": ("current_targeted_reassessment",),
                },
                None,
            ),
            (
                "after_provider_calls",
                {
                    "reason_code": "v6_reassessment_target_not_pending",
                    "missing_evidence": (
                        "retained_mention_result:after_provider_calls:1",
                    ),
                },
                None,
            ),
            (
                "inventory_unverified_unit",
                {
                    "reason_code": "v6_reassessment_target_inventory_unverified",
                    "missing_evidence": ("retained_mention_result",),
                },
                None,
            ),
            (
                "reassessment_part_present",
                {
                    "reason_code": "v6_reassessment_target_not_pending",
                    "missing_evidence": ("retained_mention_result",),
                },
                ReassessmentPartRecord(
                    record_id=f"reassessment-part:{_MENTION_OP_ISSUE}:0",
                    operation_id=_MENTION_OP_ISSUE,
                    pr_head_sha=HEAD_A,
                    binding="c" * 64,
                    part_payload={"step": "anchor"},
                ),
            ),
        ]:
            with self.subTest(fail_closed=label):
                pr_case = _SimulatedPRSurface(head_sha=HEAD_A)
                owner = _make_owner_record(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
                o_cid = pr_case.add_comment(
                    format_v6_record_marker(owner), is_app=True
                )["id"]
                hold = _make_mention_hold(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    **hold_kwargs,
                )
                pr_case.add_comment(format_v6_record_marker(hold), is_app=True)
                if extra is not None:
                    pr_case.add_comment(format_v6_record_marker(extra), is_app=True)
                recon = _make_takeover_recon(
                    hold=hold, owner=owner, old_owner_comment_id=o_cid
                )
                out_u = unit_suite._call_reconcile(
                    pr=pr_case, recon=recon, slot_key=slot_key
                )
                self.assertEqual(out_u, recon)

        # Older-generation v6_reassessment_target_not_pending must also fail closed.
        pr_old = _SimulatedPRSurface(head_sha=HEAD_A)
        owner_gen1 = _make_owner_record(
            slot_key=slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
            pr_head_sha=HEAD_A,
        )
        o1_cid = pr_old.add_comment(format_v6_record_marker(owner_gen1), is_app=True)[
            "id"
        ]
        hold_gen1 = _make_mention_hold(
            slot_key=slot_key,
            operation_id=_MENTION_OP_ISSUE,
            generation=1,
            lease_epoch=1,
            reason_code="v6_reassessment_target_not_pending",
        )
        pr_old.add_comment(format_v6_record_marker(hold_gen1), is_app=True)
        recon_old = _make_takeover_recon(
            hold=hold_gen1,
            owner=owner_gen1,
            old_owner_comment_id=o1_cid,
            reconciliation_evidence={"old_generation": 2, "intent_resolutions": []},
        )
        out_old = unit_suite._call_reconcile(
            pr=pr_old,
            recon=recon_old,
            slot_key=slot_key,
            current_generation=2,
            current_epoch=2,
        )
        self.assertEqual(out_old, recon_old)

    def test_superseded_zero_call_mention_hold_unblocks_later_generation_while_unlinked_hold_stays_closed(
        self,
    ) -> None:
        from review_sensei_github.v6_recovery_engine import (
            RecoveryRequest,
            V6RecoveryEngine,
        )
        from review_sensei_github.v6_recovery_ledger import WriterOwnershipProof

        now = 1_765_000_000.0
        for reason_code in (
            "v6_reassessment_target_not_pending",
            "v6_mention_binding_invalid",
        ):
            with self.subTest(superseded_reason=reason_code):
                pr = _SimulatedPRSurface(head_sha=HEAD_A)
                store = _HoldResolvableStore(clock=lambda: now, pr=pr)
                slot_key = store.slot_key

                # Gen 1: zero-call mention/reassessment hold
                owner1 = _make_owner_record(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
                pr.add_comment(format_v6_record_marker(owner1), is_app=True)
                hold1 = _make_mention_hold(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    reason_code=reason_code,
                )
                pr.add_comment(format_v6_record_marker(hold1), is_app=True)

                # Gen 2: later owner completed command cleanly on same head
                op2 = f"v6:{REPO_ID}:{PR_NUMBER}:command:801"
                owner2 = _make_owner_record(
                    slot_key=slot_key,
                    operation_id=op2,
                    generation=2,
                    lease_epoch=2,
                    pr_head_sha=HEAD_A,
                )
                pr.add_comment(format_v6_record_marker(owner2), is_app=True)

                def _app_with_epoch3(
                    call: dict[str, Any],
                ) -> tuple[int, Mapping[str, str], Any]:
                    if "/actions/runs/" in call["path"]:
                        return (
                            200,
                            {"X-RateLimit-Remaining": "4999"},
                            {
                                "id": 5003,
                                "run_attempt": 1,
                                "status": "in_progress",
                                "writer_epoch": 3,
                            },
                        )
                    return pr.handle_app(call)

                client = DualCredentialGitHubClient(
                    workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                    broker_app_transport=_ScriptedTransport(_app_with_epoch3),
                )
                engine = V6RecoveryEngine(client)

                # Takeover read-only reconciliation for gen 2 must NOT report gen 1 hold
                recon = engine.reconcile_takeover_read_only(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    event=GitHubEventKind.ISSUE_COMMENT,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    slot_key=slot_key,
                    old_generation=2,
                    old_lease_epoch=2,
                    operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:802",
                    current_head_sha=HEAD_A,
                    fresh_pull_request_review=False,
                )
                self.assertIsNone(recon.blocker)
                self.assertEqual(recon.unresolved_holds, ())

                # Gen 3 run_recovery / recover_and_publish (matching engine_delivery.py:865)
                op3 = f"v6:{REPO_ID}:{PR_NUMBER}:command:802"
                owner3 = _make_owner_record(
                    slot_key=slot_key,
                    operation_id=op3,
                    generation=3,
                    lease_epoch=3,
                    pr_head_sha=HEAD_A,
                )
                req3 = RecoveryRequest(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    operation_id=op3,
                    ownership_proof=WriterOwnershipProof(
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        operation_id=op3,
                        run_id=5003,
                        run_attempt=1,
                        writer_epoch=3,
                        pr_head_sha=HEAD_A,
                        verified_by_broker=True,
                    ),
                    event=GitHubEventKind.ISSUE_COMMENT,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    effect_kind="pr_review_publish",
                    effect_endpoint_id="pr_review_publish",
                    effect_method="POST",
                    effect_path=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    has_active_write_lease=True,
                    slot_key=slot_key,
                    generation=3,
                    owner_marker=owner3,
                    initial_result_loader=lambda: (
                        [
                            {
                                "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                                "review_body": "Clean.",
                                "comments": [],
                                "event": "COMMENT",
                                "review_status": "complete",
                            }
                        ],
                        [],
                    ),
                )
                out3 = engine.recover_and_publish(req3)
                self.assertIsInstance(out3, RecoveryCompleted, out3)

        # Negative 1: gen 1 with after_provider_calls:1 stays fail-closed even with gen 2 owner.
        pr_paid = _SimulatedPRSurface(head_sha=HEAD_A)
        slot_key = _slot_key()
        pr_paid.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )
        pr_paid.add_comment(
            format_v6_record_marker(
                _make_mention_hold(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    reason_code="v6_reassessment_target_not_pending",
                    missing_evidence=(
                        "retained_mention_result:after_provider_calls:1",
                    ),
                )
            ),
            is_app=True,
        )
        o2_paid = _make_owner_record(
            slot_key=slot_key,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:801",
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
        )
        pr_paid.add_comment(format_v6_record_marker(o2_paid), is_app=True)
        engine_paid = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_paid.handle_wf),
                broker_app_transport=_ScriptedTransport(pr_paid.handle_app),
            )
        )
        recon_paid = engine_paid.reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            slot_key=slot_key,
            old_generation=2,
            old_lease_epoch=2,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:802",
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
        )
        self.assertEqual(recon_paid.blocker, "unresolved_durable_hold")

        # A gen-3 run without an owner cannot make the historical gen-1
        # zero-call hold active again after the attested gen-2 owner passed it.
        pr_gap = _SimulatedPRSurface(head_sha=HEAD_A)
        pr_gap.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )
        pr_gap.add_comment(
            format_v6_record_marker(
                _make_mention_hold(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    reason_code="v6_reassessment_target_not_pending",
                )
            ),
            is_app=True,
        )
        o2_gap = _make_owner_record(
            slot_key=slot_key,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:801",
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
        )
        pr_gap.add_comment(format_v6_record_marker(o2_gap), is_app=True)
        engine_gap = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_gap.handle_wf),
                broker_app_transport=_ScriptedTransport(pr_gap.handle_app),
            )
        )
        recon_gap = engine_gap.reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            slot_key=slot_key,
            old_generation=3,
            old_lease_epoch=3,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:803",
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
        )
        self.assertIsNone(recon_gap.blocker)
        self.assertEqual(recon_gap.unresolved_holds, ())

        # Negative 2: gen 2 crashed into HOLD (v6_lease_hold) with NO gen-2 DurableHoldRecord;
        # historical gen-1 zero-call hold must NOT clear the gen-2 HOLD in V6PilotRunner.
        pr_hold = _SimulatedPRSurface(head_sha=HEAD_A)
        store_hold = _HoldResolvableStore(clock=lambda: now, pr=pr_hold)
        store_hold.state = "HOLD"
        store_hold.last_reason_code = "v6_lease_hold"
        store_hold.token_cleared = True
        store_hold.generation = 2
        store_hold.lease_epoch = 2
        store_hold.owner_head_sha = HEAD_A
        store_hold.live_head_sha = HEAD_A
        pr_hold.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=store_hold.slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )
        pr_hold.add_comment(
            format_v6_record_marker(
                _make_mention_hold(
                    slot_key=store_hold.slot_key,
                    operation_id=_MENTION_OP_ISSUE,
                    generation=1,
                    lease_epoch=1,
                    reason_code="v6_reassessment_target_not_pending",
                )
            ),
            is_app=True,
        )
        o2_hold = _make_owner_record(
            slot_key=store_hold.slot_key,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:801",
            generation=2,
            lease_epoch=2,
            pr_head_sha=HEAD_A,
        )
        store_hold.owner_comment_id = pr_hold.add_comment(
            format_v6_record_marker(o2_hold), is_app=True
        )["id"]
        runner_hold = self._make_runner(pr_hold, store_hold)
        with patch.object(runner_hold, "_execute_maintainer_command") as cmd_mock:
            out_hold = runner_hold.run(self._command_config())
        self.assertEqual(out_hold.status, "hold")
        cmd_mock.assert_not_called()
        self.assertFalse(
            any(path == "/github/v6/lease/resolve-hold" for path, _ in store_hold.calls)
        )

    def test_zero_call_v6_reassessment_context_failed_reconciles_and_fails_closed_with_calls_or_intent(
        self,
    ) -> None:
        slot_key = _slot_key()
        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        pr.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_INLINE,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )
        pr.add_comment(
            format_v6_record_marker(
                _make_mention_hold(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_INLINE,
                    generation=1,
                    lease_epoch=1,
                    reason_code="v6_reassessment_context_failed",
                )
            ),
            is_app=True,
        )
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            )
        )
        recon = engine.reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            slot_key=slot_key,
            old_generation=1,
            old_lease_epoch=1,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:901",
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
        )
        self.assertIsNone(recon.blocker)
        self.assertEqual(recon.reconciliation_outcome, "clean_receipts")
        self.assertEqual(recon.operation_model_calls_total, 0)

        # Negative 1: retained_mention_result:after_provider_calls:1 stays fail-closed.
        pr_paid = _SimulatedPRSurface(head_sha=HEAD_A)
        pr_paid.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_INLINE,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )
        pr_paid.add_comment(
            format_v6_record_marker(
                _make_mention_hold(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_INLINE,
                    generation=1,
                    lease_epoch=1,
                    reason_code="v6_reassessment_context_failed",
                    missing_evidence=(
                        "retained_mention_result:after_provider_calls:1",
                    ),
                )
            ),
            is_app=True,
        )
        engine_paid = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_paid.handle_wf),
                broker_app_transport=_ScriptedTransport(pr_paid.handle_app),
            )
        )
        recon_paid = engine_paid.reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            slot_key=slot_key,
            old_generation=1,
            old_lease_epoch=1,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:902",
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
        )
        self.assertEqual(recon_paid.blocker, "unresolved_durable_hold")

        # Negative 2: WriteIntentRecord on the held operation stays fail-closed.
        pr_intent = _SimulatedPRSurface(head_sha=HEAD_A)
        pr_intent.add_comment(
            format_v6_record_marker(
                _make_owner_record(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_INLINE,
                    generation=1,
                    lease_epoch=1,
                    pr_head_sha=HEAD_A,
                )
            ),
            is_app=True,
        )
        pr_intent.add_comment(
            format_v6_record_marker(
                WriteIntentRecord(
                    record_id=f"intent:{_MENTION_OP_INLINE}:1",
                    operation_id=_MENTION_OP_INLINE,
                    effect_kind="inline_reply",
                    payload_sha256="a" * 64,
                    pr_head_sha=HEAD_A,
                    writer_epoch=1,
                    generation=1,
                    target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/comments/456/replies",
                    target_digest="b" * 64,
                )
            ),
            is_app=True,
        )
        pr_intent.add_comment(
            format_v6_record_marker(
                _make_mention_hold(
                    slot_key=slot_key,
                    operation_id=_MENTION_OP_INLINE,
                    generation=1,
                    lease_epoch=1,
                    reason_code="v6_reassessment_context_failed",
                )
            ),
            is_app=True,
        )
        engine_intent = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr_intent.handle_wf),
                broker_app_transport=_ScriptedTransport(pr_intent.handle_app),
            )
        )
        recon_intent = engine_intent.reconcile_takeover_read_only(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            slot_key=slot_key,
            old_generation=1,
            old_lease_epoch=1,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:903",
            current_head_sha=HEAD_A,
            fresh_pull_request_review=False,
        )
        self.assertEqual(recon_intent.blocker, "unresolved_durable_hold")

    def test_zero_call_expanded_pre_analysis_reason_codes_reconcile(self) -> None:
        slot_key = _slot_key()
        for reason_code in (
            "v6_rescan_permission_unverified",
            "v6_reassessment_target_stale",
            "v6_reassessment_target_unauthorized",
            "v6_pr_metadata_invalid",
        ):
            with self.subTest(recoverable_reason=reason_code):
                pr = _SimulatedPRSurface(head_sha=HEAD_A)
                pr.add_comment(
                    format_v6_record_marker(
                        _make_owner_record(
                            slot_key=slot_key,
                            operation_id=_MENTION_OP_INLINE,
                            generation=1,
                            lease_epoch=1,
                            pr_head_sha=HEAD_A,
                        )
                    ),
                    is_app=True,
                )
                pr.add_comment(
                    format_v6_record_marker(
                        _make_mention_hold(
                            slot_key=slot_key,
                            operation_id=_MENTION_OP_INLINE,
                            generation=1,
                            lease_epoch=1,
                            reason_code=reason_code,
                        )
                    ),
                    is_app=True,
                )
                engine = V6RecoveryEngine(
                    DualCredentialGitHubClient(
                        workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                        broker_app_transport=_ScriptedTransport(pr.handle_app),
                    )
                )
                recon = engine.reconcile_takeover_read_only(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    event=GitHubEventKind.ISSUE_COMMENT,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    slot_key=slot_key,
                    old_generation=1,
                    old_lease_epoch=1,
                    operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:904",
                    current_head_sha=HEAD_A,
                    fresh_pull_request_review=False,
                )
                self.assertIsNone(recon.blocker)
                self.assertEqual(recon.reconciliation_outcome, "clean_receipts")

        # Ledger-integrity errors remain fail-closed even when zero calls started.
        for integrity_reason in (
            "v6_reassessment_target_inventory_unverified",
            "v6_reassessment_queue_unverified",
        ):
            with self.subTest(fail_closed_reason=integrity_reason):
                pr_bad = _SimulatedPRSurface(head_sha=HEAD_A)
                pr_bad.add_comment(
                    format_v6_record_marker(
                        _make_owner_record(
                            slot_key=slot_key,
                            operation_id=_MENTION_OP_INLINE,
                            generation=1,
                            lease_epoch=1,
                            pr_head_sha=HEAD_A,
                        )
                    ),
                    is_app=True,
                )
                pr_bad.add_comment(
                    format_v6_record_marker(
                        _make_mention_hold(
                            slot_key=slot_key,
                            operation_id=_MENTION_OP_INLINE,
                            generation=1,
                            lease_epoch=1,
                            reason_code=integrity_reason,
                        )
                    ),
                    is_app=True,
                )
                engine_bad = V6RecoveryEngine(
                    DualCredentialGitHubClient(
                        workflow_token_transport=_ScriptedTransport(pr_bad.handle_wf),
                        broker_app_transport=_ScriptedTransport(pr_bad.handle_app),
                    )
                )
                recon_bad = engine_bad.reconcile_takeover_read_only(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    event=GitHubEventKind.ISSUE_COMMENT,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    slot_key=slot_key,
                    old_generation=1,
                    old_lease_epoch=1,
                    operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:905",
                    current_head_sha=HEAD_A,
                    fresh_pull_request_review=False,
                )
                self.assertEqual(recon_bad.blocker, "unresolved_durable_hold")


if __name__ == "__main__":
    unittest.main()
