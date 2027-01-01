"""Tests for hosted v6 workspace projection, ephemeral disk loss recovery, and #557 preservation (#867)."""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from review_sensei_github.cli import main as gh_cli_main
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    MaintainerStateRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
)
from review_sensei_github.v6_workspace_projection import (
    PROJECTION_SQLITE_FILENAME,
    V6LocalProjectionIndex,
    backup_projection_sqlite,
    inspect_v6_workspace_offline,
    open_restored_projection_readonly,
    project_v6_pilot_outcome,
    project_v6_pr_ledger,
    reconstruct_v6_workspace_from_pr_evidence,
)

from review_sensei.workspace_checkpoint import (
    WorkspaceContractError,
    export_read_only_bundle,
    verify_read_only_export,
)

REPO = "malsabbagh/notes-demo"
REPO_ID = 4242
PR_NUM = 7
HEAD_1 = "a" * 40
HEAD_2 = "b" * 40
BASE_SHA = "1" * 40
OP_ID = f"v6:{REPO_ID}:{PR_NUM}:{HEAD_1}:review"
PAYLOAD_SHA = "d" * 64
PLAN_SHA = "c" * 64
POLICY_SHA = "e" * 64
NOW_ISO = "2026-12-25T21:00:00Z"
_MANAGER_124_ENV = os.environ.get("SENSEI_MANAGER_124_CHECKOUT")
MANAGER_124_WORKTREE = Path(_MANAGER_124_ENV) if _MANAGER_124_ENV else None


SLOT_KEY = f"v6-pr:github.com:1234:{REPO_ID}:{PR_NUM}:1"


def _owner() -> OwnerMarkerRecord:
    return OwnerMarkerRecord(
        record_id="own-001",
        slot_key=SLOT_KEY,
        generation=1,
        lease_epoch=1,
        reservation_id="lease-001",
        operation_id=OP_ID,
        run_id="9001",
        run_attempt=1,
        pr_head_sha=HEAD_1,
        workflow_sha="f" * 40,
        acquired_at=NOW_ISO,
        expires_at="2026-12-25T22:00:00Z",
        coordinator_attestation_mac="9" * 64,
    )


def _plan() -> BatchPlanRecord:
    return BatchPlanRecord(
        record_id="plan-001",
        operation_id=OP_ID,
        base_sha=BASE_SHA,
        merge_base_sha=BASE_SHA,
        pr_head_sha=HEAD_1,
        inventory_sha256="2" * 64,
        policy_digest=POLICY_SHA,
        configuration_digest="3" * 64,
        max_provider_calls=8,
        batches=(
            {"batch_id": "b1", "primary_hunk_ids": ["hunk-b1-1"]},
            {"batch_id": "b2", "primary_hunk_ids": ["hunk-b2-1"]},
        ),
    )


def _completed_batch_records(batch_id: str, calls: int = 1) -> list:
    return [
        BatchDispatchRecord(
            record_id=f"disp-{batch_id}",
            operation_id=OP_ID,
            batch_id=batch_id,
            attempt=1,
            plan_sha256=PLAN_SHA,
            prompt_sha256="4" * 64,
            generation=1,
        ),
        BatchOutputRecord(
            record_id=f"out-{batch_id}",
            operation_id=OP_ID,
            batch_id=batch_id,
            plan_sha256=PLAN_SHA,
            hunk_ids_reviewed=(f"hunk-{batch_id}-1",),
            findings=(),
            summary=f"completed {batch_id}",
            provider="fixture",
            model="fixture-model",
            attempt=1,
            provider_calls=calls,
        ),
    ]


class _FakePilotOutcome:
    def __init__(self, status: str = "completed") -> None:
        self.status = status
        self.resolved_thread_ids = ("PRRT_thread_1",)

    def to_dict(self) -> dict:
        return {
            "protocol": "v6",
            "status": self.status,
            "receipt_record_id": "rcpt-pilot-1",
            "github_effect_id": 77001,
            "check_run_id": 88001,
            "check_conclusion": "success",
            "approval_review_id": 99001,
            "reconciled_from_existing_effect": True,
            "reconciled_after_lost_write": True,
            "model_calls_started": 0,
            "operation_model_calls_total": 1,
        }


class V6WorkspaceProjectionTests(unittest.TestCase):
    def test_workspace_summary_fallback_keeps_exact_outcome_and_never_scans(
        self,
    ) -> None:
        from unittest.mock import patch

        from review_sensei_github.v6_pilot_runner import (
            V6PilotRunConfig,
            V6PilotRunner,
            V6PilotRunOutcome,
            run_v6_pilot,
        )

        with tempfile.TemporaryDirectory() as tmp:
            for kind, released, slot, admitted, reason in (
                (
                    "pr_review_publish",
                    False,
                    SLOT_KEY,
                    True,
                    "review lease not released",
                ),
                ("issue_comment", True, SLOT_KEY, True, "not a review publication"),
                ("pr_review_publish", True, None, True, "no native PR slot"),
                (
                    "pr_review_publish",
                    True,
                    SLOT_KEY,
                    False,
                    "no workflow reader admitted",
                ),
            ):
                with self.subTest(reason=reason):
                    cfg = V6PilotRunConfig(
                        owner=REPO.split("/")[0],
                        repo=REPO.split("/")[1],
                        repository_id=REPO_ID,
                        pull_request=PR_NUM,
                        operation_id=OP_ID,
                        head_sha=HEAD_1,
                        base_sha=BASE_SHA,
                        sensei_dir=Path(tmp) / reason,
                        effect_kind=kind,
                    )
                    outcome = V6PilotRunOutcome(
                        status="hold",
                        slot_key=slot,
                        generation=1,
                        lease_epoch=1,
                        coordinator_state="IDLE",
                        lease_released=released,
                    )

                    def run(runner, config, *, observe_quota):
                        if admitted:
                            observe_quota(object())
                        return outcome

                    with (
                        patch.object(V6PilotRunner, "run", run),
                        patch("sys.stderr", new_callable=io.StringIO) as err,
                        patch(
                            "review_sensei_github.v6_workspace_projection.project_v6_pilot_outcome",
                            wraps=project_v6_pilot_outcome,
                        ) as summary,
                        patch(
                            "review_sensei_github.v6_workspace_readback.rebuild_after_v6_review"
                        ) as reader,
                    ):
                        actual = run_v6_pilot(
                            cfg, coordinator=object(), workflow_token_transport=object()
                        )
                    self.assertIs(actual, outcome)
                    self.assertEqual(
                        summary.call_args.kwargs["summary_reason"].value, reason
                    )
                    self.assertIn(f"workspace summary only ({reason})", err.getvalue())
                    summary.assert_called_once()
                    self.assertIs(summary.call_args.kwargs["outcome"], outcome)
                    reader.assert_not_called()
                    if kind == "pr_review_publish":
                        (artifact,) = (Path(tmp) / reason).glob(
                            "review-sensei/v1/runs/*/artifacts/sha256/*"
                        )
                        recorded = json.loads(artifact.read_bytes())
                        self.assertEqual(recorded["summary_reason"], reason)
                        self.assertEqual(recorded["next_safe_action"], "hold")
                        self.assertFalse(recorded["current_approval_valid"])

    def test_native_labels_require_a_single_matching_instance_in_mixed_results(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_targets import (
            FindingTarget,
            FindingTargets,
        )
        from review_sensei_github.v6_recovery_ledger import (
            canonical_sha256,
            record_to_dict,
        )
        from review_sensei_github.v6_workspace_projection import (
            _extract_authorizations_and_findings,
        )

        from review_sensei.models import ReviewComment

        row = {"path": "app.py", "line": 1, "side": "RIGHT", "body": "Check quantity."}
        sibling = dict(row, body="Preserve the total.")
        targets = [
            FindingTarget.for_comment(ReviewComment(**item)) for item in (row, sibling)
        ]
        first, second = (target.instance for target in targets)
        labels = FindingTargets(targets).identifiers()
        plan = _plan()
        batch = replace(
            _completed_batch_records("b1")[1],
            plan_sha256=canonical_sha256(record_to_dict(plan)),
            findings=(row, sibling),
        )
        payload = ({"_v6_review_envelope": True, "findings": [row, sibling]}, row)
        result = UnresolvedResultRecord(
            record_id="mixed",
            operation_id=OP_ID,
            pr_head_sha=HEAD_1,
            payload_sha256=canonical_sha256(payload),
            findings_payload=payload,
            required_evidence_digests=(),
        )
        for ref, valid in (
            (labels[first], True),
            (labels[second], False),
            ("RS-", False),
            ("stale", False),
            (second, False),
            (None, False),
        ):
            with self.subTest(ref=ref):
                state = MaintainerStateRecord(
                    record_id="cmd",
                    operation_id="command",
                    pr_head_sha=HEAD_1,
                    actor="alice",
                    updated_at=NOW_ISO,
                    dispositions=(
                        {
                            "head_sha": HEAD_1,
                            "finding_reference": ref,
                            "fingerprint": first,
                            "policy_digest": POLICY_SHA,
                            "actor": "alice",
                            "action": "accept-risk",
                            "reason": "one instance",
                            "recorded_at": NOW_ISO,
                        },
                    ),
                )
                findings, auth = _extract_authorizations_and_findings(
                    [plan, batch, result, state],
                    repository=REPO,
                    pull_request=PR_NUM,
                    operation_id=OP_ID,
                    current_head_sha=HEAD_1,
                    projected_head_sha=HEAD_1,
                    current_policy_digest=POLICY_SHA,
                    resolved_thread_ids=(),
                )
                self.assertCountEqual(
                    [f["finding_instance_id"] for f in findings], [first, second]
                )
                self.assertEqual(
                    {f["finding_instance_id"]: f["status"] for f in findings},
                    {first: "disposed" if valid else "open", second: "open"},
                )
                self.assertEqual(auth[0]["active_for_head"], valid)

    def test_ephemeral_disk_loss_rebuilds_from_pr_ledger_with_zero_duplicate_calls(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp) / "ephemeral-ws"
            records = [
                _owner(),
                _plan(),
                *_completed_batch_records("b1", calls=1),
                *_completed_batch_records("b2", calls=1),
                WriteIntentRecord(
                    record_id="intent-001",
                    operation_id=OP_ID,
                    writer_epoch=1,
                    pr_head_sha=HEAD_1,
                    effect_kind="pr_review_publish",
                    payload_sha256=PAYLOAD_SHA,
                    target_digest="5" * 64,
                ),
                CompletionReceiptRecord(
                    record_id="rcpt-001",
                    operation_id=OP_ID,
                    writer_epoch=1,
                    github_effect_id=55501,
                    payload_sha256=PAYLOAD_SHA,
                    completed_at=NOW_ISO,
                ),
            ]
            first = project_v6_pr_ledger(
                ws_root,
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                base_sha=BASE_SHA,
                policy_digest=POLICY_SHA,
                ledger_records=records,
                check_run_id=66601,
                check_conclusion="success",
                approval_review_id=77701,
                resolved_thread_ids=("PRRT_1",),
                expected_payload_sha256=PAYLOAD_SHA,
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                first["manifest"]["authority_mode"], "projected_from_remote"
            )
            self.assertEqual(first["export_payload"]["total_batch_model_calls"], 2)
            self.assertFalse(first["export_payload"]["current_approval_valid"])
            self.assertEqual(first["export_payload"]["github_effect_id"], 55501)
            self.assertEqual(first["export_payload"]["check_run_id"], 66601)
            self.assertEqual(first["export_payload"]["approval_review_id"], 77701)

            # Simulate complete ephemeral disk loss (drop local workspace + SQLite sidecar).
            shutil.rmtree(ws_root)
            self.assertFalse(ws_root.exists())

            rebuilt = reconstruct_v6_workspace_from_pr_evidence(
                ws_root,
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                base_sha=BASE_SHA,
                policy_digest=POLICY_SHA,
                ledger_records=records,
                check_run_id=66601,
                check_conclusion="success",
                approval_review_id=77701,
                resolved_thread_ids=("PRRT_1",),
                expected_payload_sha256=PAYLOAD_SHA,
                recorded_at=NOW_ISO,
            )
            self.assertEqual(rebuilt["export_payload"]["github_effect_id"], 55501)
            self.assertEqual(rebuilt["export_payload"]["receipt_record_id"], "rcpt-001")
            self.assertEqual(rebuilt["export_payload"]["total_batch_model_calls"], 2)
            self.assertEqual(rebuilt["export_payload"]["next_safe_action"], "replay")
            # Local SQLite explicitly declares itself non-authoritative.
            idx = V6LocalProjectionIndex(
                Path(rebuilt["sqlite_projection_path"]), read_only=True
            )
            snap = idx.snapshot()
            self.assertEqual(snap["meta"]["authority"], "non_authoritative_projection")
            self.assertEqual(snap["meta"]["writer_authority"], "false")
            self.assertEqual(len(snap["batches"]), 2)
            self.assertTrue(all(b["reusable"] == 1 for b in snap["batches"]))

    def test_lost_ack_reconciles_exact_effect_and_ambiguous_intent_holds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            intent_only = [
                _owner(),
                WriteIntentRecord(
                    record_id="intent-lost-ack",
                    generation=1,
                    operation_id=OP_ID,
                    writer_epoch=1,
                    pr_head_sha=HEAD_1,
                    effect_kind="pr_review_publish",
                    payload_sha256=PAYLOAD_SHA,
                    target_digest="5" * 64,
                ),
            ]
            # Ambiguous write (no receipt, no matching readback) MUST hold.
            held = project_v6_pr_ledger(
                base / "ws-held",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                ledger_records=intent_only,
                readback_effect=None,
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                held["export_payload"]["acknowledgment_state"],
                "dispatched_unacknowledged",
            )
            self.assertEqual(held["export_payload"]["effect_certainty"], "unknown")
            self.assertEqual(held["export_payload"]["next_safe_action"], "hold")
            self.assertEqual(
                held["manifest"]["writer_eligibility"], "held_requires_reconcile"
            )

            # Lost ack with confirmed exact-head native App readback reconciles once.
            reconciled = project_v6_pr_ledger(
                base / "ws-reconciled",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                ledger_records=intent_only,
                current_head_sha=HEAD_1,
                readback_effect={
                    "operation_id": OP_ID,
                    "head_sha": HEAD_1,
                    "payload_sha256": PAYLOAD_SHA,
                    "github_effect_id": 91001,
                    "check_run_id": 92001,
                    "approval_review_id": 93001,
                },
                recorded_at=NOW_ISO,
            )
            self.assertTrue(reconciled["export_payload"]["reconciled_after_lost_write"])
            self.assertEqual(reconciled["export_payload"]["github_effect_id"], 91001)
            self.assertEqual(reconciled["export_payload"]["check_run_id"], 92001)
            self.assertEqual(
                reconciled["export_payload"]["acknowledgment_state"], "acknowledged"
            )
            self.assertEqual(reconciled["export_payload"]["next_safe_action"], "replay")

            without_head = project_v6_pr_ledger(
                base / "ws-no-head",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                ledger_records=intent_only,
                readback_effect={
                    "operation_id": OP_ID,
                    "head_sha": HEAD_1,
                    "payload_sha256": PAYLOAD_SHA,
                    "github_effect_id": 91001,
                },
            )["export_payload"]
            self.assertEqual(without_head["next_safe_action"], "hold")
            self.assertFalse(without_head["reconciled_after_lost_write"])

            # Affirmative non-submission proof classifies as not_sent (not ambiguous).
            non_sub = project_v6_pr_ledger(
                base / "ws-nonsub",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                ledger_records=[
                    *intent_only,
                    NonSubmissionProofRecord(
                        record_id="nonsub-1",
                        slot_key=SLOT_KEY,
                        generation=1,
                        operation_id=OP_ID,
                        pr_head_sha=HEAD_1,
                        proof_kind="pre_dispatch_terminal_abort",
                        payload_sha256=PAYLOAD_SHA,
                        recorded_at=NOW_ISO,
                    ),
                ],
                recorded_at=NOW_ISO,
            )
            self.assertEqual(non_sub["export_payload"]["effect_certainty"], "not_sent")
            self.assertEqual(
                non_sub["export_payload"]["acknowledgment_state"], "not_sent"
            )

    def test_only_generation_bound_non_submission_can_retire_an_intent(self) -> None:
        intent = WriteIntentRecord(
            record_id="dispatch",
            operation_id=OP_ID,
            writer_epoch=1,
            generation=1,
            pr_head_sha=HEAD_1,
            effect_kind="pr_review_publish",
            payload_sha256=PAYLOAD_SHA,
            target_digest="5" * 64,
        )
        proof = NonSubmissionProofRecord(
            record_id="rejection",
            operation_id=OP_ID,
            generation=1,
            slot_key=SLOT_KEY,
            pr_head_sha=HEAD_1,
            payload_sha256=PAYLOAD_SHA,
            proof_kind="pre_dispatch_terminal_abort",
            recorded_at=NOW_ISO,
        )
        for item in (
            replace(proof, generation=2),
            replace(proof, pr_head_sha=HEAD_2),
            replace(proof, payload_sha256="0" * 64),
        ):
            with self.subTest(proof=item), tempfile.TemporaryDirectory() as root:
                payload = project_v6_pr_ledger(
                    root,
                    repository=REPO,
                    pull_request=PR_NUM,
                    operation_id=OP_ID,
                    projected_head_sha=HEAD_1,
                    ledger_records=[_owner(), intent, item],
                )["export_payload"]
                self.assertEqual(payload["next_safe_action"], "hold")
                self.assertEqual(payload["effect_certainty"], "unknown")

    def test_receipt_and_readback_are_effects_not_native_verdicts(self) -> None:
        intent = WriteIntentRecord(
            record_id="intent",
            operation_id=OP_ID,
            writer_epoch=1,
            pr_head_sha=HEAD_1,
            effect_kind="issue_comment",
            payload_sha256=PAYLOAD_SHA,
            target_digest="5" * 64,
        )
        receipt = CompletionReceiptRecord(
            record_id="receipt",
            operation_id=OP_ID,
            writer_epoch=1,
            github_effect_id=42,
            payload_sha256=PAYLOAD_SHA,
            completed_at=NOW_ISO,
        )
        readback = dict(
            operation_id=OP_ID,
            head_sha=HEAD_1,
            payload_sha256=PAYLOAD_SHA,
            github_effect_id=42,
        )
        for kind in ("issue_comment", "pr_review_publish", "pr_approval_publish"):
            for lost in (True, False):
                with (
                    self.subTest(kind=kind, lost=lost),
                    tempfile.TemporaryDirectory() as root,
                ):
                    record = replace(intent, effect_kind=kind)
                    payload = reconstruct_v6_workspace_from_pr_evidence(
                        root,
                        repository=REPO,
                        pull_request=PR_NUM,
                        operation_id=OP_ID,
                        projected_head_sha=HEAD_1,
                        current_head_sha=HEAD_1,
                        ledger_records=[record] if lost else [record, receipt],
                        readback_effect=readback if lost else None,
                        check_run_id=51,
                        check_conclusion="success",
                        approval_review_id=42,
                    )["export_payload"]
                    self.assertEqual(payload["effect_certainty"], "confirmed")
                    self.assertEqual(payload["effect_kind"], kind)
                    self.assertEqual(payload["reconciled_after_lost_write"], lost)
                    self.assertFalse(payload["current_approval_valid"])

    def test_unbound_or_conflicting_effect_evidence_stays_held(self) -> None:
        intent = WriteIntentRecord(
            record_id="intent",
            operation_id=OP_ID,
            writer_epoch=1,
            pr_head_sha=HEAD_1,
            effect_kind="pr_review_publish",
            payload_sha256=PAYLOAD_SHA,
            target_digest="5" * 64,
        )
        readback = dict(operation_id=OP_ID, head_sha=HEAD_1, github_effect_id=42)
        bound = dict(readback, payload_sha256=PAYLOAD_SHA)
        receipt = CompletionReceiptRecord(
            record_id="receipt",
            operation_id=OP_ID,
            writer_epoch=1,
            github_effect_id=42,
            payload_sha256=PAYLOAD_SHA,
            completed_at=NOW_ISO,
        )
        for records, observed, expected in (
            ([intent], readback, None),
            ([intent, replace(intent, record_id="other", writer_epoch=2)], bound, None),
            ([intent, replace(receipt, writer_epoch=2)], None, None),
            ([receipt], None, None),
            ([intent], dict(bound, operation_id="other"), None),
            ([intent], dict(bound, head_sha=HEAD_2), None),
            ([intent], dict(bound, github_effect_id=True), None),
            ([intent], dict(bound, github_effect_id=0), None),
            ([intent], dict(bound, github_effect_id=" "), None),
            ([replace(intent, pr_head_sha=HEAD_2)], bound, None),
            ([intent], bound, "1" * 64),
            ([intent, replace(receipt, payload_sha256="1" * 64)], None, None),
            (
                [
                    intent,
                    receipt,
                    replace(receipt, record_id="other", github_effect_id=43),
                ],
                None,
                None,
            ),
            ([intent, receipt], dict(bound, github_effect_id=43), None),
        ):
            with (
                self.subTest(records=records, observed=observed, expected=expected),
                tempfile.TemporaryDirectory() as root,
            ):
                payload = project_v6_pr_ledger(
                    root,
                    repository=REPO,
                    pull_request=PR_NUM,
                    operation_id=OP_ID,
                    projected_head_sha=HEAD_1,
                    current_head_sha=HEAD_1,
                    ledger_records=records,
                    readback_effect=observed,
                    expected_payload_sha256=expected,
                )["export_payload"]
                self.assertEqual(payload["next_safe_action"], "hold")
                self.assertEqual(payload["effect_certainty"], "unknown")
                self.assertFalse(payload["reconciled_after_lost_write"])
                self.assertFalse(payload["current_approval_valid"])

    def test_sibling_finding_isolation_and_head_policy_scoping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp) / "ws"
            shared_fp = "abcd1234abcd1234"
            records = [
                _owner(),
                UnresolvedResultRecord(
                    record_id="res-001",
                    operation_id=OP_ID,
                    pr_head_sha=HEAD_1,
                    payload_sha256=PAYLOAD_SHA,
                    findings_payload=(
                        {
                            "finding_instance_id": "inst-A",
                            "fingerprint": shared_fp,
                            "path": "app.py",
                            "line": 10,
                            "thread_id": "PRRT_A",
                        },
                        {
                            "finding_instance_id": "inst-B",
                            "fingerprint": shared_fp,
                            "path": "app.py",
                            "line": 42,
                            "thread_id": "PRRT_B",
                        },
                    ),
                    required_evidence_digests=(),
                ),
                MaintainerStateRecord(
                    record_id="ms-001",
                    operation_id=OP_ID,
                    pr_head_sha=HEAD_1,
                    dispositions=(
                        {
                            "fingerprint": shared_fp,
                            "finding_reference": "inst-A",
                            "action": "dismiss",
                            "reason": "verified safe at line 10",
                            "actor": "maintainer",
                            "head_sha": HEAD_1,
                            "policy_digest": POLICY_SHA,
                            "recorded_at": NOW_ISO,
                        },
                    ),
                ),
            ]
            proj = project_v6_pr_ledger(
                ws_root,
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                policy_digest=POLICY_SHA,
                ledger_records=records,
                recorded_at=NOW_ISO,
            )
            by_id = {
                f["finding_instance_id"]: f
                for f in proj["export_payload"]["finding_instances"]
            }
            # Resolving/dismissing sibling A must NOT clear sibling B (#557).
            self.assertEqual(by_id["inst-A"]["status"], "disposed")
            self.assertEqual(by_id["inst-A"]["disposition"], "dismiss")
            self.assertEqual(by_id["inst-B"]["status"], "open")
            self.assertIsNone(by_id["inst-B"]["disposition"])

            # A literal display ID in a legacy (non-envelope) record is still
            # matched against its exact row and full saved fingerprint.
            legacy_ref = "RS-ABCD12"
            legacy = replace(
                records[1],
                findings_payload=(
                    dict(
                        records[1].findings_payload[0], finding_instance_id=legacy_ref
                    ),
                    records[1].findings_payload[1],
                ),
            )
            for ref, expected_status in (
                (legacy_ref, "disposed"),
                ("RS-ABCD13", "open"),
            ):
                state = replace(
                    records[2],
                    dispositions=(
                        dict(records[2].dispositions[0], finding_reference=ref),
                    ),
                )
                old = project_v6_pr_ledger(
                    Path(tmp) / ref,
                    repository=REPO,
                    pull_request=PR_NUM,
                    operation_id=OP_ID,
                    projected_head_sha=HEAD_1,
                    current_head_sha=HEAD_1,
                    policy_digest=POLICY_SHA,
                    ledger_records=[legacy, state],
                )["export_payload"]
                self.assertEqual(
                    [item["status"] for item in old["finding_instances"]],
                    [expected_status, "open"],
                )

            # Subsequent head: prior authorization & approval are stale/superseded.
            stale = project_v6_pr_ledger(
                ws_root,
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                current_head_sha=HEAD_2,
                policy_digest=POLICY_SHA,
                ledger_records=records,
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                stale["export_payload"]["acknowledgment_state"], "superseded"
            )
            self.assertFalse(stale["export_payload"]["current_approval_valid"])
            self.assertFalse(
                stale["export_payload"]["authorizations"][0]["active_for_head"]
            )
            self.assertTrue(
                stale["export_payload"]["authorizations"][0]["matched_projected_head"]
            )

    def test_negative_controls_forbidden_backends_digest_conflict_and_offline(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Forbidden Actions cache backend.
            for forbidden in (
                "actions_cache",
                "shared_network_sqlite",
                "ephemeral_tmp",
            ):
                with self.assertRaises(WorkspaceContractError) as exc:
                    project_v6_pr_ledger(
                        base / f"ws-{forbidden}",
                        repository=REPO,
                        pull_request=PR_NUM,
                        operation_id=OP_ID,
                        projected_head_sha=HEAD_1,
                        ledger_records=[],
                        storage_backend={
                            "kind": forbidden,
                            "durable_across_job_loss": False,
                            "single_writer_fenced": False,
                            "authoritative_eligible": True,
                        },
                    )
                self.assertEqual(exc.exception.code, "unsupported_storage_backend")

            # Wrong receipt digest holds.
            bad_digest = project_v6_pr_ledger(
                base / "ws-digest",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                expected_payload_sha256="1" * 64,
                ledger_records=[
                    CompletionReceiptRecord(
                        record_id="rcpt-bad",
                        operation_id=OP_ID,
                        writer_epoch=1,
                        github_effect_id=123,
                        payload_sha256="2" * 64,
                        completed_at=NOW_ISO,
                    )
                ],
                recorded_at=NOW_ISO,
            )
            self.assertEqual(bad_digest["export_payload"]["next_safe_action"], "hold")
            self.assertFalse(bad_digest["export_payload"]["current_approval_valid"])

            # Concurrent writer / missing PR evidence hold.
            conflict = project_v6_pr_ledger(
                base / "ws-conflict",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                ledger_records=[],
                has_active_writer_conflict=True,
                recorded_at=NOW_ISO,
            )
            self.assertEqual(conflict["export_payload"]["next_safe_action"], "hold")

            missing = project_v6_pr_ledger(
                base / "ws-missing",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                ledger_records=[
                    BatchAttemptRecord(
                        record_id="att-1",
                        operation_id=OP_ID,
                        batch_id="b1",
                        attempt=1,
                        plan_sha256=PLAN_SHA,
                        status="incomplete",
                        provider_calls=1,
                        diagnostic="interrupted",
                    )
                ],
                missing_pr_evidence=("result_manifest",),
                recorded_at=NOW_ISO,
            )
            self.assertEqual(missing["export_payload"]["next_safe_action"], "hold")

            # Offline inspection shows last-seen age, never authoritative approval.
            offline = inspect_v6_workspace_offline(
                base / "ws-digest",
                bad_digest["run_namespace"],
                now=datetime(2026, 12, 25, 21, 10, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(offline["freshness_mode"], "last_seen_export")
            self.assertEqual(offline["last_seen_age_seconds"], 600.0)
            self.assertFalse(offline["authoritative_approval"])
            self.assertEqual(offline["next_safe_action"], "hold")

    def test_sqlite_projection_quiescent_backup_wal_refusal_and_portable_export(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_root = base / "ws"
            proj = project_v6_pr_ledger(
                ws_root,
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                ledger_records=[_owner(), *_completed_batch_records("b1", calls=1)],
                recorded_at=NOW_ISO,
            )
            src_db = Path(proj["sqlite_projection_path"])
            backup_db = base / "backup" / PROJECTION_SQLITE_FILENAME
            res = backup_projection_sqlite(src_db, backup_db)
            self.assertTrue(res["quiescent"])
            self.assertEqual(res["authority_mode"], "read_only_replica")
            self.assertEqual(res["writer_eligibility"], "inspect_only")

            restored = open_restored_projection_readonly(backup_db)
            self.assertEqual(restored["authority_mode"], "read_only_replica")
            self.assertFalse(restored["read_only_copy_resumable"])

            # Live WAL sidecar must be refused for backup/restore.
            wal = Path(f"{src_db}-wal")
            wal.write_bytes(b"live-wal")
            with self.assertRaises(WorkspaceContractError) as exc:
                backup_projection_sqlite(src_db, base / "backup2.sqlite")
            self.assertEqual(exc.exception.code, "unsafe_workspace_path")
            wal.unlink()

            # Read-only portable export excludes SQLite sidecars and verifies cleanly.
            bundle = base / "portable"
            export_read_only_bundle(
                ws_root, proj["run_namespace"], bundle, exported_at=NOW_ISO
            )
            verified = verify_read_only_export(bundle)
            self.assertTrue(verified["verified"])
            self.assertFalse(verified["authoritative_writer_eligible"])

            # GitHub CLI workspace subcommand works offline.
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gh_cli_main(
                    ["workspace", "verify-export", "--bundle-dir", str(bundle)]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["verified"])

    def test_pilot_outcome_projection_and_manager_124_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp) / "ws"
            proj = project_v6_pilot_outcome(
                ws_root,
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                head_sha=HEAD_1,
                base_sha=BASE_SHA,
                outcome=_FakePilotOutcome("completed"),
                workspace_id="ws-hosted-cross-001",
                recorded_at=NOW_ISO,
            )
            self.assertEqual(proj["checkpoint"]["acknowledgment_state"], "acknowledged")
            if MANAGER_124_WORKTREE is not None and MANAGER_124_WORKTREE.exists():
                sys.path.insert(0, str(MANAGER_124_WORKTREE))
                try:
                    from manager_sensei import workspace_contract as mc  # type: ignore[import-not-found]
                finally:
                    sys.path.remove(str(MANAGER_124_WORKTREE))
                derived = mc.rebuild_derived_status(ws_root, verify_artifacts=True)
                self.assertEqual(derived["issues"], [])
                self.assertEqual(
                    derived["products"]["review-sensei"]["presence"], "present"
                )

    def test_run_v6_pilot_sensei_dir_projection_and_disk_wipe_replay(self) -> None:
        from unittest.mock import patch

        from review_sensei_github.v6_pilot_runner import (
            V6PilotRunConfig,
            V6PilotRunner,
            V6PilotRunOutcome,
            run_v6_pilot,
        )
        from review_sensei_github.v6_recovery_engine import RecoveryCompleted

        from review_sensei.workspace_checkpoint import (
            WORKSPACE_ROOT_FILENAME,
            inspect_workspace_run,
            rebuild_derived_status,
        )

        receipt = CompletionReceiptRecord(
            record_id="rcpt-e2e-1",
            operation_id=OP_ID,
            writer_epoch=1,
            github_effect_id=77111,
            payload_sha256=PAYLOAD_SHA,
            completed_at=NOW_ISO,
        )
        outcome = V6PilotRunOutcome(
            status="completed",
            slot_key=SLOT_KEY,
            coordinator_state="completed",
            generation=1,
            lease_epoch=1,
            recovery_outcome=RecoveryCompleted(
                operation_id=OP_ID,
                pr_head_sha=HEAD_1,
                receipt=receipt,
                github_effect_id=77111,
                reconciled_from_existing_effect=True,
                used_pr_resident_result=True,
                reconciled_after_lost_write=True,
                model_calls_started=0,
                operation_model_calls_total=1,
            ),
            model_calls_started=0,
            operation_model_calls_total=1,
            check_run_id=88111,
            check_conclusion="success",
            approval_review_id=99111,
            resolved_thread_ids=("PRRT_e2e_1",),
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp) / "ws"
            owner, repo_name = REPO.split("/", 1)
            cfg = V6PilotRunConfig(
                owner=owner,
                repo=repo_name,
                repository_id=REPO_ID,
                pull_request=PR_NUM,
                head_sha=HEAD_1,
                operation_id=OP_ID,
                base_sha=BASE_SHA,
                sensei_dir=ws_root,
                workspace_id="ws-pilot-e2e-001",
                story_id="S1",
            )
            with patch.object(V6PilotRunner, "run", return_value=outcome):
                first = run_v6_pilot(
                    cfg,
                    coordinator=object(),  # type: ignore[arg-type]
                    workflow_token_transport=object(),  # type: ignore[arg-type]
                )
            self.assertEqual(first.status, "completed")
            self.assertEqual(first.model_calls_started, 0)
            self.assertTrue((ws_root / WORKSPACE_ROOT_FILENAME).is_file())
            derived1 = rebuild_derived_status(ws_root, verify_artifacts=True)
            self.assertEqual(derived1["issues"], [])
            ns = derived1["products"]["review-sensei"]["runs"][0]["run_namespace"]
            info1 = inspect_workspace_run(ws_root, ns)
            self.assertEqual(info1["authority_mode"], "projected_from_remote")
            self.assertEqual(info1["latest_acknowledgment_state"], "acknowledged")
            (summary,) = ws_root.glob("review-sensei/v1/runs/*/artifacts/sha256/*")
            payload = json.loads(summary.read_bytes())
            self.assertEqual(payload["next_safe_action"], "hold")
            self.assertFalse(payload["current_approval_valid"])
            self.assertTrue(payload["summary_reason"])
            self.assertFalse(info1["authoritative_approval"])

            # Simulate ephemeral disk loss and replay twice: zero duplicate effects/calls.
            shutil.rmtree(ws_root)
            with patch.object(V6PilotRunner, "run", return_value=outcome):
                second = run_v6_pilot(
                    cfg,
                    coordinator=object(),  # type: ignore[arg-type]
                    workflow_token_transport=object(),  # type: ignore[arg-type]
                )
                third = run_v6_pilot(
                    cfg,
                    coordinator=object(),  # type: ignore[arg-type]
                    workflow_token_transport=object(),  # type: ignore[arg-type]
                )
            self.assertEqual(second.model_calls_started, 0)
            self.assertEqual(third.model_calls_started, 0)
            derived2 = rebuild_derived_status(ws_root, verify_artifacts=True)
            self.assertEqual(derived2["issues"], [])
            self.assertEqual(len(derived2["timeline"]), 2)
            # Confirm exact native receipt & effect IDs survive in exported artifact.
            run_dir = ws_root / "review-sensei" / "v1" / "runs" / ns
            blobs = list((run_dir / "artifacts" / "sha256").iterdir())
            self.assertEqual(len(blobs), 1)
            payload = json.loads(blobs[0].read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_record_id"], "rcpt-e2e-1")
            self.assertEqual(payload["github_effect_id"], 77111)
            self.assertEqual(payload["check_run_id"], 88111)
            self.assertEqual(payload["approval_review_id"], 99111)
            self.assertEqual(payload["resolved_thread_ids"], ["PRRT_e2e_1"])
            self.assertTrue(payload["reconciled_after_lost_write"])
            self.assertEqual(payload["operation_model_calls_total"], 1)

    def test_batch0_findings_regressions_and_github_workspace_cli(self) -> None:
        from contextlib import redirect_stderr
        from unittest.mock import patch

        from review_sensei_github.v6_pilot_runner import (
            V6PilotRunConfig,
            V6PilotRunner,
            V6PilotRunOutcome,
            run_v6_pilot,
        )
        from review_sensei_github.v6_recovery_engine import RecoveryCompleted

        from review_sensei.workspace_checkpoint import WorkspaceContractError

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Finding 2: mismatched readback digest overrides NonSubmissionProofRecord -> hold.
            conflicted = project_v6_pr_ledger(
                base / "ws-f2",
                current_head_sha=HEAD_1,
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                ledger_records=[
                    _owner(),
                    WriteIntentRecord(
                        record_id="intent-f2",
                        generation=1,
                        operation_id=OP_ID,
                        writer_epoch=1,
                        pr_head_sha=HEAD_1,
                        effect_kind="pr_review_publish",
                        payload_sha256=PAYLOAD_SHA,
                        target_digest="5" * 64,
                    ),
                    NonSubmissionProofRecord(
                        record_id="nonsub-f2",
                        slot_key=SLOT_KEY,
                        generation=1,
                        operation_id=OP_ID,
                        pr_head_sha=HEAD_1,
                        proof_kind="pre_dispatch_terminal_abort",
                        payload_sha256=PAYLOAD_SHA,
                        recorded_at=NOW_ISO,
                    ),
                ],
                readback_effect={
                    "operation_id": OP_ID,
                    "head_sha": HEAD_1,
                    "payload_sha256": "0" * 64,
                    "github_effect_id": 99999,
                },
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                conflicted["export_payload"]["effect_certainty"], "unknown"
            )
            self.assertEqual(conflicted["export_payload"]["next_safe_action"], "hold")

            # Finding 3: colliding finding_reference with mismatched fingerprint must NOT dispose.
            fp_finding = "1111222233334444"
            fp_other = "aaaa5555bbbb6666"
            mismatch = project_v6_pr_ledger(
                base / "ws-f3",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                policy_digest=POLICY_SHA,
                ledger_records=[
                    _owner(),
                    UnresolvedResultRecord(
                        record_id="res-f3",
                        operation_id=OP_ID,
                        pr_head_sha=HEAD_1,
                        payload_sha256=PAYLOAD_SHA,
                        findings_payload=(
                            {
                                "finding_instance_id": "inst-collide",
                                "fingerprint": fp_finding,
                                "path": "app.py",
                                "line": 10,
                                "thread_id": "PRRT_F3",
                            },
                        ),
                        required_evidence_digests=(),
                    ),
                    MaintainerStateRecord(
                        record_id="ms-f3",
                        operation_id=OP_ID,
                        pr_head_sha=HEAD_1,
                        dispositions=(
                            {
                                "fingerprint": fp_other,
                                "finding_reference": "inst-collide",
                                "action": "dismiss",
                                "reason": "wrong fingerprint",
                                "actor": "maintainer",
                                "head_sha": HEAD_1,
                                "policy_digest": POLICY_SHA,
                                "recorded_at": NOW_ISO,
                            },
                        ),
                    ),
                ],
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                mismatch["export_payload"]["finding_instances"][0]["status"], "open"
            )

            # RS-69E55B: disposition with empty/omitted fingerprint must NOT dispose finding.
            empty_fp = project_v6_pr_ledger(
                base / "ws-rs-69e55b",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                policy_digest=POLICY_SHA,
                ledger_records=[
                    _owner(),
                    UnresolvedResultRecord(
                        record_id="res-69",
                        operation_id=OP_ID,
                        pr_head_sha=HEAD_1,
                        payload_sha256=PAYLOAD_SHA,
                        findings_payload=(
                            {
                                "finding_instance_id": "inst-69",
                                "fingerprint": fp_finding,
                                "path": "app.py",
                                "line": 12,
                                "thread_id": "PRRT_69",
                            },
                        ),
                        required_evidence_digests=(),
                    ),
                ],
                recorded_at=NOW_ISO,
            )
            # Directly verify _extract_authorizations_and_findings fails closed on empty fingerprint.
            from review_sensei_github.v6_workspace_projection import (
                _extract_authorizations_and_findings,
            )

            empty_state = MaintainerStateRecord(
                record_id="ms-69",
                operation_id=OP_ID,
                pr_head_sha=HEAD_1,
                dispositions=(
                    {
                        "fingerprint": "0" * 16,
                        "finding_reference": "inst-69",
                        "action": "dismiss",
                        "reason": "mismatched fp",
                        "actor": "maintainer",
                        "head_sha": HEAD_1,
                        "policy_digest": POLICY_SHA,
                        "recorded_at": NOW_ISO,
                    },
                ),
            )
            object.__setattr__(
                empty_state,
                "dispositions",
                (
                    {
                        **dict(empty_state.dispositions[0]),
                        "fingerprint": "",
                    },
                ),
            )
            f_rows, _ = _extract_authorizations_and_findings(
                [
                    UnresolvedResultRecord(
                        record_id="res-69b",
                        operation_id=OP_ID,
                        pr_head_sha=HEAD_1,
                        payload_sha256=PAYLOAD_SHA,
                        findings_payload=(
                            {
                                "finding_instance_id": "inst-69",
                                "fingerprint": fp_finding,
                                "path": "app.py",
                                "line": 12,
                                "thread_id": "PRRT_69",
                            },
                        ),
                        required_evidence_digests=(),
                    ),
                    empty_state,
                ],
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_1,
                current_head_sha=HEAD_1,
                current_policy_digest=POLICY_SHA,
                resolved_thread_ids=(),
            )
            self.assertEqual(f_rows[0]["status"], "open")
            self.assertEqual(
                empty_fp["export_payload"]["finding_instances"][0]["status"], "open"
            )

            # RS-9BBBA7 / RS-74FF45: completed pilot outcome without confirmed receipt/effect holds.
            unconfirmed_out = project_v6_pilot_outcome(
                base / "ws-rs-9bbba7",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                head_sha=HEAD_1,
                base_sha=BASE_SHA,
                outcome=V6PilotRunOutcome(status="completed"),
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                unconfirmed_out["checkpoint"]["acknowledgment_state"], "unknown"
            )
            self.assertEqual(unconfirmed_out["checkpoint"]["next_safe_action"], "hold")

            # RS-74FF45: effect_id bound to wrong operation/head must hold.
            wrong_head_receipt = CompletionReceiptRecord(
                record_id=f"receipt:v6:1:{PR_NUM}:wrong:1",
                operation_id="other-op-id",
                writer_epoch=1,
                github_effect_id=77999,
                payload_sha256=PAYLOAD_SHA,
                completed_at=NOW_ISO,
            )
            wrong_head_out = project_v6_pilot_outcome(
                base / "ws-rs-74ff45",
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                head_sha=HEAD_1,
                base_sha=BASE_SHA,
                outcome=V6PilotRunOutcome(
                    status="completed",
                    recovery_outcome=RecoveryCompleted(
                        operation_id="other-op-id",
                        pr_head_sha=HEAD_2,
                        receipt=wrong_head_receipt,
                        github_effect_id=77999,
                        reconciled_from_existing_effect=False,
                        used_pr_resident_result=False,
                        model_calls_started=1,
                        operation_model_calls_total=1,
                    ),
                ),
                recorded_at=NOW_ISO,
            )
            self.assertEqual(
                wrong_head_out["checkpoint"]["acknowledgment_state"], "unknown"
            )
            self.assertEqual(wrong_head_out["checkpoint"]["next_safe_action"], "hold")

            # RS-A26626: active disposition for HEAD_1 must not dispose finding from HEAD_2.
            stale_finding_rows, stale_auth = _extract_authorizations_and_findings(
                [
                    UnresolvedResultRecord(
                        record_id="res-stale-head",
                        operation_id=OP_ID,
                        pr_head_sha=HEAD_2,
                        payload_sha256=PAYLOAD_SHA,
                        findings_payload=(
                            {
                                "finding_instance_id": "inst-a26",
                                "fingerprint": fp_finding,
                                "path": "app.py",
                                "line": 12,
                                "thread_id": "PRRT_A26",
                            },
                        ),
                        required_evidence_digests=(),
                    ),
                    MaintainerStateRecord(
                        record_id="ms-a26",
                        operation_id=OP_ID,
                        pr_head_sha=HEAD_1,
                        dispositions=(
                            {
                                "fingerprint": fp_finding,
                                "finding_reference": "inst-a26",
                                "action": "dismiss",
                                "reason": "head1 only",
                                "actor": "maintainer",
                                "head_sha": HEAD_1,
                                "policy_digest": POLICY_SHA,
                                "recorded_at": NOW_ISO,
                            },
                        ),
                    ),
                ],
                repository=REPO,
                pull_request=PR_NUM,
                operation_id=OP_ID,
                projected_head_sha=HEAD_2,
                current_head_sha=HEAD_1,
                current_policy_digest=POLICY_SHA,
                resolved_thread_ids=(),
            )
            self.assertEqual(stale_finding_rows[0]["status"], "open")
            self.assertFalse(stale_auth[0]["matched_projected_head"])
            self.assertFalse(stale_auth[0]["active_for_head"])

            # Finding 7: projection error must not fail an already-completed authoritative outcome.
            receipt = CompletionReceiptRecord(
                record_id="rcpt-f7",
                operation_id=OP_ID,
                writer_epoch=1,
                github_effect_id=77222,
                payload_sha256=PAYLOAD_SHA,
                completed_at=NOW_ISO,
            )
            ok_outcome = V6PilotRunOutcome(
                status="completed",
                slot_key=SLOT_KEY,
                coordinator_state="completed",
                generation=1,
                lease_epoch=1,
                recovery_outcome=RecoveryCompleted(
                    operation_id=OP_ID,
                    pr_head_sha=HEAD_1,
                    receipt=receipt,
                    github_effect_id=77222,
                    reconciled_from_existing_effect=False,
                    used_pr_resident_result=False,
                    model_calls_started=1,
                    operation_model_calls_total=1,
                ),
                model_calls_started=1,
                operation_model_calls_total=1,
            )
            owner, repo_name = REPO.split("/", 1)
            cfg = V6PilotRunConfig(
                owner=owner,
                repo=repo_name,
                repository_id=REPO_ID,
                pull_request=PR_NUM,
                head_sha=HEAD_1,
                operation_id=OP_ID,
                base_sha=BASE_SHA,
                sensei_dir=base / "ws-f7",
            )
            err = io.StringIO()
            with (
                patch.object(V6PilotRunner, "run", return_value=ok_outcome),
                patch(
                    "review_sensei_github.v6_workspace_projection.project_v6_pilot_outcome",
                    side_effect=WorkspaceContractError(
                        "corrupt_event_log", "simulated projection error"
                    ),
                ),
                redirect_stderr(err),
            ):
                returned = run_v6_pilot(
                    cfg,
                    coordinator=object(),  # type: ignore[arg-type]
                    workflow_token_transport=object(),  # type: ignore[arg-type]
                )
            self.assertEqual(returned.status, "completed")
            self.assertIn("workspace projection skipped", err.getvalue())

            # Finding 9: smoke tests for review-sensei-github workspace subcommands.
            ws_dir = base / "ws-f2"
            ns = conflicted["run_namespace"]
            for cmd in (
                ["workspace", "capabilities"],
                [
                    "workspace",
                    "inspect",
                    "--sensei-dir",
                    str(ws_dir),
                    "--run-namespace",
                    ns,
                ],
                [
                    "workspace",
                    "offline-status",
                    "--sensei-dir",
                    str(ws_dir),
                    "--run-namespace",
                    ns,
                ],
                ["workspace", "rebuild-status", "--sensei-dir", str(ws_dir)],
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = gh_cli_main(cmd)
                self.assertEqual(rc, 0, f"{cmd} failed")
                self.assertIsInstance(json.loads(buf.getvalue()), dict)
            # Negative: missing --sensei-dir / SENSEI_DIR fails closed with exit 2.
            neg_err = io.StringIO()
            with (
                patch.dict(os.environ, {}, clear=True),
                redirect_stderr(neg_err),
            ):
                rc_missing = gh_cli_main(["workspace", "rebuild-status"])
            self.assertEqual(rc_missing, 2)
            self.assertIn("invalid_workspace_root", neg_err.getvalue())


if __name__ == "__main__":
    unittest.main()
