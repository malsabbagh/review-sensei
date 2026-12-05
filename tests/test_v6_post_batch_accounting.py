"""Operation cost witnesses for verification after the last sealed batch."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei_github.v6_coordinator_client import (
    V6LeaseDrainResult,
    V6LeaseGrant,
    V6SlotStatus,
)
from review_sensei_github.v6_maintainer_commands import V6MaintainerState
from review_sensei_github.v6_pilot_runner import (
    V6PilotRunConfig,
    V6PilotRunner,
    V6PilotRunOutcome,
    run_v6_pilot,
)
from review_sensei_github.v6_recovery_engine import (
    RecoveryCompleted,
    RecoveryPaused,
    _CollectedLedger,
    _split_v6_binding_tags,
    _summarize_operation_provider_calls,
)
from review_sensei_github.v6_recovery_ledger import (
    AdvisoryProgressHint,
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    GitHubThrottleCheckpoint,
    ResultManifestRecord,
    UnresolvedResultRecord,
    canonical_sha256,
)

OP = "v6:7:12:review:abc"
HEAD = "a" * 40
SHA = "b" * 64
PREFIX = "v6:post_batch_provider_calls:"


class PostBatchAccounting(unittest.TestCase):
    def setUp(self):
        self.ledger = _CollectedLedger(
            owners=(),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={},
            owner_comment_ids_by_generation={},
        )
        payload = (
            {"finding_classification": "validated-inputs-v1", "prior_head_sha": HEAD},
        )
        self.inline = UnresolvedResultRecord(
            "result:" + OP + ":logical",
            OP,
            HEAD,
            canonical_sha256(payload),
            payload,
            (PREFIX + "2",),
        )
        self.root = ResultManifestRecord(
            "result-manifest:" + OP + ":logical",
            OP,
            HEAD,
            self.inline.payload_sha256,
            ("part",),
            (42,),
            {"parts": []},
            self.inline.required_evidence_digests,
        )

    def summarize(self, **rows):
        return _summarize_operation_provider_calls(
            replace(self.ledger, **rows), operation_id=OP
        )

    def test_inline_or_partition_root_counts_once_and_only_for_its_operation(self):
        for rows in [
            {"unresolved_results": (self.inline,)},
            {"result_manifests": (self.root,)},
            {
                "unresolved_results": (
                    self.inline,
                    self.inline,
                    replace(self.inline, operation_id="other"),
                ),
                "result_manifests": (self.root,),
            },
        ]:
            with self.subTest(rows=tuple(rows)):
                self.assertEqual(self.summarize(**rows), (2, False, 2))

    def test_conflicting_or_missing_cost_is_unknown_not_zero(self):
        self.assertEqual(
            self.summarize(
                unresolved_results=(self.inline,),
                result_manifests=(
                    replace(self.root, required_evidence_digests=(PREFIX + "1",)),
                ),
            ),
            (None, True, 2),
        )
        for tags in [(), (PREFIX + "-1",), (PREFIX + "2", PREFIX + "2")]:
            with self.subTest(tags=tags):
                self.assertEqual(
                    self.summarize(
                        unresolved_results=(
                            replace(self.inline, required_evidence_digests=tags),
                        )
                    )[:2],
                    (None, True),
                )

    def test_an_orphan_dispatch_does_not_lose_verified_cost_or_become_cleared(self):
        dispatch = BatchDispatchRecord("dispatch:1", OP, "s1", 1, SHA, SHA, 1)
        attempt = BatchAttemptRecord("attempt:1", OP, "s2", 1, SHA, "reviewed", 1, "ok")
        self.assertEqual(
            self.summarize(
                batch_dispatches=(dispatch,),
                batch_attempts=(attempt,),
                unresolved_results=(self.inline,),
            ),
            (None, True, 4),
        )

    def test_first_review_no_witness_inline_has_zero_post_batch_cost(self):
        plan = BatchPlanRecord(
            "plan:1",
            OP,
            HEAD,
            HEAD,
            HEAD,
            SHA,
            SHA,
            SHA,
            4,
            ({"batch_id": "s1", "primary_hunk_ids": ("h1",)},),
        )
        attempt = BatchAttemptRecord("attempt:1", OP, "s1", 1, SHA, "reviewed", 1, "ok")
        first_payload = (
            {"finding_classification": "validated-inputs-v1", "prior_head_sha": None},
        )
        first_inline = replace(
            self.inline,
            payload_sha256=canonical_sha256(first_payload),
            findings_payload=first_payload,
            required_evidence_digests=(),
        )
        self.assertEqual(
            self.summarize(
                batch_plans=(plan,),
                batch_attempts=(attempt,),
                unresolved_results=(first_inline,),
            ),
            (1, False, 1),
        )

    def test_legacy_unwitnessed_prior_or_manifest_with_batch_plan_is_unknown(self):
        plan = BatchPlanRecord(
            "plan:1",
            OP,
            HEAD,
            HEAD,
            HEAD,
            SHA,
            SHA,
            SHA,
            4,
            ({"batch_id": "s1", "primary_hunk_ids": ("h1",)},),
        )
        attempt = BatchAttemptRecord("attempt:1", OP, "s1", 1, SHA, "reviewed", 2, "ok")
        legacy_prior_inline = replace(self.inline, required_evidence_digests=())
        self.assertEqual(
            self.summarize(
                batch_plans=(plan,),
                batch_attempts=(attempt,),
                unresolved_results=(legacy_prior_inline,),
            ),
            (None, True, 2),
        )
        legacy_non_v6_inline = replace(
            self.inline,
            findings_payload=({"summary": "legacy"},),
            required_evidence_digests=(),
        )
        self.assertEqual(
            self.summarize(
                batch_plans=(plan,),
                batch_attempts=(attempt,),
                unresolved_results=(legacy_non_v6_inline,),
            ),
            (None, True, 2),
        )
        legacy_root = replace(self.root, required_evidence_digests=())
        self.assertEqual(
            self.summarize(
                batch_plans=(plan,),
                batch_attempts=(attempt,),
                result_manifests=(legacy_root,),
            ),
            (None, True, 2),
        )

    def test_pilot_completed_unknown_total_round_trips_and_serializes(self):
        with tempfile.TemporaryDirectory() as tmpdir_s:
            outcome_path = Path(tmpdir_s) / "outcome.json"

            class _FakeCoordinator:
                def status(self, **_kw):
                    return V6SlotStatus(
                        slot_key="slot:1", state="IDLE", generation=0, lease_epoch=0
                    )

                def acquire(self, **_kw):
                    return V6LeaseGrant(
                        slot_key="slot:1",
                        state="RUNNING",
                        generation=1,
                        lease_epoch=1,
                        reservation_id="res-1",
                        token="tok",
                        token_expires_at_ms=1_700_000_999_000,
                        app_id=1,
                        installation_id=2,
                        base_repo_id=1,
                        pull_request=2,
                        head_sha=HEAD,
                        coordinator_attestation_mac="mac",
                    )

                def release(self, **_kw):
                    return V6LeaseDrainResult(
                        slot_key="slot:1",
                        state="IDLE",
                        generation=1,
                        lease_epoch=1,
                        revocation_status="revoked",
                        token_cleared=True,
                    )

            class _NoopTransport:
                def request(self, *_a, **_kw):
                    raise AssertionError("unexpected HTTP call")

            config = V6PilotRunConfig(
                owner="o",
                repo="r",
                repository_id=1,
                pull_request=2,
                head_sha=HEAD,
                operation_id=OP,
                workflow_sha="w" * 40,
                outcome_path=outcome_path,
            )
            receipt = CompletionReceiptRecord(
                "receipt:1", OP, 1, 99, SHA, "2026-12-05T00:00:00Z"
            )
            completed = RecoveryCompleted(
                operation_id=OP,
                pr_head_sha=HEAD,
                receipt=receipt,
                github_effect_id=99,
                reconciled_from_existing_effect=True,
                used_pr_resident_result=True,
                model_calls_started=0,
                operation_model_calls_total=None,
            )

            class _StubEngine:
                def __init__(self, *_a, **_kw):
                    pass

                def recover_and_publish(self, *_a, **_kw):
                    return completed

            runner = V6PilotRunner(
                coordinator=_FakeCoordinator(),
                workflow_token_transport=_NoopTransport(),
                app_transport_factory=lambda _g: _NoopTransport(),
                clock=lambda: 1_700_000_005.0,
                sleeper=lambda _s: None,
            )
            with (
                patch(
                    "review_sensei_github.v6_pilot_runner.load_v6_maintainer_state",
                    return_value=V6MaintainerState(),
                ),
                patch.object(
                    V6PilotRunner,
                    "_default_fence_verifier",
                    return_value=lambda _p: {"ok": True},
                ),
                patch(
                    "review_sensei_github.v6_pilot_runner.V6RecoveryEngine",
                    _StubEngine,
                ),
                patch(
                    "review_sensei_github.v6_pilot_runner.run_v6_post_delivery",
                    return_value=SimpleNamespace(
                        check_run_id=None,
                        check_conclusion=None,
                        approval_review_id=None,
                        resolved_thread_ids=(),
                        diagnostics=(),
                        throttle_pause=None,
                    ),
                ),
            ):
                outcome = runner.run(config)
            self.assertEqual(outcome.operation_model_calls_total, "unknown")
            saved = json.loads(outcome_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["operation_model_calls_total"], "unknown")

            progress = AdvisoryProgressHint(OP, "paused", None, 0, SHA, None, 0, SHA, 0)
            checkpoint = GitHubThrottleCheckpoint(
                OP,
                HEAD,
                SHA,
                1,
                1,
                1,
                1_700_000_000,
                1_700_000_000,
                1,
                SHA,
                progress,
            )
            paused_outcome = V6PilotRunOutcome(
                status="paused",
                slot_key="slot:1",
                coordinator_state="IDLE",
                generation=1,
                lease_epoch=1,
                recovery_outcome=RecoveryPaused(
                    operation_id=OP,
                    resume_after_epoch=1_700_000_000.0,
                    checkpoint_state=progress,
                    reason="rate_limited",
                    model_calls_started=2,
                    operation_model_calls_total=2,
                    operation_model_calls_unknown=False,
                    workflow_checkpoint=checkpoint,
                ),
                model_calls_started=2,
                operation_model_calls_total=2,
            )
            with patch.object(
                V6PilotRunner,
                "run",
                side_effect=[paused_outcome, outcome],
            ):
                resumed = run_v6_pilot(
                    config,
                    coordinator=_FakeCoordinator(),
                    workflow_token_transport=_NoopTransport(),
                    app_transport_factory=lambda _g: _NoopTransport(),
                    clock=lambda: 1_700_000_005.0,
                    sleeper=lambda _s: None,
                )
            self.assertEqual(resumed.operation_model_calls_total, "unknown")
            resumed_saved = json.loads(outcome_path.read_text(encoding="utf-8"))
            self.assertEqual(resumed_saved["operation_model_calls_total"], "unknown")

    def test_cost_is_not_an_external_evidence_requirement(self):
        self.assertEqual(
            _split_v6_binding_tags(
                (PREFIX + "2", "diff:sha256:abc", "v6:base:" + HEAD)
            ),
            ({"base": HEAD}, ("diff:sha256:abc",)),
        )
