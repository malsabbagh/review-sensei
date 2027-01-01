"""The hosted v6 entry can publish an original result after a fenced recovery."""

import os
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from review_sensei_github.v6_credential_matrix import (
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_post_delivery import (
    V6ReviewBinding,
    load_latest_v6_review_envelope,
)
from review_sensei_github.v6_recovery_engine import V6RecoveryEngine
from review_sensei_github.v6_recovery_engine.models import _AmbiguousWriteOutcomeError
from review_sensei_github.v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    OwnerMarkerRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderResponse, ReviewComment, ReviewResult
from review_sensei.outcomes import RunOutcome
from review_sensei.service import ReviewRun, ReviewService
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    _ScriptedTransport,
)
from tests.github.test_v6_restartable_batching_and_delivery import (
    _git,
    _load_real_repo_into_transport,
)
from tests.github.test_v6_wave2b_integration import _Wave2BHarness


class ResultPersistenceWorkflowTests(_Wave2BHarness):
    def setUp(self):
        checkout = Path(self.enterContext(tempfile.TemporaryDirectory()))
        _git(checkout, "init", "-q")

        def commit(text):
            (checkout / "limits.py").write_text(text, encoding="utf-8")
            _git(checkout, "add", "limits.py")
            _git(checkout, "-c", "commit.gpgsign=false", "commit", "-qm", text.strip())
            return _git(checkout, "rev-parse", "HEAD")

        base = commit("MAX_ITEMS = 10\n")
        self.held_head = commit("MAX_ITEMS = 0\n")
        self.next_head = commit("MAX_ITEMS = 12\n")
        git_transport = _load_real_repo_into_transport(
            checkout, base_sha=base, head_sha=self.next_head
        )
        super().setUp()
        pr_read = self.pr.handle_wf

        def read(call):
            if "/git/" in call["path"] or "/compare/" in call["path"]:
                return git_transport.request(
                    call["method"], call["path"], headers=call.get("headers")
                )
            return pr_read(call)

        self.sandbox.enter_context(patch.object(self.pr, "handle_wf", side_effect=read))
        self.pull["base"]["sha"] = self.pr.base_sha = base
        self.pull["head"]["sha"] = self.pr.head_sha = self.store.live_head_sha = (
            self.held_head
        )
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_fresh_analysis.default_registry",
                return_value=self.registry.return_value,
            )
        )

    def records(self, kind):
        return [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, kind)
        ]

    def hold_with_late_result(self):
        rejected = ReviewRun(
            RunOutcome(status="reviewed", provider_calls=1),
            ReviewResult(
                "The limit must stay positive.",
                (
                    ReviewComment(
                        "limits.py",
                        1,
                        "Retain a positive limit.",
                        blocking=True,
                        effective_blocking=True,
                        severity="high",
                    ),
                ),
                "fixture",
                review_status="complete",
            ),
        )
        original = V6RecoveryEngine._persist_initial_result
        late_results = []

        def store_then_lose_confirmation(engine, *args, **kwargs):
            result = original(engine, *args, **kwargs)
            late_results.append(result)
            raise _AmbiguousWriteOutcomeError("simulated incomplete confirmation")

        with (
            patch.object(ReviewService, "run", return_value=rejected),
            patch.object(
                V6RecoveryEngine,
                "_persist_initial_result",
                new=store_then_lose_confirmation,
            ),
        ):
            rc, held = self._invoke_cli("pull_request", require_published_verdict=True)
        self.assertEqual(
            (rc, held.get("status"), held.get("diagnostic")),
            (1, "hold", "ambiguous_write_outcome"),
            held,
        )
        self.assertEqual(len(late_results), 1)
        self.assertFalse(self.pr.reviews)
        (original_result,) = self.records(UnresolvedResultRecord)
        (original_hold,) = self.records(DurableHoldRecord)
        self.assertEqual((self.store.state, self.store.generation), ("RECONCILING", 1))
        self.assertTrue(
            original_result.findings_payload[0]["findings"][0]["effective_blocking"]
        )
        return original_hold, original_result

    def read_post_delivery(self, comments, plan):
        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
            broker_app_transport=_ScriptedTransport(self.pr.handle_app),
        )
        return load_latest_v6_review_envelope(
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=self.held_head,
            event=GitHubEventKind.WORKFLOW_DISPATCH,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=(),
            expected_app_id=APP_ID,
            comments=comments,
            reviews=self.pr.reviews,
            current_binding=V6ReviewBinding(
                plan.base_sha, plan.policy_digest, plan.configuration_digest
            ),
        )

    def dispatch(self, run_id, *, remaining):
        self.pr.run_id = run_id
        ev = self._event("workflow_dispatch")
        ev["inputs"]["review_remaining"] = "true" if remaining else "false"
        with patch.dict(os.environ, {"GITHUB_RUN_ID": str(run_id)}):
            return self._invoke_cli(
                "workflow_dispatch", ev, require_published_verdict=True
            )

    def test_fenced_review_remaining_publishes_original_blocker_once_and_next_head_can_run(
        self,
    ):
        hold, original = self.hold_with_late_result()
        original_outputs = self.records(BatchOutputRecord)
        self.assertEqual(sum(output.provider_calls for output in original_outputs), 1)
        hold_check_id = self.pr.check_runs[0]["id"]
        self.assertEqual(self.pr.check_runs[0]["conclusion"], "action_required")
        with patch.object(
            ReviewService, "run", side_effect=AssertionError("unexpected inference")
        ):
            rc, recovered = self.dispatch(5003, remaining=True)
        self.assertEqual((rc, recovered.get("status")), (0, "completed"), recovered)
        self.assertEqual(recovered["model_calls_started"], 0)
        self.assertEqual(original_outputs, self.records(BatchOutputRecord))
        self.assertEqual(len(self.pr.reviews), 1)
        self.assertEqual(self.pr.reviews[0]["state"], "CHANGES_REQUESTED")
        self.assertEqual(recovered["check_conclusion"], "failure")
        self.assertEqual(recovered["check_run_id"], hold_check_id)
        self.assertEqual(len(self.pr.check_runs), 1)
        self.assertEqual(self.pr.check_runs[0]["conclusion"], "failure")
        self.assertIn("Retain a positive limit.", self.pr.reviews[0]["body"])
        (_old, successor) = self.records(UnresolvedResultRecord)
        self.assertNotEqual(successor.operation_id, original.operation_id)
        self.assertEqual(successor.payload_sha256, original.payload_sha256)
        self.assertEqual(
            successor.required_evidence_digests, original.required_evidence_digests
        )
        self.assertIn(
            f":recovered:{canonical_sha256(record_to_dict(hold))}:", successor.record_id
        )
        publish_receipt = [
            receipt
            for receipt in self.records(CompletionReceiptRecord)
            if receipt.operation_id == successor.operation_id
        ]
        self.assertEqual(len(publish_receipt), 1)
        self.assertEqual(
            str(publish_receipt[0].github_effect_id), str(self.pr.reviews[0]["id"])
        )
        (_old_owner, recovered_owner) = self.records(OwnerMarkerRecord)
        self.assertGreater(recovered_owner.generation, hold.generation)
        self.assertGreater(recovered_owner.lease_epoch, hold.lease_epoch)

        (original_plan,) = self.records(BatchPlanRecord)
        self.assertEqual(
            self.read_post_delivery(self.pr.comments, original_plan),
            (original.findings_payload, original_plan.inventory_sha256),
        )
        missing_receipt = [
            comment
            for comment in self.pr.comments
            if publish_receipt[0] not in extract_v6_record_markers(comment["body"])
        ]
        with self.assertRaises(ReviewInputError) as missing:
            self.read_post_delivery(missing_receipt, original_plan)
        self.assertEqual(missing.exception.diagnostic, "v6_review_binding_unverified")

        new_op = "unrelated-new-review-plan"
        forged_order = [
            *self.pr.comments,
            {
                **self.pr.comments[0],
                "id": self.pr.comments[-1]["id"] + 1,
                "body": format_v6_record_marker(
                    replace(
                        original_plan,
                        record_id=f"batch-plan:{new_op}",
                        operation_id=new_op,
                    )
                ),
            },
        ]
        with self.assertRaises(ReviewInputError) as replaced_plan:
            self.read_post_delivery(forged_order, original_plan)
        self.assertEqual(
            replaced_plan.exception.diagnostic, "v6_review_binding_unverified"
        )

        self.pull["head"]["sha"] = self.pr.head_sha = self.store.live_head_sha = (
            self.next_head
        )
        self.pr.run_id = 5004
        self.provider.complete.reset_mock()
        self.provider.complete.return_value = ProviderResponse(
            '{"summary":"New snapshot checked.","comments":[]}', "fixture"
        )
        next_event = self._event("pull_request")
        next_event["action"] = "synchronize"
        with patch.dict(os.environ, {"GITHUB_RUN_ID": "5004"}):
            rc_next, next_result = self._invoke_cli(
                "pull_request", next_event, require_published_verdict=True
            )
        self.assertEqual(
            (rc_next, next_result.get("status")), (0, "completed"), next_result
        )
        self.assertTrue(
            any(review.get("commit_id") == self.next_head for review in self.pr.reviews)
        )
        self.assertEqual(
            sum(
                review.get("commit_id") == self.held_head for review in self.pr.reviews
            ),
            1,
        )

    def test_fresh_rescan_and_changed_current_scope_do_not_discharge_hold(self):
        hold, _ = self.hold_with_late_result()
        with patch.object(
            ReviewService, "run", side_effect=AssertionError("unexpected inference")
        ):
            rc, blocked = self.dispatch(5003, remaining=False)
            self.assertEqual((rc, blocked.get("status")), (1, "hold"), blocked)
            (self.tmp / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  reviews: advisory\n",
                encoding="utf-8",
            )
            rc, blocked = self.dispatch(5004, remaining=True)
        self.assertEqual((rc, blocked.get("status")), (1, "hold"), blocked)
        self.assertFalse(self.pr.reviews)
        self.assertEqual(self.store.generation, hold.generation)
        self.assertIn(hold, self.records(DurableHoldRecord))
