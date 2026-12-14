from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_TESTS_ROOT = Path(__file__).resolve().parents[1]

if str(_TESTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_TESTS_ROOT))

from packaging_guard import assert_distribution_import  # noqa: E402

assert_distribution_import()

from review_sensei.baseline import (  # noqa: E402
    ReviewBaseline,
    baseline_history_document,
    plan_verification_scope,
)
from review_sensei.concurrency import ReviewConcurrencyPlan  # noqa: E402
from review_sensei.context import ReviewContextCacheKey  # noqa: E402
from review_sensei.convergence import ReviewConvergencePolicy  # noqa: E402
from review_sensei.models import (  # noqa: E402
    ProviderResponse,
    ReviewRequest,
)
from review_sensei.service import ReviewService  # noqa: E402
from review_sensei.session import (  # noqa: E402
    LocalSessionLedger,
    SessionIdentity,
    SessionRecord,
)
from review_sensei.workflow import plan_review_execution  # noqa: E402

DIFF = """diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1,2 @@
 keep
+change
"""

HEAD_SHA = "b" * 40
BASE_SHA = "a" * 40


class ExpandedInstalledContextTests(unittest.TestCase):
    def test_installed_reader_round_trips_complete_41_path_history(self):
        policy = ReviewConvergencePolicy(mode="merge-focused")
        key = ReviewContextCacheKey(
            repository="owner/repo",
            pull_request=76,
            base_sha=BASE_SHA,
            head_sha=HEAD_SHA,
            engine="fixture",
            model="fixture-model",
            profile="default",
            stage_digest="a" * 64,
            context_digest="b" * 64,
            learning_digest="c" * 64,
        )
        paths = tuple(f"src/package_{index:03d}/{'m' * 30}.py" for index in range(41))
        baseline = ReviewBaseline(
            cache_key=key,
            policy_digest=policy.digest(),
            complete=True,
            coverage_complete=True,
            reviewed_paths=paths,
            related_paths=paths,
        )
        history = {
            "state": "completed",
            "baseline": baseline_history_document(baseline, require_complete=True),
            "progress": [{"event": "completed", "generation": 1}],
            "provenance": {"ledger_digest": "d" * 64},
        }
        self.assertGreater(
            len(json.dumps(history, separators=(",", ":")).encode()), 4096
        )
        identity = SessionIdentity("owner/repo", 76)
        record = SessionRecord.create(identity, convergence_history=history)
        with tempfile.TemporaryDirectory() as temp:
            ledger = LocalSessionLedger(Path(temp))
            ledger.initialize(identity)
            ledger.replace(identity, lambda _previous: record)
            self.assertEqual(
                LocalSessionLedger(Path(temp)).load(identity).record, record
            )
        scope = plan_verification_scope(
            policy=policy,
            baseline=baseline,
            current_key=key,
            changed_paths=paths,
            related_paths=paths,
        )
        self.assertEqual(scope.coverage_mode, "incremental")


class FakeProvider:
    name = "fake"
    model = "fake-model"

    def __init__(
        self,
        response_text='{"summary":"Architecture reviewed.","comments":[]}',
    ):
        self.requests = []
        self.response_text = response_text

    def complete(self, request):
        self.requests.append(request)
        return ProviderResponse(
            text=self.response_text,
            provider=self.name,
            model=self.model,
        )


class EngineAndPublicationAcceptanceTests(unittest.TestCase):
    def test_review_path_uses_fake_provider_without_live_credentials(self) -> None:
        provider = FakeProvider()
        with patch.dict(os.environ, {"OLLAMA_API_KEY": "must-not-be-read"}):
            result = ReviewService(provider).review(ReviewRequest(diff=DIFF))
        self.assertEqual(len(provider.requests), 1)
        self.assertTrue(result.summary)
        self.assertEqual(result.provider, "fake")

    def test_stale_and_ineligible_inputs_skip_without_provider_calls(self) -> None:
        provider = FakeProvider()
        closed = plan_review_execution(
            repository="owner/repo",
            repository_id=42,
            pull_request_number=7,
            base_ref="main",
            base_sha=BASE_SHA,
            head_ref="feature",
            head_repository="owner/repo",
            head_sha=HEAD_SHA,
            state="closed",
        )
        draft = plan_review_execution(
            repository="owner/repo",
            repository_id=42,
            pull_request_number=7,
            base_ref="main",
            base_sha=BASE_SHA,
            head_ref="feature",
            head_repository="owner/repo",
            head_sha=HEAD_SHA,
            draft=True,
        )
        fork = plan_review_execution(
            repository="owner/repo",
            repository_id=42,
            pull_request_number=7,
            base_ref="main",
            base_sha=BASE_SHA,
            head_ref="feature",
            head_repository="fork/repo",
            head_sha=HEAD_SHA,
        )
        self.assertFalse(closed.eligible)
        self.assertEqual(closed.skip_reason, "pr_not_open")
        self.assertEqual(draft.skip_reason, "draft_pr")
        self.assertEqual(fork.skip_reason, "fork_not_allowed")
        self.assertEqual(provider.requests, [])

    def test_review_cancellation_is_latest_wins_and_reply_is_isolated(self) -> None:
        review = ReviewConcurrencyPlan.for_pull_request("owner/repo", 7)
        skipped = ReviewConcurrencyPlan.for_non_review_trigger("owner/repo", "skip-42")
        self.assertTrue(review.workflow.cancel_in_progress)
        self.assertEqual(review.workflow.max_active, 1)
        self.assertFalse(review.provider.cancel_in_progress)
        self.assertNotEqual(review.workflow_key, skipped.workflow_key)
        self.assertIsNone(skipped.provider)


if __name__ == "__main__":
    unittest.main()
