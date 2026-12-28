"""Real local wire sizing for Decision-only continuation."""

from unittest.mock import patch

from review_sensei_github import v6_fresh_analysis, v6_pilot_runner
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
)
from review_sensei_github.v6_finding_history import PriorFinding, PriorFindingHistory
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisError,
    prepare_v6_fresh_analysis_context,
)

from tests.github.test_v6_wave2b_integration import (
    BASE_SHA,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    _Wave2BHarness,
)
from tests.qualification.qualify_v6_installed_convergence import POLICY


class TestRetainedPriorWireSizing(_Wave2BHarness):
    def test_historical_priors_must_fit_the_current_wire_window(self):
        self.enterContext(
            patch("socket.socket.connect", side_effect=AssertionError("offline"))
        )
        (self.tmp / ".reviewsensei.yml").write_text(POLICY, encoding="utf-8")
        # Escaped Unicode expands on the wire even when the prompt itself fits.
        historical = tuple(
            PriorFinding.from_mapping(
                {
                    "path": "src/a.py",
                    "body": f"Check {i} " + "🧭" * 190,
                    "blocking": True,
                    "thread_id": f"t{i}",
                },
                prior_head_sha=BASE_SHA,
            )
            for i in range(6)
        )

        def prepare(priors, window):
            history = PriorFindingHistory(
                prior_head_sha=BASE_SHA, prior_findings=priors, source="ledger"
            )
            with patch.object(
                v6_fresh_analysis, "load_prior_finding_history", return_value=history
            ):
                return prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    workflow_token_transport=v6_pilot_runner.UrllibGitHubTransport(),
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    event=GitHubEventKind.ISSUE_COMMENT,
                    policy_root=self.tmp,
                    batch_prompt_bytes=window,
                )

        original = prepare(historical, 49_152)
        live = historical[:1]
        current = prepare(live, 49_152)
        self.assertNotEqual(current.planned_batches, original.planned_batches)
        self.assertEqual(
            current.measure_retained_priors(historical, current.planned_batches),
            original.planned_batches,
        )
        all_resolved = PriorFindingHistory(
            prior_head_sha=None,
            prior_findings=(),
            resolved_prior_findings=historical,
            source="ledger",
        )
        with patch.object(
            v6_fresh_analysis, "load_prior_finding_history", return_value=all_resolved
        ):
            empty_live = prepare_v6_fresh_analysis_context(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                workflow_token_transport=v6_pilot_runner.UrllibGitHubTransport(),
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                event=GitHubEventKind.ISSUE_COMMENT,
                policy_root=self.tmp,
                batch_prompt_bytes=49_152,
            )
        self.assertEqual(empty_live.resolved_prior_findings, historical)
        self.assertEqual(
            empty_live.measure_retained_priors(
                historical,
                empty_live.planned_batches,
                prior_head_sha=BASE_SHA,
            ),
            original.planned_batches,
        )
        [saved] = original.planned_batches
        narrow = prepare(live, 16_384)
        [remaining] = narrow.planned_batches
        self.assertEqual(remaining.paths, saved.paths)
        self.assertLess(saved.prompt_bytes, narrow.request_window_bytes)
        self.assertGreater(saved.sized_request_bytes, narrow.request_window_bytes)
        with self.assertRaises(V6FreshAnalysisError) as rejected:
            narrow.measure_retained_priors(historical, narrow.planned_batches)
        self.assertEqual(rejected.exception.diagnostic, "v6_primary_wire_plan_unfit")
        self.assertEqual(rejected.exception.provider_calls, 0)
        self.assertEqual(narrow.prior_findings, live)

    def test_reconstructs_historical_split_when_removing_prior_merges_batches(self):
        # RS-6E6405: near the wire window ceiling, removing a resolved prior lets
        # the live planner merge two files into one batch. measure_retained_priors
        # must reconstruct the original multi-batch split under the unchanged ceiling.
        self.enterContext(
            patch("socket.socket.connect", side_effect=AssertionError("offline"))
        )
        (self.tmp / ".reviewsensei.yml").write_text(POLICY, encoding="utf-8")
        # Heavy Unicode prior on src/a.py pushes a combined (src/a.py + src/b.py)
        # wire frame just over the ceiling while each file fits individually and
        # the combined live diff fits in 1 batch.
        historical = tuple(
            PriorFinding.from_mapping(
                {
                    "path": "src/a.py",
                    "body": f"Check {i} " + "🧭" * 190,
                    "blocking": True,
                    "thread_id": f"t{i}",
                },
                prior_head_sha=BASE_SHA,
            )
            for i in range(2)
        )

        def prepare(priors, window):
            history = PriorFindingHistory(
                prior_head_sha=BASE_SHA, prior_findings=priors, source="ledger"
            )
            with patch.object(
                v6_fresh_analysis, "load_prior_finding_history", return_value=history
            ):
                return prepare_v6_fresh_analysis_context(
                    owner=OWNER,
                    repo=REPO,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    workflow_token_transport=v6_pilot_runner.UrllibGitHubTransport(),
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    event=GitHubEventKind.ISSUE_COMMENT,
                    policy_root=self.tmp,
                    batch_prompt_bytes=window,
                )

        # Pick a ceiling just below the combined historical wire size so
        # Run 1 splits into 2 batches and Run 2 merges into 1 batch.
        probe_hist = prepare(historical, 65_536)
        self.assertEqual(len(probe_hist.planned_batches), 1)
        window = probe_hist.planned_batches[0].sized_request_bytes - 25

        original = prepare(historical, window)
        current = prepare((), window)
        self.assertEqual(len(original.planned_batches), 2)
        self.assertEqual(len(current.planned_batches), 1)
        self.assertEqual(current.request_window_bytes, original.request_window_bytes)

        rebuilt = current.measure_retained_priors(
            historical, current.planned_batches, prior_head_sha=BASE_SHA
        )
        self.assertEqual(rebuilt, original.planned_batches)
        self.assertTrue(
            all(b.sized_request_bytes <= current.request_window_bytes for b in rebuilt)
        )
