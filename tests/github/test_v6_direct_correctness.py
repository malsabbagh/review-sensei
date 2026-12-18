"""Exercise the real hosted inventory and batch path with synthetic Git and no I/O."""

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei_github.approval import (
    approval_eligibility_from_result,
    evaluate_auto_approval,
)
from review_sensei_github.checks import check_outcome_for_result
from review_sensei_github.v6_credential_matrix import WORKFLOW_READ_ONLY_SCOPES
from review_sensei_github.v6_fresh_analysis import (
    execute_v6_batch,
    prepare_v6_fresh_analysis_context,
)
from review_sensei_github.v6_fresh_analysis.git_inventory import verify_live_pr_head

from review_sensei.errors import ReviewInputError
from tests.core.test_direct_correctness import BLOCK, CLEAR
from tests.github.test_v6_fresh_analysis_fidelity import (
    OWNER,
    PR_NUMBER,
    REPO,
    _export_repo_transport,
    _git,
)
from tests.support.provider_common_flow_contract import assert_transport_admission


class HostedDirectTests(unittest.TestCase):
    def fixture(self, second_file=False, *, primary=CLEAR, direct=BLOCK, enabled=True):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        _git(root, "init")
        (root / ".reviewsensei.yml").write_text(
            f"schema: 1\nadvanced:\n  direct_correctness: {str(enabled).lower()}\n  review_work:\n    mode: unified\n"
        )
        (root / "reader.py").write_text("def newest(rows):\n    return rows[-1]\n")
        _git(root, "add", ".")
        _git(root, "commit", "-m", "before")
        base = _git(root, "rev-parse", "HEAD")
        (root / "reader.py").write_text(
            "def newest(rows):\n    return rows[len(rows)]\n"
        )
        if second_file:
            (root / "second.py").write_text("x=3\n")
        _git(root, "add", ".")
        _git(root, "commit", "-m", "after")
        head = _git(root, "rev-parse", "HEAD")
        transport = _export_repo_transport(root, base_sha=base, head_sha=head)
        self.enterContext(patch.dict(os.environ, {"OPENAI_API_KEY": "fixture"}))
        ctx = prepare_v6_fresh_analysis_context(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            head_sha=head,
            workflow_token_transport=transport,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            policy_root=root,
            provider="openai-compatible",
            model="gpt-4o-mini",
            batch_max_files=1,
        )
        bodies = []

        def answer(request, **_kwargs):
            assert_transport_admission(request)
            bodies.append(request.data)
            text = (
                direct
                if b"Only report actionable functional correctness defects"
                in request.data
                else primary
            )
            return io.BytesIO(
                json.dumps(
                    dict(
                        model="gpt-4o-mini",
                        choices=[
                            {"finish_reason": "stop", "message": {"content": text}}
                        ],
                    )
                ).encode()
            )

        self.enterContext(
            patch.object(ctx.service.provider, "_opener", SimpleNamespace(open=answer))
        )
        return ctx, transport, bodies

    def test_single_pr_native_result_and_live_head_fence(self):
        ctx, transport, bodies = self.fixture()
        self.assertTrue(ctx.service.direct_correctness)
        self.assertEqual(len(ctx.planned_batches), 1)
        result, calls = execute_v6_batch(
            ctx, ctx.planned_batches[0], remaining_provider_calls=3
        )
        self.assertEqual((len(bodies), calls), (2, 2))
        self.assertTrue(result.coverage.fully_reviewed)
        self.assertTrue(result.comments[0].blocks_approval)
        self.assertEqual(
            check_outcome_for_result(result, policy="auto-approve").conclusion,
            "failure",
        )
        decision = evaluate_auto_approval(
            app_authored=False, result=result, has_open_review_threads=False
        )
        self.assertFalse(decision.approved)
        self.assertIn("blocking-findings-open", decision.blockers)
        eligibility = approval_eligibility_from_result(
            result,
            head_sha=ctx.head_sha,
            base_sha=ctx.merge_base_sha,
            enabled=True,
            app_authored=False,
        )
        self.assertTrue(eligibility.facts.has_blocking_findings)
        self.assertEqual(eligibility.head_sha, ctx.head_sha)
        self.assertNotIn(b"review-categories", bodies[1])
        self.assertIn(b"review-categories", bodies[0])

        def read_head():
            return verify_live_pr_head(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                expected_head_sha=ctx.head_sha,
                workflow_token_transport=transport,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            )

        self.assertEqual(read_head()["head"]["sha"], ctx.head_sha)
        transport.pr_head_sha = "c" * 40
        with self.assertRaises(ReviewInputError):
            read_head()
        self.assertEqual(len(bodies), 2)

    def test_small_batch_in_larger_pr_never_gets_an_extra_call(self):
        ctx, _, bodies = self.fixture(second_file=True)
        self.assertEqual(len(ctx.planned_batches), 2)
        for batch in ctx.planned_batches:
            result, calls = execute_v6_batch(ctx, batch, remaining_provider_calls=3)
            self.assertEqual(calls, 1)
            self.assertFalse(result.comments)
        self.assertEqual(len(bodies), 2)

    def test_hosted_primary_remains_authoritative_and_disabled_uses_one_call(self):
        for enabled, direct, cap, expected in (
            (False, BLOCK, 3, 1),
            (True, CLEAR, 3, 2),
            (True, "not JSON", 3, 2),
            (True, BLOCK, 1, 1),
        ):
            with self.subTest(enabled=enabled, direct=direct, cap=cap):
                ctx, _, bodies = self.fixture(
                    primary=BLOCK, direct=direct, enabled=enabled
                )
                result, calls = execute_v6_batch(
                    ctx, ctx.planned_batches[0], remaining_provider_calls=cap
                )
                self.assertEqual((len(bodies), calls), (expected, expected))
                self.assertTrue(result.comments[0].blocks_approval)
                self.assertFalse(
                    evaluate_auto_approval(
                        app_authored=False, result=result, has_open_review_threads=False
                    ).approved
                )

    def test_clean_supplement_does_not_override_an_open_obligation(self):
        ctx, _, bodies = self.fixture(direct=CLEAR)
        result, calls = execute_v6_batch(
            ctx, ctx.planned_batches[0], remaining_provider_calls=3
        )
        self.assertEqual((len(bodies), calls), (2, 2))
        self.assertFalse(result.comments)
        decision = evaluate_auto_approval(
            app_authored=False, result=result, has_open_review_threads=True
        )
        self.assertFalse(decision.approved)
        self.assertIn("review-threads-open", decision.blockers)
