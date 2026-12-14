"""Enforce summaries are replayable, scoped, and never advertise an ineligible command."""

from __future__ import annotations

import unittest
from dataclasses import replace

from review_sensei_github.v6_exception_escalation import render_coverage_escalation
from review_sensei_github.v6_finding_history import PriorFinding
from review_sensei_github.v6_finding_targets import FindingTarget, FindingTargets
from review_sensei_github.v6_fresh_analysis import _review_result_to_unresolved_payload
from review_sensei_github.v6_recovery_ledger import (
    BatchOutputRecord,
    CompletionReceiptRecord,
)
from review_sensei_github.v6_remaining_review import verified_remaining_primary_batches
from review_sensei_github.v6_review_presentation import (
    github_review_body,
    render_review_overview,
)

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.decision_provider import digest
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.review_decision_exception import (
    initialize_exception_record,
    record_dispatch,
)
from tests.github.test_v6_remaining_review import (
    HEAD_A,
    _build_three_batch_fixture,
    _make_batch_plan,
)

CMD = "@reviewsensei review remaining"


def _finding(path, classified=True):
    return ReviewComment(
        path,
        1,
        "No caller validates the claim.",
        blocking=classified,
        effective_blocking=classified,
    )


def _fixture(comments, stopped, primary=True):
    result = ReviewResult(
        "Discovery notes.", tuple(comments), "test", review_status="partial"
    )
    rows = []
    for idx, (comment, reason) in enumerate(zip(comments, stopped, strict=True)):
        row = {
            "candidate_id": f"c{idx:04d}",
            "fingerprint": finding_lifecycle_for_comment(comment).fingerprint,
            "action": "human_review",
            "status": "assessed",
            "assessments": {
                "kind": "behavioral_defect",
                "evidence": "insufficient_evidence",
                "next": "human_review",
                "duplicate": "uncertain",
            },
            "suspected_duplicate": False,
            "verification": "not_requested",
        }
        initialize_exception_record(
            row, comment, finding_classification="validated-inputs-v1"
        )
        record_dispatch(row, digest(str(idx)), "completed")
        row["reason"] = reason
        if reason == "confirmed_defect":
            row["assessments"]["evidence"] = "supported"
            row["settlement"] = "supported_blocker"
        rows.append(row)
    receipt = {
        "schema_version": "2.0",
        "head_sha": HEAD_A,
        "policy_digest": "a" * 64,
        "input_sha256": result.content_digest(),
        "inventory_sha256": digest([c.to_dict() for c in comments]),
        "status": "incomplete",
        "provider": "test",
        "model": "model",
        "models": [],
        "candidates": rows,
        "calls": 1,
        "input_bytes": 100,
        "output_bytes": 32,
        "output_reserved": 32,
        "elapsed_ms": 5,
        "verification_called": False,
        "primary_complete": primary,
        "evidence_fetch_calls": 0,
        "evidence_fetch_bytes": 0,
        "unprocessed_reasons": {},
    }
    return replace(result, decision_pass=receipt)


def _labels(comments):
    return FindingTargets(FindingTarget.for_comment(c) for c in comments).identifiers()


class ExceptionEscalationTests(unittest.TestCase):
    def test_one_section_in_real_github_body_preserves_original_ids_and_replay(self):
        a, b, optional = (
            _finding("tests/a.py"),
            _finding("tests/b.py"),
            _finding("docs/opt.md", False),
        )
        result = _fixture(
            [a, b, optional],
            ["confirmed_defect", "no_new_evidence", "optional_abstention"],
        )
        envelopes, _ = _review_result_to_unresolved_payload(
            result,
            diff_sha256="d" * 64,
            publication_scope=(1, 2, HEAD_A, "operation"),
            exception_binding={"head_sha": HEAD_A, "eligible": True},
        )
        env = envelopes[0]
        self.assertEqual(env["review_summary"], result.summary)
        first = github_review_body(env, env["review_body"])
        self.assertEqual(first, github_review_body(dict(env), env["review_body"]))
        self.assertEqual(first.count("### Maintainer action needed"), 1)
        self.assertIn("A defect was confirmed", first)
        self.assertIn("bounded lookup found no materially new evidence", first)
        self.assertIn("Optional, not verified", first)
        self.assertNotIn(CMD, first)
        for label in _labels(result.comments).values():
            self.assertIn(label, first)
        self.assertIn(a.body, first)
        self.assertEqual(len(env["findings"]), 3)

    def test_verified_current_head_contradiction_is_audit_only_but_not_if_carried(self):
        from tests.core.test_decision_disproven_witness import CLAIM, HEAD, examine

        result = examine()
        labels = _labels(result.comments)
        section = render_review_overview(
            result,
            [],
            [],
            advisory=False,
            head_sha=HEAD,
            verdict_mode="enforce",
            finding_ids=labels,
        )
        self.assertIn("Not blocking (verified contradiction)", section)
        self.assertNotIn("required fix", section)
        self.assertNotIn("Maintainer action needed", section)
        self.assertEqual(result.comments, (CLAIM,))
        prior = PriorFinding(
            finding_lifecycle_for_comment(CLAIM).fingerprint,
            CLAIM.path,
            CLAIM.line,
            CLAIM.side,
            CLAIM.body,
            blocking=True,
            effective_blocking=True,
        )
        carried = render_review_overview(
            result,
            [prior],
            [],
            advisory=False,
            head_sha=HEAD,
            verdict_mode="enforce",
            finding_ids=labels,
        )
        self.assertNotIn("Not blocking (verified contradiction)", carried)
        self.assertIn("prior finding still has no verified resolution", carried)
        self.assertEqual(carried.count("### Maintainer action needed"), 1)

    def test_shadow_is_byte_identical_to_absent_mode(self):
        result = _fixture([_finding("tests/a")], ["budget_exhausted"])
        legacy = render_review_overview(result, [], [], advisory=False)
        shadow = render_review_overview(
            result,
            [],
            [],
            advisory=False,
            head_sha=HEAD_A,
            verdict_mode="shadow",
            finding_ids=_labels(result.comments),
        )
        self.assertEqual(legacy, shadow)
        self.assertNotIn("Maintainer action needed", shadow)

    def test_stale_head_unclassified_and_carry_forward_do_not_receive_optional_clearance(
        self,
    ):
        optional, unknown = _finding("docs/opt.md", False), _finding("tests/u", None)
        result = _fixture(
            [optional, unknown], ["optional_abstention", "unverified_claim_scope"]
        )
        carried = PriorFinding(
            "1" * 64,
            "tests/carried",
            9,
            "RIGHT",
            "Existing finding.",
            effective_blocking=True,
        )
        kw = dict(
            advisory=False,
            verdict_mode="enforce",
            finding_ids=_labels([optional, unknown, carried.comment]),
        )
        covered = render_review_overview(result, [carried], [], head_sha=HEAD_A, **kw)
        self.assertIn("full scope of the claim was not verified", covered)
        self.assertIn("prior finding still has no verified resolution", covered)
        self.assertNotIn("Unverified primary coverage", covered)
        self.assertNotIn(CMD, covered)
        stale = render_review_overview(result, [carried], [], head_sha="f" * 40, **kw)
        self.assertNotIn("Optional, not verified", stale)
        self.assertIn("Unverified primary coverage", stale)
        self.assertNotIn(CMD, stale)

    def test_uncovered_file_name_is_escaped_not_a_command(self):
        result = _fixture([], [], primary=False)
        result_text = render_review_overview(
            result,
            [],
            [{"path": "tests/@foo`\n## x", "disposition": "partial_text"}],
            advisory=False,
            head_sha=HEAD_A,
            verdict_mode="enforce",
        )
        self.assertIn("Unreviewed changes", result_text)
        self.assertNotIn("@foo", result_text)
        self.assertNotIn("\n## x", result_text)
        self.assertNotIn(CMD, result_text)

    def test_terminal_primary_hold_posts_one_existing_checkpoint_and_same_head_does_not_repeat(
        self,
    ):
        from tests.github.test_v6_partial_batch_progress import (
            PartialBatchProgressTests,
        )

        fixture = PartialBatchProgressTests()
        fixture.setUp()
        fixture.invalid = True
        cfg = replace(
            fixture.config,
            fresh_analysis_context_loader=lambda: replace(
                fixture.context(fixture.pr.head_sha), exception_eligible=True
            ),
        )
        outcome = fixture.run_pilot(cfg)
        self.assertEqual(outcome.status, "hold", outcome.diagnostic)

        def escalations():
            return [
                x["body"]
                for x in fixture.pr.comments
                if "### Maintainer action needed" in x.get("body", "")
            ]

        first = escalations()
        self.assertEqual(len(first), 1)
        self.assertIn("batch-1", first[0])
        self.assertIn("could not be validated", first[0])
        self.assertIn(CMD, first[0])
        self.assertEqual(
            sum(x.get("body", "").count(CMD) for x in fixture.pr.comments), 1
        )
        self.assertFalse(fixture.pr.reviews)
        calls = len(fixture.prompts)
        again = fixture.run_pilot(
            replace(cfg, run_id=103, operation_id="same-head-receipt")
        )
        self.assertEqual((again.status, again.model_calls_started), ("hold", 0))
        self.assertEqual(escalations(), first)
        self.assertEqual(len(fixture.prompts), calls)

    def test_only_exact_verified_primary_remainder_may_suggest_the_command(self):
        pol, cfg, inv, batches, _, _, _ = _build_three_batch_fixture()
        plan, plan_sha, _ = _make_batch_plan(
            operation_id="op",
            head_sha=HEAD_A,
            inv_sha=inv,
            policy_digest=pol,
            config_digest=cfg,
            batches=batches,
        )
        outputs = tuple(
            BatchOutputRecord(
                f"out:{i}",
                "op",
                b.batch_id,
                plan_sha,
                b.primary_hunk_ids,
                (),
                "read",
                "test",
            )
            for i, b in enumerate(batches)
        )
        kw = dict(
            pr_head_sha=HEAD_A,
            policy_digest=pol,
            configuration_digest=cfg,
            inventory_sha256=inv,
            plan_sha256=plan_sha,
            batch_plans=(plan,),
            batch_outputs=outputs[:1],
        )
        valid = verified_remaining_primary_batches(**kw)
        self.assertEqual(valid, ("batch-001", "batch-002"))

        def caption(eligible):
            return render_coverage_escalation(
                scope=("batch-001",),
                diagnostic="deadline_exceeded",
                eligible_remaining=eligible,
            )

        self.assertEqual(caption(valid).count(CMD), 1)
        for change in (
            {"pr_head_sha": "e" * 40},
            {"policy_digest": "f" * 64},
            {"configuration_digest": "f" * 64},
            {"inventory_sha256": "f" * 64},
            {"plan_sha256": "f" * 64},
            {"plan_sha256": None},
            {"batch_outputs": ()},
            {"batch_outputs": outputs},
            {"batch_plans": ()},
            {
                "completion_receipts": (
                    CompletionReceiptRecord(
                        record_id="receipt",
                        operation_id="op",
                        payload_sha256="1" * 64,
                        writer_epoch=1,
                        github_effect_id=1,
                        completed_at="2026-12-07T08:00:00Z",
                    ),
                )
            },
        ):
            with self.subTest(change=change):
                remaining = verified_remaining_primary_batches(**(kw | change))
                self.assertFalse(remaining)
                self.assertNotIn(CMD, caption(remaining))
        # Partitioned outputs can be primary-complete even before their decision settles.
        decision_only = tuple(
            replace(o, review_status="partial", summary="__partitioned__:stub")
            for o in outputs
        )
        self.assertFalse(
            verified_remaining_primary_batches(
                **(kw | {"batch_outputs": decision_only})
            )
        )
        self.assertNotIn(CMD, caption(("unrelated-batch",)))


if __name__ == "__main__":
    unittest.main()
