"""Legacy Decision holds carry bounded diagnostics, never approval authority."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import test_review_decision_engine as decision_engine
import test_v6_decision_evidence_and_deferred_pass as deferred_fixture
from jsonschema import Draft202012Validator
from review_sensei_github.v6_fresh_analysis import (
    _merge_batch_results,
    _merge_decision_passes,
    scope_v6_batch_result_to_paths,
)
from review_sensei_github.v6_legacy_settlement import project_legacy_settlement
from review_sensei_github.v6_post_delivery import _apply_maintainer_clearances
from test_review_decision_engine import (
    DecisionFixture,
    ReviewFixture,
    configuration,
)

from review_sensei.active_finding_window import extract_decision_proposals
from review_sensei.decision_provider import canonical
from review_sensei.errors import ReviewInputError, ReviewResultSizeError
from review_sensei.models import ReviewLimits, ReviewResult
from review_sensei.outcomes import ResourceBudgetTracker
from review_sensei.review_decision_receipt import (
    canonical_decision_receipt,
    strip_legacy_completeness,
    with_legacy_completeness,
)

HEAD = "b" * 40


class LegacyDecisionCompletenessTests(unittest.TestCase):
    def _run(self, *, decision=None, review=None, settings=None, head=HEAD):
        fixture = decision_engine.ReviewDecisionEngineTests()
        return (
            fixture.service(
                review or ReviewFixture(),
                decision or DecisionFixture(),
                settings=settings,
            )
            .run(
                fixture.request(
                    repository="org/repo",
                    pull_request_number=1,
                    base_sha="a" * 40,
                    head_sha=head,
                )
            )
            .result
        )

    def test_disposition_preserves_receipt_bytes_for_each_legacy_schema(self):
        from review_sensei.human_assessment import finding_instance_fingerprint

        cases = (
            (
                DecisionFixture(answers={"next": "human_review"}),
                "1.0",
                "human_review_required",
            ),
            (DecisionFixture(failure="transport"), "1.1", "unassessed_candidate"),
        )
        for decision, old_schema, reason in cases:
            result = self._run(decision=decision)
            receipt = result.decision_pass
            self.assertEqual(receipt["schema_version"], "1.2")
            self.assertEqual(receipt["head_sha"], HEAD)
            self.assertIs(receipt["primary_complete"], True)
            self.assertEqual(receipt["partial_reasons"], [reason])
            older = strip_legacy_completeness(receipt)
            self.assertEqual(older["schema_version"], old_schema)
            target = finding_instance_fingerprint(result.comments[0])
            for saved in (receipt, older):
                with self.subTest(schema=saved["schema_version"], reason=reason):
                    original = ReviewResult.from_dict(
                        {**result.to_dict(), "decision_pass": saved}
                    )
                    self.assertEqual(original.review_status, "partial")
                    self.assertTrue(original.comments[0].blocks_approval)
                    before = canonical(original.decision_pass)
                    settled = _apply_maintainer_clearances(
                        original,
                        original.to_dict()["comments"],
                        disposed_fps=frozenset((target,)),
                        cleared_human_fps=frozenset(),
                    )
                    self.assertFalse(settled.comments[0].blocks_approval)
                    self.assertEqual(settled.review_status, "partial")
                    reloaded = ReviewResult.from_dict(settled.to_dict())
                    self.assertEqual(reloaded.review_status, "partial")
                    self.assertEqual(canonical(reloaded.decision_pass), before)
                    self.assertEqual(canonical(original.decision_pass), before)

    def test_missing_invalid_or_budget_stopped_calls_are_not_human_only(self):
        for name, decision, settings, expected_reason in (
            ("invalid", DecisionFixture(failure="malformed"), None, "unclassified"),
            ("missing", DecisionFixture(failure="incomplete"), None, "unclassified"),
            (
                "budget",
                DecisionFixture(),
                configuration(max_input_bytes=128),
                "packet_too_large",
            ),
        ):
            with self.subTest(name=name):
                receipt = self._run(decision=decision, settings=settings).decision_pass
                self.assertEqual(receipt["partial_reasons"], ["unassessed_candidate"])
                self.assertEqual(receipt["unprocessed_reasons"], {expected_reason: 1})

    def test_verification_transport_abort_not_an_explicit_human_decision(self):
        result = self._run(
            review=ReviewFixture(verification="transport_failure"),
            decision=DecisionFixture(answers={"next": "verify_further"}),
        )
        self.assertEqual(result.review_status, "partial")
        self.assertEqual(
            result.decision_pass["partial_reasons"], ["verification_unavailable"]
        )

    def test_conflicting_head_or_unknown_provenance_never_combines_into_proof(self):
        first = self._run(decision=DecisionFixture(answers={"next": "human_review"}))
        second = self._run(head="c" * 40)
        for candidate in (
            second,
            ReviewResult.from_dict(
                {
                    **second.to_dict(),
                    "decision_pass": strip_legacy_completeness(second.decision_pass),
                }
            ),
        ):
            with self.subTest(receipt=candidate.decision_pass["schema_version"]):
                merged = _merge_decision_passes(
                    (first, candidate),
                    kept_candidates=first.decision_pass["candidates"],
                    merged_comments=first.comments,
                    merged_summary="Reviewed.",
                )
                self.assertNotIn("primary_complete", merged)
                self.assertNotIn("head_sha", merged)
                self.assertEqual(merged["status"], "incomplete")

    def test_strip_restores_original_diagnostic_receipt_shape(self):
        for decision, expected in (
            (DecisionFixture(), "1.0"),
            (DecisionFixture(failure="transport"), "1.1"),
        ):
            with self.subTest(expected=expected):
                receipt = self._run(decision=decision).decision_pass
                legacy = strip_legacy_completeness(receipt)
                self.assertEqual(legacy["schema_version"], expected)
                self.assertEqual(
                    with_legacy_completeness(
                        legacy,
                        head_sha=HEAD,
                        primary_complete=True,
                        claims=receipt["candidate_claims"],
                    ),
                    receipt,
                )
                self.assertEqual(canonical_decision_receipt(legacy), legacy)

    def test_scope_and_merge_distinguish_deterministic_pruning_from_drift(self):
        fixture = decision_engine.ReviewDecisionEngineTests()
        origin = (
            fixture.service(ReviewFixture(), DecisionFixture())
            .run(
                fixture.request(
                    "src/a.py", "src/b.py", base_sha="a" * 40, head_sha=HEAD
                )
            )
            .result
        )
        scoped = scope_v6_batch_result_to_paths(origin, ("src/a.py",))
        self.assertEqual(len(scoped.comments), 1)
        self.assertFalse(scoped.decision_pass["candidate_inventory_changed"])
        self.assertEqual(scoped.decision_pass["partial_reasons"], [])
        self.assertEqual(
            canonical_decision_receipt(scoped.decision_pass), scoped.decision_pass
        )
        kept = tuple(origin.decision_pass["candidates"])
        merged = _merge_decision_passes(
            (scoped, origin),
            kept_candidates=kept,
            merged_comments=origin.comments,
            merged_summary="Reviewed.",
            all_candidates=kept,
        )
        self.assertFalse(merged["candidate_inventory_changed"])
        self.assertEqual(merged["partial_reasons"], [])
        self.assertEqual(canonical_decision_receipt(merged), merged)

        # Unaccounted loss of surviving candidates STILL fails closed.
        drifted = _merge_decision_passes(
            (scoped, origin),
            kept_candidates=kept[:1],
            merged_comments=origin.comments,
            merged_summary="Reviewed.",
            all_candidates=kept,
        )
        self.assertTrue(drifted["candidate_inventory_changed"])
        self.assertEqual(drifted["partial_reasons"], ["candidate_inventory_changed"])
        self.assertEqual(canonical_decision_receipt(drifted), drifted)

    def test_nonleading_candidate_rebinds_through_scope_and_real_merge(self):
        fixture = decision_engine.ReviewDecisionEngineTests()
        origin = (
            fixture.service(ReviewFixture(), DecisionFixture())
            .run(fixture.request("src/a.py", "src/b.py", head_sha=HEAD))
            .result
        )
        first, second = extract_decision_proposals(origin)
        scoped = scope_v6_batch_result_to_paths(origin, ("src/b.py",))
        rebound = replace(second, candidate_id="c0000")
        self.assertEqual(extract_decision_proposals(scoped), (rebound,))
        self.assertEqual(
            scoped.decision_origin_provenance["candidates"],
            {"c0000": origin.decision_origin_provenance["candidates"]["c0001"]},
        )

        def merge(other):
            return _merge_batch_results(
                (scoped, other),
                provider_name=origin.provider,
                model_name=origin.model,
                has_unsupported=False,
            )

        # The second batch repeats b.py. Exact claims allow one copy to
        # survive, with b.py first and the original a.py rebound to c0001.
        merged = merge(origin)
        self.assertEqual(
            extract_decision_proposals(merged),
            (rebound, replace(first, candidate_id="c0001")),
        )
        self.assertEqual(
            merged.decision_pass["candidate_claims"],
            origin.decision_pass["candidate_claims"][::-1],
        )
        self.assertFalse(merged.decision_pass["candidate_inventory_changed"])

        # A historical receipt cannot prove exact identity. Never infer
        # duplicate equivalence from count alone or emit an empty claim list.
        unbound = dict(origin.decision_pass)
        unbound.pop("candidate_claims")
        unbound_origin = replace(origin, decision_pass=unbound)
        unbound_scoped = scope_v6_batch_result_to_paths(unbound_origin, ("src/b.py",))
        self.assertNotIn("candidate_claims", unbound_scoped.decision_pass)
        uncertain = merge(unbound_origin)
        self.assertTrue(uncertain.decision_pass["candidate_inventory_changed"])
        self.assertNotIn("candidate_claims", uncertain.decision_pass)
        mixed = merge(replace(origin, decision_pass=strip_legacy_completeness(unbound)))
        self.assertNotIn("candidate_inventory_changed", mixed.decision_pass)

    def test_missing_primary_or_unknown_partial_is_preserved(self):
        receipt = strip_legacy_completeness(self._run().decision_pass)
        held = {**receipt, "status": "incomplete"}
        for primary, expected in (
            (False, ["primary_analysis_not_proven"]),
            (True, ["unclassified_partial"]),
        ):
            with self.subTest(primary=primary):
                bound = with_legacy_completeness(
                    held, head_sha=HEAD, primary_complete=primary
                )
                self.assertEqual(bound["partial_reasons"], expected)
                self.assertEqual(bound["status"], "incomplete")
                invalid = {**bound, "partial_reasons": ["human_review_required"]}
                with self.assertRaisesRegex(ReviewInputError, "provenance is invalid"):
                    canonical_decision_receipt(invalid)

    def test_exact_published_schema_guards_legacy_and_diagnostic_receipts(self):
        schema = json.loads(
            (
                Path(__file__).parents[2]
                / "src/review_sensei/schemas/review-result.schema.json"
            ).read_text()
        )
        validator = Draft202012Validator(schema["properties"]["decision_pass"])
        for decision, version in (
            (DecisionFixture(), "1.0"),
            (DecisionFixture(failure="transport"), "1.1"),
        ):
            with self.subTest(version=version):
                diagnostic = self._run(decision=decision).decision_pass
                legacy = strip_legacy_completeness(diagnostic)
                self.assertTrue(validator.is_valid(legacy))
                self.assertTrue(validator.is_valid(diagnostic))
                unknown = {**diagnostic, "reason_codes": diagnostic["partial_reasons"]}
                self.assertFalse(validator.is_valid(unknown))
                with self.assertRaisesRegex(
                    ReviewInputError, "receipt identity is invalid"
                ):
                    canonical_decision_receipt(unknown)
                self.assertFalse(
                    validator.is_valid({**legacy, "schema_version": "1.3"})
                )
                for key in ("head_sha", "primary_complete"):
                    self.assertFalse(
                        validator.is_valid({**legacy, key: diagnostic[key]})
                    )
                absent_reasons = {
                    k: v for k, v in diagnostic.items() if k != "unprocessed_reasons"
                }
                self.assertFalse(validator.is_valid(absent_reasons))

    def _deferred_diagnostic_case(self, *, next_choice="continue"):
        settings = deferred_fixture._decision_settings()
        adapter = deferred_fixture._RecordingClefAdapter(
            settings, next_choice=next_choice
        )
        primary = deferred_fixture._DummyReviewProvider()
        service = decision_engine.ReviewService(
            primary,
            decision_configuration=settings,
            decision_provider=adapter,
        )
        context, plan_sha = deferred_fixture._build_two_batch_split_context(
            service=service
        )
        finding = decision_engine.ReviewComment(
            path=context.planned_batches[0].paths[0],
            line=None,
            side="FILE",
            body="Original deferred finding.",
            blocking=True,
        )
        candidates = (finding,)
        original = ReviewResult(
            "Primary review finished.",
            candidates,
            "cloud-ollama",
            review_status="partial",
            decision_pass=with_legacy_completeness(
                deferred_fixture._make_sample_dp(
                    candidates,
                    calls=1,
                    input_bytes=12_000,
                    output_bytes=64,
                    output_reserved=512,
                    unprocessed_indices=(0,),
                    unprocessed_reason="analysis_incomplete",
                ),
                head_sha=context.head_sha,
                primary_complete=True,
            ),
            decision_origin_provenance=deferred_fixture._make_origin_provenance(
                candidates,
                deadline_ms=1_030_000,
                unprocessed_reasons={0: (False, "analysis_incomplete")},
            ),
        )
        first = ReviewResult(
            "No earlier findings.", (), "cloud-ollama", review_status="complete"
        )

        def run(source, moment=1_005.0, *, existing_parts=(), retained_parts=None):
            parts = [] if retained_parts is None else retained_parts

            def persist(part):
                parts.append(part)
                return len(parts)

            return deferred_fixture.run_deferred_decision_pass(
                context=context,
                plan_sha256=plan_sha,
                operation_id=f"diagnostic-{moment}",
                batch_results=(first, source),
                outputs_by_id=None,
                remaining_review_calls=8,
                verify_deadline_ms=1_900_000,
                now_fn=lambda: moment,
                existing_parts=existing_parts,
                persist_part=persist,
            )

        return run, original, adapter

    def test_deferred_pass_preserves_provenance_and_reports_expiry(self):
        run, original, _ = self._deferred_diagnostic_case()
        initial = canonical(original.decision_pass)
        self.assertEqual(
            original.decision_pass["partial_reasons"], ["unassessed_candidate"]
        )
        for moment, expected_calls in ((1_042.0, 0), (1_005.0, 1)):
            with self.subTest(moment=moment):
                outcome = run(original, moment)
                self.assertEqual(canonical(original.decision_pass), initial)
                self.assertEqual(outcome.new_calls, expected_calls)
                updated = outcome.batch_results[1].decision_pass
                self.assertEqual(updated["schema_version"], "1.2")
                self.assertEqual(
                    updated["head_sha"], original.decision_pass["head_sha"]
                )
                self.assertIs(updated["primary_complete"], True)
                if expected_calls:
                    self.assertEqual(updated["partial_reasons"], [])
                else:
                    self.assertEqual(
                        updated["partial_reasons"], ["unassessed_candidate"]
                    )
                    self.assertEqual(
                        updated["unprocessed_reasons"], {"deadline_exceeded": 1}
                    )

    def test_optional_deferred_diagnostic_capacity_preserves_assessment_and_replay(
        self,
    ):
        for next_choice, status in (
            ("continue", "complete"),
            ("human_review", "partial"),
        ):
            with (
                self.subTest(next_choice=next_choice),
                patch.object(ResourceBudgetTracker, "elapsed_ms", return_value=0),
            ):
                run, original, adapter = self._deferred_diagnostic_case(
                    next_choice=next_choice
                )
                original = replace(original, summary="Primary reviewed the café.")
                original_wire = canonical(original.to_dict())
                normal = run(original).batch_results[-1]
                self.assertEqual(normal.decision_pass["schema_version"], "1.2")
                self.assertEqual(normal.review_status, status)
                legacy = replace(
                    normal,
                    decision_pass=strip_legacy_completeness(normal.decision_pass),
                )
                cap = len(canonical(legacy.to_dict()).encode("utf-8"))
                self.assertLess(len(original_wire.encode("utf-8")), cap)
                self.assertGreater(
                    len(canonical(normal.to_dict()).encode("utf-8")), cap
                )
                limited = replace(original, limits=ReviewLimits(max_result_bytes=cap))
                retained = []
                capped = run(limited, retained_parts=retained)
                self.assertEqual(capped.new_calls, 1)
                self.assertEqual(capped.total_calls, 1)
                self.assertEqual(capped.batch_results[-1].to_dict(), legacy.to_dict())
                self.assertEqual(canonical(limited.to_dict()), original_wire)
                [charge] = [
                    p.part_payload["actual_charge"]
                    for p in retained
                    if p.part_payload.get("kind") == "outcome"
                ]
                self.assertEqual(charge["calls"], 1)
                cold = run(limited, existing_parts=retained)
                self.assertEqual((cold.new_calls, cold.replayed_calls), (0, 1))
                self.assertEqual(len(adapter.requests), 2)
                self.assertEqual(cold.batch_results[-1].to_dict(), legacy.to_dict())

                with self.assertRaises(ReviewResultSizeError):
                    run(
                        replace(original, limits=ReviewLimits(max_result_bytes=cap - 1))
                    )

    def test_invalid_deferred_receipt_is_not_stripped_as_capacity_error(self):
        for invalid_fields, expected in (
            ({"primary_complete": 1}, "completeness provenance is invalid"),
            ({"calls": -1}, "decision receipt accounting is invalid"),
        ):
            run, original, _ = self._deferred_diagnostic_case()

            def invalid(receipt, **kwargs):
                return {**with_legacy_completeness(receipt, **kwargs), **invalid_fields}

            with (
                self.subTest(fields=invalid_fields),
                patch(
                    "review_sensei_github.v6_deferred_decision.with_legacy_completeness",
                    side_effect=invalid,
                ),
                self.assertRaisesRegex(ReviewInputError, expected),
            ):
                run(original)

    def test_mixed_schema_and_size_fallback_keep_exact_legacy_hold(self):
        fixture = decision_engine.ReviewDecisionEngineTests()

        def review(path, decision):
            return (
                fixture.service(ReviewFixture(), decision)
                .run(fixture.request(path, head_sha=HEAD))
                .result
            )

        def merge(*batches, limits=ReviewLimits()):
            return _merge_batch_results(
                batches,
                provider_name="ollama",
                model_name="test",
                has_unsupported=False,
                limits=limits,
            )

        first = review("src/a.py", DecisionFixture(answers={"next": "human_review"}))
        for decision, schema, reasons in (
            (DecisionFixture(), "1.0", None),
            (DecisionFixture(failure="transport"), "1.1", {"unclassified": 1}),
        ):
            with self.subTest(downgrade=schema):
                second = review("src/b.py", decision)
                self.assertEqual(second.decision_pass["head_sha"], HEAD)
                self.assertEqual(
                    second.decision_pass["policy_digest"],
                    first.decision_pass["policy_digest"],
                )
                normal = merge(first, second)
                self.assertEqual(normal.decision_pass["schema_version"], "1.2")
                self.assertEqual(normal.review_status, "partial")
                legacy = replace(
                    normal,
                    decision_pass=strip_legacy_completeness(normal.decision_pass),
                )
                self.assertEqual(legacy.decision_pass["schema_version"], schema)
                self.assertEqual(
                    legacy.decision_pass.get("unprocessed_reasons"), reasons
                )
                self.assertNotIn("partial_reasons", legacy.decision_pass)
                self.assertNotIn("primary_complete", legacy.decision_pass)
                mixed = merge(
                    first,
                    replace(
                        second,
                        decision_pass=strip_legacy_completeness(second.decision_pass),
                    ),
                )
                self.assertEqual(mixed.to_dict(), legacy.to_dict())
                cap = len(canonical(legacy.to_dict()).encode("utf-8"))
                self.assertEqual(
                    merge(
                        first, second, limits=ReviewLimits(max_result_bytes=cap)
                    ).to_dict(),
                    legacy.to_dict(),
                )
                with self.assertRaises(ReviewResultSizeError):
                    merge(first, second, limits=ReviewLimits(max_result_bytes=cap - 1))

    def test_diagnostic_overall_result_capacity_falls_back_to_exact_receipt(self):
        fixture = decision_engine.ReviewDecisionEngineTests()
        no_summary_appendix = "Reviewed synthetic changes."
        with patch.object(ResourceBudgetTracker, "elapsed_ms", return_value=0):
            baseline = self._run()
            legacy = strip_legacy_completeness(baseline.decision_pass)
            exact_size = len(
                json.dumps(
                    replace(
                        baseline,
                        summary=no_summary_appendix,
                        decision_pass=legacy,
                    ).to_dict(),
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
            )
            limited = (
                fixture.service(ReviewFixture(), DecisionFixture())
                .run(
                    fixture.request(
                        repository="org/repo",
                        pull_request_number=1,
                        base_sha="a" * 40,
                        head_sha=HEAD,
                        limits=decision_engine.ReviewLimits(
                            max_result_bytes=exact_size
                        ),
                    )
                )
                .result
            )
            self.assertEqual(limited.review_status, "complete")
            self.assertEqual(limited.decision_pass["schema_version"], "1.0")
            self.assertEqual(limited.comments, baseline.comments)

    def test_optional_claims_do_not_evict_result_diagnostics_or_settle_a_hold(self):
        fixture = decision_engine.ReviewDecisionEngineTests()

        def run(**kwargs):
            return fixture.service(
                ReviewFixture(), DecisionFixture(answers={"next": "human_review"})
            ).review(
                fixture.request(
                    repository="org/repo",
                    pull_request_number=1,
                    base_sha="a" * 40,
                    head_sha=HEAD,
                    **kwargs,
                ),
                monotonic=lambda: 0.0,
            )

        full = run()
        diagnostic = dict(full.decision_pass)
        claims = diagnostic.pop("candidate_claims")
        exact = replace(
            full, summary="Reviewed synthetic changes.", decision_pass=diagnostic
        )
        size = len(canonical(exact.to_dict()).encode("utf-8"))
        limited = run(limits=decision_engine.ReviewLimits(max_result_bytes=size))
        self.assertEqual(limited.decision_pass, diagnostic)
        self.assertEqual(diagnostic["partial_reasons"], ["human_review_required"])
        self.assertEqual(limited.comments, full.comments)
        self.assertEqual(limited.review_status, "partial")
        self.assertIs(
            project_legacy_settlement(
                limited,
                authenticated=True,
                head_sha=HEAD,
                accepted_instances=frozenset(claims),
                has_carried_obligation=False,
            ),
            limited,
        )

    def test_receipt_capacity_uses_exact_utf8_bytes_not_characters(self):
        original = dict(
            strip_legacy_completeness(self._run().decision_pass), model="model-v1™"
        )
        bound = with_legacy_completeness(original, head_sha=HEAD, primary_complete=True)
        self.assertEqual(bound["schema_version"], "1.2")
        size = len(canonical(bound).encode("utf-8"))
        for limit, expected in ((size - 1, original), (size, bound)):
            with self.subTest(limit=limit):
                actual = with_legacy_completeness(
                    original, head_sha=HEAD, primary_complete=True, byte_limit=limit
                )
                self.assertEqual(canonical_decision_receipt(actual), expected)

    def test_candidate_shape_is_checked_before_recomputing_partial_reasons(self):
        receipt = self._run().decision_pass
        malformed = {**receipt["candidates"][0], "status": 42}
        with self.assertRaisesRegex(ReviewInputError, "candidate is invalid"):
            canonical_decision_receipt({**receipt, "candidates": [malformed]})

    def test_diagnostics_cannot_evict_near_limit_receipt_or_guess_head(self):
        original = strip_legacy_completeness(self._run().decision_pass)
        self.assertEqual(
            with_legacy_completeness(
                original, head_sha=HEAD, primary_complete=True, byte_limit=1
            ),
            original,
        )
        self.assertEqual(
            with_legacy_completeness(
                original, head_sha="no-source-head", primary_complete=True
            ),
            original,
        )
