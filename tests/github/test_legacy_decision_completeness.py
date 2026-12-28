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

    def _build_legacy_unprocessed_result(
        self,
        comments: tuple[decision_engine.ReviewComment, ...],
        *,
        reasons_by_idx: dict[int, str],
        head_sha: str = HEAD,
        primary_complete: bool = True,
        with_origin_provenance: bool = True,
    ) -> ReviewResult:
        from collections import Counter

        from review_sensei.human_assessment import finding_instance_fingerprint

        unproc_indices = tuple(sorted(reasons_by_idx))
        raw_dp = deferred_fixture._make_sample_dp(
            comments,
            calls=1,
            input_bytes=12_000,
            output_bytes=128,
            output_reserved=512,
            unprocessed_indices=unproc_indices,
        )
        raw_dp["unprocessed_reasons"] = dict(Counter(reasons_by_idx.values()))
        raw_dp["schema_version"] = "1.1"
        dp = with_legacy_completeness(
            raw_dp,
            head_sha=head_sha,
            primary_complete=primary_complete,
            claims=tuple(finding_instance_fingerprint(c) for c in comments),
        )
        origin_prov = (
            deferred_fixture._make_origin_provenance(
                comments,
                deadline_ms=1_030_000,
                unprocessed_reasons={
                    idx: (False, reason) for idx, reason in reasons_by_idx.items()
                },
            )
            if with_origin_provenance
            else None
        )
        return ReviewResult(
            "Primary review finished.",
            comments,
            "cloud-ollama",
            model="test-model",
            review_status="partial",
            decision_pass=dp,
            decision_origin_provenance=origin_prov,
        )

    def test_scope_reconstructs_multi_reason_unprocessed_counts_from_origin_provenance(
        self,
    ):
        from review_sensei.human_assessment import finding_instance_fingerprint

        comments = (
            decision_engine.ReviewComment(
                path="src/a.py", line=1, side="RIGHT", body="Assessed A", blocking=True
            ),
            decision_engine.ReviewComment(
                path="src/a.py", line=2, side="RIGHT", body="Budget A1", blocking=True
            ),
            decision_engine.ReviewComment(
                path="src/a.py", line=3, side="RIGHT", body="Budget A2", blocking=True
            ),
            decision_engine.ReviewComment(
                path="src/a.py", line=4, side="RIGHT", body="Timeout A3", blocking=True
            ),
            decision_engine.ReviewComment(
                path="src/b.py",
                line=1,
                side="RIGHT",
                body="Out of batch",
                blocking=True,
            ),
        )
        result = self._build_legacy_unprocessed_result(
            comments,
            reasons_by_idx={
                1: "budget_exhausted",
                2: "budget_exhausted",
                3: "transport_timeout",
                4: "deadline_exceeded",
            },
        )
        scoped = scope_v6_batch_result_to_paths(result, ("src/a.py",), batch_id="b0")
        self.assertEqual(scoped.decision_pass["schema_version"], "1.2")
        self.assertIs(scoped.decision_pass["primary_complete"], True)
        self.assertEqual(
            scoped.decision_pass["unprocessed_reasons"],
            {"budget_exhausted": 2, "transport_timeout": 1},
        )
        self.assertEqual(
            scoped.decision_pass["candidate_claims"],
            [finding_instance_fingerprint(c) for c in comments[:4]],
        )
        self.assertEqual(
            canonical_decision_receipt(scoped.decision_pass), scoped.decision_pass
        )
        self.assertEqual(
            scoped.decision_origin_provenance["candidates"]["c0001"]["reason"],
            "budget_exhausted",
        )
        self.assertEqual(
            scoped.decision_origin_provenance["candidates"]["c0003"]["reason"],
            "transport_timeout",
        )

        # Missing or invalid provenance fails closed to schema 1.0 without fabricating reasons.
        bad_provenances: list[tuple[str, dict[str, object] | None]] = [
            ("none", None),
            (
                "wrong_schema",
                {**result.decision_origin_provenance, "schema_version": "2.0"},
            ),
            (
                "missing_kept_candidate",
                {
                    **result.decision_origin_provenance,
                    "candidates": {
                        k: v
                        for k, v in result.decision_origin_provenance[
                            "candidates"
                        ].items()
                        if k != "c0001"
                    },
                },
            ),
            (
                "invalid_reason_string",
                {
                    **result.decision_origin_provenance,
                    "candidates": {
                        **result.decision_origin_provenance["candidates"],
                        "c0001": {"dispatched": False, "reason": "not_a_reason"},
                    },
                },
            ),
            (
                "inconsistent_reason_count_vs_receipt",
                {
                    **result.decision_origin_provenance,
                    "candidates": {
                        **result.decision_origin_provenance["candidates"],
                        "c0001": {"dispatched": False, "reason": "transport_timeout"},
                        "c0002": {"dispatched": False, "reason": "transport_timeout"},
                    },
                },
            ),
        ]
        for label, bad_prov in bad_provenances:
            with self.subTest(label=label):
                downgraded = scope_v6_batch_result_to_paths(
                    replace(result, decision_origin_provenance=bad_prov),
                    ("src/a.py",),
                    batch_id="b0",
                )
                self.assertEqual(downgraded.decision_pass["schema_version"], "1.0")
                self.assertNotIn("unprocessed_reasons", downgraded.decision_pass)
                self.assertNotIn("primary_complete", downgraded.decision_pass)
                self.assertEqual(
                    canonical_decision_receipt(downgraded.decision_pass),
                    downgraded.decision_pass,
                )

    def test_scope_rebinds_distinct_unprocessed_reasons_when_non_trailing_dropped(self):
        # RS-D3F62B: Dropping leading and middle unprocessed candidates shifts
        # retained candidate IDs; verify exact reasons under the new IDs,
        # aggregate histogram, candidate_claims, and primary_complete.
        from review_sensei.human_assessment import finding_instance_fingerprint

        comments = (
            decision_engine.ReviewComment(
                path="src/b.py",
                line=1,
                side="RIGHT",
                body="Dropped leading B0",
                blocking=True,
            ),
            decision_engine.ReviewComment(
                path="src/a.py",
                line=2,
                side="RIGHT",
                body="Kept A1 (budget)",
                blocking=True,
            ),
            decision_engine.ReviewComment(
                path="src/b.py",
                line=3,
                side="RIGHT",
                body="Dropped middle B2",
                blocking=True,
            ),
            decision_engine.ReviewComment(
                path="src/a.py",
                line=4,
                side="RIGHT",
                body="Kept A3 (timeout)",
                blocking=True,
            ),
        )
        result = self._build_legacy_unprocessed_result(
            comments,
            reasons_by_idx={
                0: "deadline_exceeded",
                1: "budget_exhausted",
                2: "http_error",
                3: "transport_timeout",
            },
        )
        scoped = scope_v6_batch_result_to_paths(result, ("src/a.py",), batch_id="b0")
        self.assertEqual(scoped.decision_pass["schema_version"], "1.2")
        self.assertIs(scoped.decision_pass["primary_complete"], True)
        self.assertEqual(
            scoped.decision_pass["unprocessed_reasons"],
            {"budget_exhausted": 1, "transport_timeout": 1},
        )
        self.assertEqual(
            scoped.decision_pass["candidate_claims"],
            [
                finding_instance_fingerprint(comments[1]),
                finding_instance_fingerprint(comments[3]),
            ],
        )
        self.assertEqual(
            [c["candidate_id"] for c in scoped.decision_pass["candidates"]],
            ["c0000", "c0001"],
        )
        self.assertEqual(
            [c["fingerprint"] for c in scoped.decision_pass["candidates"]],
            [
                result.decision_pass["candidates"][1]["fingerprint"],
                result.decision_pass["candidates"][3]["fingerprint"],
            ],
        )
        self.assertEqual(
            scoped.decision_origin_provenance["candidates"],
            {
                "c0000": result.decision_origin_provenance["candidates"]["c0001"],
                "c0001": result.decision_origin_provenance["candidates"]["c0003"],
            },
        )
        self.assertEqual(
            scoped.decision_origin_provenance["candidates"]["c0000"]["reason"],
            "budget_exhausted",
        )
        self.assertEqual(
            scoped.decision_origin_provenance["candidates"]["c0001"]["reason"],
            "transport_timeout",
        )
        self.assertEqual(
            canonical_decision_receipt(scoped.decision_pass), scoped.decision_pass
        )

    def test_scope_rejects_provenance_conflict_exposed_only_by_dropped_row(self):
        # RS-320A30: Receipt reports 2 budget_exhausted + 1 transport_timeout,
        # while provenance assigns timeout to the kept row (fitting within the
        # receipt totals on its own) and timeout to the dropped row (exposing
        # the full-histogram mismatch).
        comments = (
            decision_engine.ReviewComment(
                path="src/a.py", line=1, side="RIGHT", body="Kept A1", blocking=True
            ),
            decision_engine.ReviewComment(
                path="src/a.py", line=2, side="RIGHT", body="Kept A2", blocking=True
            ),
            decision_engine.ReviewComment(
                path="src/b.py", line=1, side="RIGHT", body="Dropped B", blocking=True
            ),
        )
        base = self._build_legacy_unprocessed_result(
            comments,
            reasons_by_idx={
                0: "budget_exhausted",
                1: "budget_exhausted",
                2: "transport_timeout",
            },
        )
        for label, bad_cands in (
            (
                "dropped_row_histogram_conflict",
                {
                    "c0000": {"dispatched": False, "reason": "transport_timeout"},
                    "c0001": {"dispatched": False, "reason": "budget_exhausted"},
                    "c0002": {"dispatched": False, "reason": "transport_timeout"},
                },
            ),
            (
                "dropped_row_missing_provenance",
                {
                    "c0000": {"dispatched": False, "reason": "budget_exhausted"},
                    "c0001": {"dispatched": False, "reason": "budget_exhausted"},
                },
            ),
            (
                "dropped_row_invalid_reason",
                {
                    "c0000": {"dispatched": False, "reason": "budget_exhausted"},
                    "c0001": {"dispatched": False, "reason": "budget_exhausted"},
                    "c0002": {"dispatched": False, "reason": "not_a_reason"},
                },
            ),
        ):
            with self.subTest(label=label):
                prov = {**base.decision_origin_provenance, "candidates": bad_cands}
                downgraded = scope_v6_batch_result_to_paths(
                    replace(base, decision_origin_provenance=prov),
                    ("src/a.py",),
                    batch_id="b0",
                )
                self.assertEqual(downgraded.decision_pass["schema_version"], "1.0")
                self.assertNotIn("unprocessed_reasons", downgraded.decision_pass)
                self.assertNotIn("primary_complete", downgraded.decision_pass)
                self.assertEqual(
                    canonical_decision_receipt(downgraded.decision_pass),
                    downgraded.decision_pass,
                )

    def test_scope_single_reason_respects_origin_provenance_consistency(self):
        comments = (
            decision_engine.ReviewComment(
                path="src/a.py", line=1, side="RIGHT", body="Kept A", blocking=True
            ),
            decision_engine.ReviewComment(
                path="src/b.py", line=1, side="RIGHT", body="Dropped B", blocking=True
            ),
        )
        base = self._build_legacy_unprocessed_result(
            comments,
            reasons_by_idx={0: "budget_exhausted", 1: "budget_exhausted"},
        )

        # Consistent provenance preserves 1.2 + primary_complete + exact count.
        consistent = scope_v6_batch_result_to_paths(base, ("src/a.py",))
        self.assertEqual(consistent.decision_pass["schema_version"], "1.2")
        self.assertIs(consistent.decision_pass["primary_complete"], True)
        self.assertEqual(
            consistent.decision_pass["unprocessed_reasons"], {"budget_exhausted": 1}
        )

        # Absent provenance still narrows a valid single-key reason safely.
        absent = scope_v6_batch_result_to_paths(
            replace(base, decision_origin_provenance=None), ("src/a.py",)
        )
        self.assertEqual(absent.decision_pass["schema_version"], "1.2")
        self.assertIs(absent.decision_pass["primary_complete"], True)
        self.assertEqual(
            absent.decision_pass["unprocessed_reasons"], {"budget_exhausted": 1}
        )

        # Present but conflicting or invalid provenance must downgrade to 1.0.
        for label, bad_entry in (
            ("conflicting", {"dispatched": False, "reason": "transport_timeout"}),
            ("invalid", {"dispatched": False, "reason": "bogus"}),
        ):
            with self.subTest(label=label):
                prov = {
                    **base.decision_origin_provenance,
                    "candidates": {
                        **base.decision_origin_provenance["candidates"],
                        "c0000": bad_entry,
                    },
                }
                downgraded = scope_v6_batch_result_to_paths(
                    replace(base, decision_origin_provenance=prov), ("src/a.py",)
                )
                self.assertEqual(downgraded.decision_pass["schema_version"], "1.0")
                self.assertNotIn("unprocessed_reasons", downgraded.decision_pass)
                self.assertNotIn("primary_complete", downgraded.decision_pass)

        # Absent provenance with raw count smaller than kept unprocessed rows must not fabricate.
        comments_3 = (
            *comments,
            decision_engine.ReviewComment(
                path="src/c.py", line=1, side="RIGHT", body="Dropped C", blocking=True
            ),
        )
        raw_3 = deferred_fixture._make_sample_dp(comments_3, unprocessed_indices=(0, 1))
        raw_3["schema_version"] = "1.1"
        raw_3["unprocessed_reasons"] = {"budget_exhausted": 1}
        undersized_3 = replace(
            base,
            comments=comments_3,
            decision_pass=None,
            decision_origin_provenance=None,
        )
        object.__setattr__(undersized_3, "decision_pass", raw_3)
        scoped_undersized = scope_v6_batch_result_to_paths(
            undersized_3, ("src/a.py", "src/b.py")
        )
        self.assertEqual(scoped_undersized.decision_pass["schema_version"], "1.0")
        self.assertNotIn("unprocessed_reasons", scoped_undersized.decision_pass)

        # RS-5DAAF2: Absent provenance where single-reason count exceeds kept
        # total (2 > 1) but is still smaller than orig_unprocessed (2 < 3) must
        # fail closed to 1.0 without unprocessed_reasons or primary_complete.
        raw_mismatch = deferred_fixture._make_sample_dp(
            comments_3, unprocessed_indices=(0, 1, 2)
        )
        raw_mismatch["schema_version"] = "1.2"
        raw_mismatch["head_sha"] = HEAD
        raw_mismatch["primary_complete"] = True
        raw_mismatch["candidate_inventory_changed"] = False
        raw_mismatch["partial_reasons"] = ["unassessed_candidate"]
        raw_mismatch["unprocessed_reasons"] = {"budget_exhausted": 2}
        mismatched_3 = replace(
            base,
            comments=comments_3,
            decision_pass=None,
            decision_origin_provenance=None,
        )
        object.__setattr__(mismatched_3, "decision_pass", raw_mismatch)
        scoped_mismatched = scope_v6_batch_result_to_paths(mismatched_3, ("src/a.py",))
        self.assertEqual(scoped_mismatched.decision_pass["schema_version"], "1.0")
        self.assertNotIn("unprocessed_reasons", scoped_mismatched.decision_pass)
        self.assertNotIn("primary_complete", scoped_mismatched.decision_pass)

        # RS-84D8B1: Even when reported count equals unprocessed_kept (2 == 2),
        # a malformed source histogram against orig_unprocessed (2 != 3) must
        # fail closed to 1.0 without unprocessed_reasons or primary_complete.
        scoped_equal_kept = scope_v6_batch_result_to_paths(
            mismatched_3, ("src/a.py", "src/b.py")
        )
        self.assertEqual(scoped_equal_kept.decision_pass["schema_version"], "1.0")
        self.assertNotIn("unprocessed_reasons", scoped_equal_kept.decision_pass)
        self.assertNotIn("primary_complete", scoped_equal_kept.decision_pass)

    def test_merge_does_not_fabricate_reasons_for_batch_without_unprocessed_reasons(
        self,
    ):
        b0_comment = decision_engine.ReviewComment(
            path="src/a.py", line=1, side="RIGHT", body="Batch 0 unproc", blocking=True
        )
        b1_comment = decision_engine.ReviewComment(
            path="src/b.py", line=1, side="RIGHT", body="Batch 1 unproc", blocking=True
        )
        b0_dp = deferred_fixture._make_sample_dp(
            (b0_comment,), unprocessed_indices=(0,)
        )
        b0_dp.pop("unprocessed_reasons", None)
        b0_dp["schema_version"] = "1.0"
        b0 = ReviewResult(
            "Batch 0",
            (b0_comment,),
            "cloud-ollama",
            model="test-model",
            review_status="partial",
            decision_pass=b0_dp,
        )

        b1_dp = deferred_fixture._make_sample_dp(
            (b1_comment,),
            unprocessed_indices=(0,),
            unprocessed_reason="budget_exhausted",
        )
        b1 = ReviewResult(
            "Batch 1",
            (b1_comment,),
            "cloud-ollama",
            model="test-model",
            review_status="partial",
            decision_pass=b1_dp,
        )

        merged = _merge_decision_passes(
            (b0, b1),
            kept_candidates=(b0_dp["candidates"][0], b1_dp["candidates"][0]),
            merged_comments=(b0_comment, b1_comment),
            merged_summary="Merged.",
        )
        self.assertEqual(merged["schema_version"], "1.0")
        self.assertNotIn("unprocessed_reasons", merged)
        self.assertNotIn("primary_complete", merged)
        self.assertEqual(canonical_decision_receipt(merged), merged)

        # When every batch with unprocessed rows carries valid matching counts, aggregate to 1.1.
        b0_valid_dp = deferred_fixture._make_sample_dp(
            (b0_comment,),
            unprocessed_indices=(0,),
            unprocessed_reason="transport_timeout",
        )
        b0_valid = replace(b0, decision_pass=b0_valid_dp)
        merged_valid = _merge_decision_passes(
            (b0_valid, b1),
            kept_candidates=(b0_valid_dp["candidates"][0], b1_dp["candidates"][0]),
            merged_comments=(b0_comment, b1_comment),
            merged_summary="Merged.",
        )
        self.assertEqual(merged_valid["schema_version"], "1.1")
        self.assertEqual(
            merged_valid["unprocessed_reasons"],
            {"transport_timeout": 1, "budget_exhausted": 1},
        )
        self.assertEqual(canonical_decision_receipt(merged_valid), merged_valid)

        # Mismatched count in one batch also prevents fabricating/emitting aggregate reasons.
        b0_bad_dp = dict(b0_valid_dp)
        b0_bad_dp["unprocessed_reasons"] = {"transport_timeout": 2}
        b0_bad = replace(b0, decision_pass=None)
        object.__setattr__(b0_bad, "decision_pass", b0_bad_dp)
        merged_mismatch = _merge_decision_passes(
            (b0_bad, b1),
            kept_candidates=(b0_bad_dp["candidates"][0], b1_dp["candidates"][0]),
            merged_comments=(b0_comment, b1_comment),
            merged_summary="Merged.",
        )
        self.assertEqual(merged_mismatch["schema_version"], "1.0")
        self.assertNotIn("unprocessed_reasons", merged_mismatch)

    def test_merge_preserves_single_valid_reason_when_overlapping_findings_dedupe(
        self,
    ):
        # RS-DC789D: Two batches report the same unprocessed finding with valid
        # matching histograms saying budget_exhausted (input count 2, retained
        # deduplicated count 1). Preserve {"budget_exhausted": 1} and primary_complete.
        dup_comment = decision_engine.ReviewComment(
            path="src/a.py",
            line=10,
            side="RIGHT",
            body="Overlapping unprocessed finding",
            blocking=True,
        )
        b0 = self._build_legacy_unprocessed_result(
            (dup_comment,), reasons_by_idx={0: "budget_exhausted"}
        )
        b1 = self._build_legacy_unprocessed_result(
            (dup_comment,), reasons_by_idx={0: "budget_exhausted"}
        )
        merged = _merge_batch_results(
            (b0, b1),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged.comments), 1)
        self.assertEqual(merged.review_status, "partial")
        self.assertEqual(merged.decision_pass["schema_version"], "1.2")
        self.assertIs(merged.decision_pass["primary_complete"], True)
        self.assertEqual(
            merged.decision_pass["unprocessed_reasons"], {"budget_exhausted": 1}
        )
        self.assertEqual(
            canonical_decision_receipt(merged.decision_pass), merged.decision_pass
        )

        # Distinct reasons across deduplicated batches cannot be narrowed without loss.
        b1_other = self._build_legacy_unprocessed_result(
            (dup_comment,), reasons_by_idx={0: "transport_timeout"}
        )
        merged_ambiguous = _merge_batch_results(
            (b0, b1_other),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged_ambiguous.comments), 1)
        self.assertEqual(merged_ambiguous.decision_pass["schema_version"], "1.0")
        self.assertNotIn("unprocessed_reasons", merged_ambiguous.decision_pass)
        self.assertNotIn("primary_complete", merged_ambiguous.decision_pass)

        # RS-EDCABE: Two batches duplicate the same finding as budget_exhausted
        # while a third reports a distinct finding as transport_timeout. Each
        # retained row's reason is unambiguous, so preserve both exact counts
        # and primary_complete.
        distinct_comment = decision_engine.ReviewComment(
            path="src/c.py",
            line=20,
            side="RIGHT",
            body="Distinct unprocessed finding",
            blocking=True,
        )
        b2_distinct = self._build_legacy_unprocessed_result(
            (distinct_comment,), reasons_by_idx={0: "transport_timeout"}
        )
        merged_mixed_dedupe = _merge_batch_results(
            (b0, b1, b2_distinct),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged_mixed_dedupe.comments), 2)
        self.assertEqual(merged_mixed_dedupe.decision_pass["schema_version"], "1.2")
        self.assertIs(merged_mixed_dedupe.decision_pass["primary_complete"], True)
        self.assertEqual(
            merged_mixed_dedupe.decision_pass["unprocessed_reasons"],
            {"budget_exhausted": 1, "transport_timeout": 1},
        )
        self.assertEqual(
            canonical_decision_receipt(merged_mixed_dedupe.decision_pass),
            merged_mixed_dedupe.decision_pass,
        )

        # Same shape with conflicting reasons on the duplicate copies must fail closed.
        merged_mixed_conflict = _merge_batch_results(
            (b0, b1_other, b2_distinct),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged_mixed_conflict.comments), 2)
        self.assertEqual(merged_mixed_conflict.decision_pass["schema_version"], "1.0")
        self.assertNotIn("unprocessed_reasons", merged_mixed_conflict.decision_pass)
        self.assertNotIn("primary_complete", merged_mixed_conflict.decision_pass)

        # Also works when origin provenance is absent on valid single-reason batches.
        merged_mixed_no_prov = _merge_batch_results(
            (
                replace(b0, decision_origin_provenance=None),
                replace(b1, decision_origin_provenance=None),
                replace(b2_distinct, decision_origin_provenance=None),
            ),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(merged_mixed_no_prov.decision_pass["schema_version"], "1.2")
        self.assertIs(merged_mixed_no_prov.decision_pass["primary_complete"], True)
        self.assertEqual(
            merged_mixed_no_prov.decision_pass["unprocessed_reasons"],
            {"budget_exhausted": 1, "transport_timeout": 1},
        )

        # RS-F3170E: Batches A & B duplicate the same finding as budget_exhausted;
        # batch C has two distinct retained findings with a valid mixed histogram
        # (budget_exhausted: 1, transport_timeout: 1) and NO origin provenance.
        # Because all of C's unprocessed rows survive uniquely, its validated
        # histogram transfers directly without row-level provenance.
        c_comment_1 = decision_engine.ReviewComment(
            path="src/c1.py",
            line=11,
            side="RIGHT",
            body="Batch C retained finding 1",
            blocking=True,
        )
        c_comment_2 = decision_engine.ReviewComment(
            path="src/c2.py",
            line=12,
            side="RIGHT",
            body="Batch C retained finding 2",
            blocking=True,
        )
        b2_mixed_no_prov = self._build_legacy_unprocessed_result(
            (c_comment_1, c_comment_2),
            reasons_by_idx={0: "budget_exhausted", 1: "transport_timeout"},
            with_origin_provenance=False,
        )
        merged_abc = _merge_batch_results(
            (b0, b1, b2_mixed_no_prov),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged_abc.comments), 3)
        self.assertEqual(merged_abc.decision_pass["schema_version"], "1.2")
        self.assertIs(merged_abc.decision_pass["primary_complete"], True)
        self.assertEqual(
            merged_abc.decision_pass["unprocessed_reasons"],
            {"budget_exhausted": 2, "transport_timeout": 1},
        )
        self.assertEqual(
            canonical_decision_receipt(merged_abc.decision_pass),
            merged_abc.decision_pass,
        )

        # If batch C's mixed no-provenance rows DO collide, fail closed to 1.0.
        b2_mixed_colliding = self._build_legacy_unprocessed_result(
            (dup_comment, c_comment_2),
            reasons_by_idx={0: "budget_exhausted", 1: "transport_timeout"},
            with_origin_provenance=False,
        )
        merged_abc_colliding = _merge_batch_results(
            (b0, b2_mixed_colliding),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged_abc_colliding.comments), 2)
        self.assertEqual(merged_abc_colliding.decision_pass["schema_version"], "1.0")
        self.assertNotIn("unprocessed_reasons", merged_abc_colliding.decision_pass)
        self.assertNotIn("primary_complete", merged_abc_colliding.decision_pass)

        # RS-54C395: A discarded assessed copy of one of batch C's retained
        # unprocessed findings must not disqualify C from transferring its
        # validated mixed histogram without row-level provenance.
        b3_discarded_assessed = ReviewResult(
            "Batch D",
            (c_comment_1,),
            "cloud-ollama",
            model="test-model",
            review_status="complete",
            decision_pass=with_legacy_completeness(
                deferred_fixture._make_sample_dp(
                    (c_comment_1,),
                    status="complete",
                    calls=1,
                    input_bytes=12_000,
                    output_bytes=128,
                    output_reserved=512,
                ),
                head_sha=HEAD,
                primary_complete=True,
            ),
        )
        merged_with_discarded_assessed = _merge_batch_results(
            (b0, b1, b2_mixed_no_prov, b3_discarded_assessed),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged_with_discarded_assessed.comments), 3)
        self.assertEqual(
            merged_with_discarded_assessed.decision_pass["schema_version"], "1.2"
        )
        self.assertIs(
            merged_with_discarded_assessed.decision_pass["primary_complete"], True
        )
        self.assertEqual(
            merged_with_discarded_assessed.decision_pass["unprocessed_reasons"],
            {"budget_exhausted": 2, "transport_timeout": 1},
        )
        self.assertEqual(
            canonical_decision_receipt(merged_with_discarded_assessed.decision_pass),
            merged_with_discarded_assessed.decision_pass,
        )

        # RS-2FC485: Batch 1 retains assessed copies of A and B; batch 2 reports
        # A and B as unprocessed with a valid mixed histogram and no row-level
        # provenance; batch 3 retains unprocessed C with budget_exhausted.
        # Because none of batch 2's unprocessed rows contribute to the retained
        # unprocessed output, skip provenance reconstruction for batch 2 so the
        # merged receipt keeps {"budget_exhausted": 1} and primary_complete.
        from review_sensei.human_assessment import finding_instance_fingerprint

        ab_a = decision_engine.ReviewComment(
            path="src/ab_a.py",
            line=1,
            side="RIGHT",
            body="Assessed-first finding A",
            blocking=True,
        )
        ab_b = decision_engine.ReviewComment(
            path="src/ab_b.py",
            line=2,
            side="RIGHT",
            body="Assessed-first finding B",
            blocking=True,
        )
        c_only = decision_engine.ReviewComment(
            path="src/c_only.py",
            line=3,
            side="RIGHT",
            body="Retained unprocessed finding C",
            blocking=True,
        )
        b1_assessed_ab = ReviewResult(
            "Batch 1 assessed A/B",
            (ab_a, ab_b),
            "cloud-ollama",
            model="test-model",
            review_status="complete",
            decision_pass=with_legacy_completeness(
                deferred_fixture._make_sample_dp(
                    (ab_a, ab_b),
                    status="complete",
                    calls=1,
                    input_bytes=12_000,
                    output_bytes=128,
                    output_reserved=512,
                ),
                head_sha=HEAD,
                primary_complete=True,
                claims=tuple(finding_instance_fingerprint(c) for c in (ab_a, ab_b)),
            ),
        )
        b2_shadowed_mixed_ab = self._build_legacy_unprocessed_result(
            (ab_a, ab_b),
            reasons_by_idx={0: "budget_exhausted", 1: "transport_timeout"},
            with_origin_provenance=False,
        )
        b3_unprocessed_c = self._build_legacy_unprocessed_result(
            (c_only,),
            reasons_by_idx={0: "budget_exhausted"},
        )
        merged_shadowed_batch = _merge_batch_results(
            (b1_assessed_ab, b2_shadowed_mixed_ab, b3_unprocessed_c),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged_shadowed_batch.comments), 3)
        self.assertEqual(merged_shadowed_batch.review_status, "partial")
        self.assertEqual(merged_shadowed_batch.decision_pass["schema_version"], "1.2")
        self.assertIs(merged_shadowed_batch.decision_pass["primary_complete"], True)
        self.assertEqual(
            merged_shadowed_batch.decision_pass["unprocessed_reasons"],
            {"budget_exhausted": 1},
        )
        self.assertEqual(
            canonical_decision_receipt(merged_shadowed_batch.decision_pass),
            merged_shadowed_batch.decision_pass,
        )

        # RS-9981AB: Batch 1 retains assessed finding A; batch 2 reports A as
        # unprocessed with schema 1.0 and no histogram; batch 3 retains
        # unprocessed B with valid budget_exhausted count. Because batch 2's
        # unprocessed row is discarded, keep B's valid histogram in schema 1.1
        # (do not fabricate primary_complete since batch 2 is schema 1.0).
        a_only = decision_engine.ReviewComment(
            path="src/rs9981_a.py",
            line=1,
            side="RIGHT",
            body="Assessed finding A",
            blocking=True,
        )
        b_only = decision_engine.ReviewComment(
            path="src/rs9981_b.py",
            line=2,
            side="RIGHT",
            body="Retained unprocessed finding B",
            blocking=True,
        )
        b1_assessed_a = ReviewResult(
            "Batch 1 assessed A",
            (a_only,),
            "cloud-ollama",
            model="test-model",
            review_status="complete",
            decision_pass=with_legacy_completeness(
                deferred_fixture._make_sample_dp(
                    (a_only,),
                    status="complete",
                    calls=1,
                    input_bytes=12_000,
                    output_bytes=128,
                    output_reserved=512,
                ),
                head_sha=HEAD,
                primary_complete=True,
                claims=(finding_instance_fingerprint(a_only),),
            ),
        )
        b2_v10_unproc_a_dp = deferred_fixture._make_sample_dp(
            (a_only,), unprocessed_indices=(0,)
        )
        b2_v10_unproc_a_dp.pop("unprocessed_reasons", None)
        b2_v10_unproc_a_dp["schema_version"] = "1.0"
        b2_v10_unproc_a = ReviewResult(
            "Batch 2 v1.0 unprocessed A",
            (a_only,),
            "cloud-ollama",
            model="test-model",
            review_status="partial",
            decision_pass=b2_v10_unproc_a_dp,
        )
        b3_unproc_b = self._build_legacy_unprocessed_result(
            (b_only,),
            reasons_by_idx={0: "budget_exhausted"},
        )
        merged_shadowed_v10 = _merge_batch_results(
            (b1_assessed_a, b2_v10_unproc_a, b3_unproc_b),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged_shadowed_v10.comments), 2)
        self.assertEqual(merged_shadowed_v10.review_status, "partial")
        self.assertEqual(merged_shadowed_v10.decision_pass["schema_version"], "1.1")
        self.assertNotIn("primary_complete", merged_shadowed_v10.decision_pass)
        self.assertEqual(
            merged_shadowed_v10.decision_pass["unprocessed_reasons"],
            {"budget_exhausted": 1},
        )
        self.assertEqual(
            canonical_decision_receipt(merged_shadowed_v10.decision_pass),
            merged_shadowed_v10.decision_pass,
        )

        # RS-C5F282: No-dedup merge where totals match (1 == 1) but origin
        # provenance contradicts the batch histogram (budget_exhausted vs
        # transport_timeout) must fail closed to 1.0 without unprocessed_reasons
        # or primary_complete.
        c_conflict_a = decision_engine.ReviewComment(
            path="src/rsc5f_a.py",
            line=1,
            side="RIGHT",
            body="No-dedup conflicting provenance A",
            blocking=True,
        )
        c_conflict_b = decision_engine.ReviewComment(
            path="src/rsc5f_b.py",
            line=2,
            side="RIGHT",
            body="No-dedup valid finding B",
            blocking=True,
        )
        b_conflicting = self._build_legacy_unprocessed_result(
            (c_conflict_a,),
            reasons_by_idx={0: "budget_exhausted"},
        )
        conflicting_prov = {
            **b_conflicting.decision_origin_provenance,
            "candidates": {
                "c0000": {"dispatched": False, "reason": "transport_timeout"},
            },
        }
        b_valid_distinct = self._build_legacy_unprocessed_result(
            (c_conflict_b,),
            reasons_by_idx={0: "deadline_exceeded"},
            with_origin_provenance=False,
        )
        merged_no_dedup_conflict = _merge_batch_results(
            (
                replace(b_conflicting, decision_origin_provenance=conflicting_prov),
                b_valid_distinct,
            ),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(len(merged_no_dedup_conflict.comments), 2)
        self.assertEqual(
            merged_no_dedup_conflict.decision_pass["schema_version"], "1.0"
        )
        self.assertNotIn("unprocessed_reasons", merged_no_dedup_conflict.decision_pass)
        self.assertNotIn("primary_complete", merged_no_dedup_conflict.decision_pass)
        self.assertEqual(
            canonical_decision_receipt(merged_no_dedup_conflict.decision_pass),
            merged_no_dedup_conflict.decision_pass,
        )

    def test_multi_batch_200_plus_67_drop_retains_resumable_primary_complete_receipt(
        self,
    ):
        from review_sensei_github.v6_fresh_analysis import V6PlannedBatch
        from review_sensei_github.v6_recovery_ledger import (
            BatchOutputRecord,
            BatchPlanRecord,
            CompletionReceiptRecord,
            UnresolvedResultRecord,
            canonical_sha256,
            record_to_dict,
        )
        from review_sensei_github.v6_remaining_review import (
            _receipted_result_has_resumable_decision_incomplete,
            inspect_retained_batch_coverage,
        )

        # Model manager-sensei#161: 2-batch 200 + 67 hunk plan where batch-000 drops an
        # out-of-batch finding while originally carrying >= 2 unprocessed reason keys.
        hunks_b0 = tuple(f"h{i:03d}" for i in range(200))
        hunks_b1 = tuple(f"h{i:03d}" for i in range(200, 267))
        batch_0 = V6PlannedBatch(
            batch_id="batch-000",
            diff_text="diff --git a/src/a.py b/src/a.py\n",
            diff_sha256="1" * 64,
            prompt_bytes=1000,
            paths=("src/a.py",),
            primary_hunk_ids=hunks_b0,
            parent_hunk_ids=(),
        )
        batch_1 = V6PlannedBatch(
            batch_id="batch-001",
            diff_text="diff --git a/src/b.py b/src/b.py\n",
            diff_sha256="2" * 64,
            prompt_bytes=500,
            paths=("src/b.py",),
            primary_hunk_ids=hunks_b1,
            parent_hunk_ids=(),
        )

        b0_comments = (
            decision_engine.ReviewComment(
                path="src/a.py",
                line=10,
                side="RIGHT",
                body="Batch 0 timeout finding",
                blocking=True,
            ),
            decision_engine.ReviewComment(
                path="src/a.py",
                line=20,
                side="RIGHT",
                body="Batch 0 budget finding",
                blocking=True,
            ),
            decision_engine.ReviewComment(
                path="src/b.py",
                line=5,
                side="RIGHT",
                body="Out-of-batch finding on src/b.py",
                blocking=True,
            ),
        )
        b1_comments = (
            decision_engine.ReviewComment(
                path="src/b.py",
                line=30,
                side="RIGHT",
                body="Batch 1 budget finding",
                blocking=True,
            ),
        )

        raw_b0 = self._build_legacy_unprocessed_result(
            b0_comments,
            reasons_by_idx={
                0: "transport_timeout",
                1: "budget_exhausted",
                2: "deadline_exceeded",
            },
        )
        raw_b1 = self._build_legacy_unprocessed_result(
            b1_comments,
            reasons_by_idx={0: "budget_exhausted"},
        )

        scoped_b0 = scope_v6_batch_result_to_paths(
            raw_b0, batch_0.paths, batch_id=batch_0.batch_id
        )
        scoped_b1 = scope_v6_batch_result_to_paths(
            raw_b1, batch_1.paths, batch_id=batch_1.batch_id
        )

        self.assertEqual(scoped_b0.decision_pass["schema_version"], "1.2")
        self.assertIs(scoped_b0.decision_pass["primary_complete"], True)
        self.assertEqual(
            scoped_b0.decision_pass["unprocessed_reasons"],
            {"transport_timeout": 1, "budget_exhausted": 1},
        )

        merged = _merge_batch_results(
            (scoped_b0, scoped_b1),
            provider_name="cloud-ollama",
            model_name="test-model",
            has_unsupported=False,
        )
        self.assertEqual(merged.review_status, "partial")
        self.assertEqual(merged.decision_pass["schema_version"], "1.2")
        self.assertIs(merged.decision_pass["primary_complete"], True)
        self.assertEqual(merged.decision_pass["status"], "incomplete")
        self.assertEqual(
            merged.decision_pass["unprocessed_reasons"],
            {"transport_timeout": 1, "budget_exhausted": 2},
        )
        self.assertEqual(
            canonical_decision_receipt(merged.decision_pass), merged.decision_pass
        )

        op_id = "v6:1:161:pull_request:1"
        base_sha = "a" * 40
        inv_sha = "c" * 64
        policy_digest = merged.decision_pass["policy_digest"]
        config_digest = "d" * 64
        plan_rec = BatchPlanRecord(
            record_id=f"batch-plan:{op_id}:{HEAD[:12]}:{'e' * 12}",
            operation_id=op_id,
            base_sha=base_sha,
            merge_base_sha=base_sha,
            pr_head_sha=HEAD,
            inventory_sha256=inv_sha,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            max_provider_calls=4,
            batches=(batch_0.to_plan_dict(), batch_1.to_plan_dict()),
            non_text_changes=(),
        )
        plan_sha = canonical_sha256(record_to_dict(plan_rec))
        out_0 = BatchOutputRecord(
            record_id=f"batch-output:{op_id}:{HEAD[:12]}:{'e' * 12}:batch-000:1",
            operation_id=op_id,
            batch_id="batch-000",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=hunks_b0,
            findings=tuple(c.to_dict() for c in scoped_b0.comments),
            summary=scoped_b0.summary,
            provider=scoped_b0.provider,
            model=scoped_b0.model,
            review_status=scoped_b0.review_status,
            decision_pass=scoped_b0.decision_pass,
        )
        out_1 = BatchOutputRecord(
            record_id=f"batch-output:{op_id}:{HEAD[:12]}:{'e' * 12}:batch-001:1",
            operation_id=op_id,
            batch_id="batch-001",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=hunks_b1,
            findings=tuple(c.to_dict() for c in scoped_b1.comments),
            summary=scoped_b1.summary,
            provider=scoped_b1.provider,
            model=scoped_b1.model,
            review_status=scoped_b1.review_status,
            decision_pass=scoped_b1.decision_pass,
        )
        payload = (merged.to_dict(),)
        payload_sha = canonical_sha256(payload)
        unresolved = UnresolvedResultRecord(
            record_id=f"result:{op_id}:1",
            operation_id=op_id,
            pr_head_sha=HEAD,
            payload_sha256=payload_sha,
            findings_payload=payload,
            required_evidence_digests=(),
        )
        receipt = CompletionReceiptRecord(
            record_id=f"receipt:{op_id}:1",
            operation_id=op_id,
            writer_epoch=1,
            github_effect_id=161,
            payload_sha256=payload_sha,
            completed_at="2026-12-28T06:00:00Z",
        )

        self.assertTrue(
            _receipted_result_has_resumable_decision_incomplete(
                receipt,
                unresolved_results=(unresolved,),
                pr_head_sha=HEAD,
            )
        )
        summary = inspect_retained_batch_coverage(
            pr_head_sha=HEAD,
            policy_digest=policy_digest,
            configuration_digest=config_digest,
            inventory_sha256=inv_sha,
            primary_coverage_only=True,
            batch_plans=(plan_rec,),
            batch_outputs=(out_0, out_1),
            completion_receipts=(receipt,),
            unresolved_results=(unresolved,),
        )
        self.assertTrue(summary.has_retained_coverage)
        self.assertFalse(summary.already_complete)
        self.assertEqual(summary.completed_batch_ids, ("batch-000", "batch-001"))
        self.assertEqual(summary.remaining_batch_ids, ())
