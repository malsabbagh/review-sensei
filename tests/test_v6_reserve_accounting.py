"""Offline replay of the primary call reserve in inline and split v6 plans."""

import unittest
from dataclasses import replace

from review_sensei_github.v6_batch_checkpoint import restore_batch_accounting
from review_sensei_github.v6_batch_usage import BatchAccounting, BatchUsage
from review_sensei_github.v6_recovery_engine import _split_batch_plan_into_parts
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    V6LedgerIntegrityError,
    _record_from_mapping,
    canonical_sha256,
    format_v6_record_marker,
    parse_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_remaining_review import (
    inspect_retained_batch_coverage,
    reconstruct_split_batch_plan,
)

from review_sensei.errors import ReviewInputError


def _reload(record):
    return parse_v6_record_marker(format_v6_record_marker(record))


class ReserveAccountingTests(unittest.TestCase):
    def setUp(self):
        self.plan = BatchPlanRecord(
            record_id="plan",
            operation_id="review",
            base_sha="a" * 40,
            merge_base_sha="b" * 40,
            pr_head_sha="c" * 40,
            inventory_sha256="d" * 64,
            policy_digest="e" * 64,
            configuration_digest="f" * 64,
            max_provider_calls=64,
            batches=({"batch_id": "b0", "primary_hunk_ids": ["h0"]},),
            primary_call_budget=True,
        )

    def test_zero_reserve_preserves_existing_markers_and_is_never_encoded(self):
        for primary in (False, True):
            plan = replace(self.plan, primary_call_budget=primary)
            _, _, manifest = _split_batch_plan_into_parts(plan, input_digest="a" * 64)
            for record in (plan, manifest):
                with self.subTest(primary=primary, kind=record.schema):
                    original = record_to_dict(record)
                    self.assertNotIn("provider_call_reserve", original)
                    self.assertEqual(_reload(record), record)
                    self.assertEqual(record.effective_provider_calls, 64)
                    for value in (0, False, True, 1.0, -1, 33, None, "1"):
                        with (
                            self.subTest(value=value),
                            self.assertRaises(V6LedgerIntegrityError),
                        ):
                            _record_from_mapping(
                                {**original, "provider_call_reserve": value}
                            )
                    if not primary:
                        with self.assertRaises(ReviewInputError):
                            replace(record, provider_call_reserve=1)

    def test_split_plan_binds_base_and_reserve_independently(self):
        plan = replace(
            self.plan,
            provider_call_reserve=32,
            batches=tuple(
                {
                    "batch_id": f"b{i}",
                    "primary_hunk_ids": [f"file{i}#h{j}" for j in range(180)],
                }
                for i in range(32)
            ),
        )
        digest, parts, manifest = _split_batch_plan_into_parts(
            plan, input_digest="b" * 64
        )
        self.assertGreater(len(parts), 1)
        self.assertEqual(manifest.effective_provider_calls, 96)
        self.assertNotEqual(
            digest,
            canonical_sha256(record_to_dict(replace(plan, provider_call_reserve=0))),
        )
        saved_parts = [_reload(part) for part in parts]
        rebuilt = reconstruct_split_batch_plan(
            manifest_rec=_reload(manifest), plan_parts=saved_parts
        )
        self.assertEqual(rebuilt, plan)
        for reserve in (0, 31):
            with self.subTest(reserve=reserve), self.assertRaises(ReviewInputError):
                reconstruct_split_batch_plan(
                    manifest_rec=replace(manifest, provider_call_reserve=reserve),
                    plan_parts=saved_parts,
                )

    def test_only_primary_accounting_can_record_more_than_64_metered_calls(self):
        with self.assertRaises(ReviewInputError):
            BatchUsage(provider_calls=65)
        usage = BatchUsage(provider_calls=103, decision_api_calls=7)
        self.assertEqual(usage.metered_calls, 96)
        with self.assertRaises(ReviewInputError):
            replace(usage, provider_calls=104)

    def test_retained_coverage_checks_the_original_plan_allowance(self):
        newer = replace(
            self.plan, operation_id="later", record_id="next", provider_call_reserve=32
        )
        charged = BatchAccounting(
            1000,
            BatchUsage(provider_calls=67, decision_api_calls=2, input_bytes=10_000),
        )
        combined = BatchAccounting(1000, BatchUsage(provider_calls=1, input_bytes=100))
        for reserve, accounting, expected in (
            (0, charged, ()),
            (1, charged, ("b0",)),
            (1, None, ()),
            (1, combined, ()),
        ):
            with self.subTest(reserve=reserve, accounting=accounting):
                source = replace(self.plan, provider_call_reserve=reserve)
                output = BatchOutputRecord(
                    record_id="out",
                    operation_id=source.operation_id,
                    batch_id="b0",
                    plan_sha256=canonical_sha256(record_to_dict(source)),
                    hunk_ids_reviewed=("h0",),
                    findings=(),
                    summary="Reviewed.",
                    provider="fixture",
                    accounting=accounting,
                )
                coverage = inspect_retained_batch_coverage(
                    pr_head_sha=source.pr_head_sha,
                    policy_digest=source.policy_digest,
                    configuration_digest=source.configuration_digest,
                    inventory_sha256=source.inventory_sha256,
                    batch_plans=(source, newer),
                    batch_outputs=(output,),
                )
                self.assertEqual(coverage.completed_batch_ids, expected)

    def test_cold_replay_charges_failure_against_original_reserve(self):
        plan = _reload(replace(self.plan, provider_call_reserve=1))
        digest = canonical_sha256(record_to_dict(plan))
        prompt = canonical_sha256(plan.batches[0])
        before = BatchAccounting(1000, BatchUsage(decision_api_calls=0))
        dispatches, attempts, positions = [], [], {}
        for attempt, calls in enumerate((64, 1), start=1):
            dispatch = BatchDispatchRecord(
                f"dispatch-{attempt}",
                plan.operation_id,
                "b0",
                attempt,
                digest,
                prompt,
                generation=1,
                accounting=before,
            )
            after = replace(
                before,
                usage=BatchUsage(
                    provider_calls=before.usage.provider_calls + calls,
                    decision_api_calls=0,
                    input_bytes=before.usage.input_bytes + calls * 100,
                    output_reserved=before.usage.output_reserved + 10,
                ),
            )
            failure = BatchAttemptRecord(
                f"failure-{attempt}",
                plan.operation_id,
                "b0",
                attempt,
                digest,
                "provider_failed",
                calls,
                "provider_failed",
                accounting=after,
            )
            positions[dispatch.record_id] = 2 * attempt - 1
            positions[failure.record_id] = 2 * attempt
            dispatches.append(_reload(dispatch))
            attempts.append(_reload(failure))
            before = after

        def restore(limit):
            return restore_batch_accounting(
                dispatches,
                attempts,
                positions,
                {"b0": prompt},
                primary_call_budget=plan.primary_call_budget,
                max_provider_calls=limit,
            )

        restored = restore(plan.effective_provider_calls)
        self.assertEqual(restored.usage.metered_calls, 65)
        self.assertEqual(restored.usage.output_reserved, 20)
        with self.assertRaises(ReviewInputError):
            restore(plan.max_provider_calls)
        # A failed primary attempt cannot become an exempt Decision API call.
        attempts[-1] = replace(
            attempts[-1],
            accounting=replace(
                restored, usage=replace(restored.usage, decision_api_calls=1)
            ),
        )
        with self.assertRaises(ReviewInputError):
            restore(plan.effective_provider_calls)
