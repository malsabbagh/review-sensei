from __future__ import annotations

import json
import unittest
from dataclasses import replace

from review_sensei.budgets import (
    MIN_PROMPT_BYTES,
    ProviderCapabilities,
    ReviewWorkBudgets,
)
from review_sensei.configuration import parse_configuration_text
from review_sensei.errors import ProviderError, ReviewFormatError, ReviewInputError
from review_sensei.evidence import EvidenceBundle, EvidenceRecord, EvidenceSnapshot
from review_sensei.execution import (
    INVALID_PROVIDER_OUTPUT_REASONS,
    classify_invalid_provider_output,
    execute_call,
    execute_plan,
)
from review_sensei.human_assessment import HumanReviewFinding, PendingHumanReview
from review_sensei.models import ProviderRequest, ProviderResponse, ReviewRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.planning import WorkRequirement, plan_work
from review_sensei.reassessment_work import reassess, validate_work
from review_sensei.request_packing import (
    EncodedRequest,
    consume_transport,
    plan_atomic_batches,
    primary_wire_adapter,
)
from review_sensei.service import ReviewService
from review_sensei.stages import Stage
from review_sensei.validation import ReviewLimits


class ReviewWorkBudgetTests(unittest.TestCase):
    def test_shared_planner_preserves_neighbours_and_rechecks_after_real_debit(self):
        remaining = 5

        def probe(group):
            cost = sum(group)
            return (cost, None) if cost <= remaining else (None, "held")

        # An unavailable middle item cannot cost the adjacent work a call.
        self.assertEqual(
            list(plan_atomic_batches([3, 6, 2], probe)),
            [((6,), None, "held"), ((3, 2), 5, None)],
        )
        batches = plan_atomic_batches([4, 3, 1], probe)
        self.assertEqual(next(batches), ((4,), 4, None))
        remaining -= 4
        self.assertEqual(list(batches), [((3,), None, "held"), ((1,), 1, None)])

    def test_configuration_preserves_legacy_default_and_exposes_opt_in_targets(self):
        default = parse_configuration_text("schema: 1\n")
        self.assertEqual(default.advanced.review_work.mode, "legacy")
        unified = parse_configuration_text(
            "schema: 1\nadvanced:\n  review_work:\n    mode: unified\n    batch_diff_bytes: 65536\n"
        )
        self.assertEqual(unified.advanced.review_work.mode, "unified")
        self.assertEqual(unified.advanced.review_work.batch_diff_bytes, 65536)

    def test_yaml_diff_target_preserves_defaults_and_smaller_explicit_caps(self):
        self.assertEqual(ReviewWorkBudgets().batch_diff_bytes, 262_144)
        for override, expected in (
            (None, 262_144),
            (262_144, 262_144),
            (65_536, 65_536),
        ):
            with self.subTest(override=override):
                text = "schema: 1\nadvanced:\n  review_work:\n    mode: unified\n"
                if override is not None:
                    text += f"    batch_diff_bytes: {override}\n"
                budgets = parse_configuration_text(text).advanced.review_work
                self.assertEqual(budgets.batch_diff_bytes, expected)
                effective = budgets.effective(
                    limits=ReviewLimits(),
                    resource=ResourceBudget.create(),
                    mode="discovery",
                )
                self.assertEqual(effective.batch_diff_bytes, expected)

    def test_unknown_provider_uses_configured_reassessment_prompt_target(self):
        budgets = ReviewWorkBudgets(mode="unified")
        effective = budgets.effective(
            limits=ReviewLimits(), resource=ResourceBudget.create(), mode="reassessment"
        )
        self.assertEqual(effective.batch_prompt_bytes, MIN_PROMPT_BYTES)
        self.assertEqual(effective.batch_output_bytes, 16 * 1024)
        self.assertFalse(effective.provider_qualified)

    def test_qualified_capacity_is_intersected_with_public_and_run_limits(self):
        budgets = ReviewWorkBudgets(mode="unified")
        capabilities = ProviderCapabilities(
            context_tokens=200_000,
            max_output_tokens=4096,
            qualified=True,
            provider_name="fixture",
            model="fixture",
            endpoint="https://fixture.example/api",
            completion_contract="bounded-complete-text-v1",
        )
        effective = budgets.effective(
            limits=ReviewLimits(max_diff_bytes=64 * 1024),
            resource=ResourceBudget.create(max_prompt_bytes=96 * 1024),
            mode="reassessment",
            capabilities=capabilities,
        )
        self.assertEqual(effective.batch_diff_bytes, 64 * 1024)
        self.assertEqual(effective.batch_prompt_bytes, 96 * 1024)
        self.assertTrue(effective.provider_qualified)

    def test_nonintegers_and_expanded_public_ceilings_are_rejected(self):
        for value in (True, 0, -1, 1_048_577):
            with self.subTest(value=value), self.assertRaises(ReviewInputError):
                ReviewWorkBudgets(batch_diff_bytes=value)


class EvidenceTests(unittest.TestCase):
    def test_conflicting_duplicate_patch_cannot_become_complete_evidence(self):
        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        first = EvidenceRecord("src/a.py", "@@ -1 +1 @@\n-old\n+new", snapshot)
        changed = EvidenceRecord("src/a.py", "@@ -1 +1 @@\n-old\n+other", snapshot)
        with self.assertRaises(ReviewInputError):
            EvidenceBundle(snapshot, (first, changed))

    def test_record_identity_binds_exact_snapshot_and_patch(self):
        first = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        other = EvidenceSnapshot(base_sha="a" * 40, head_sha="c" * 40)
        record = EvidenceRecord("src/a.py", "@@ -1 +1 @@\n-old\n+new", first)
        self.assertNotEqual(
            record.evidence_id,
            EvidenceRecord("src/a.py", record.patch, other).evidence_id,
        )

    def test_incomplete_patch_is_never_complete_required_evidence(self):
        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        record = EvidenceRecord("src/a.py", "@@ -1 +1 @@\n-old", snapshot)
        self.assertFalse(record.complete)


class SharedWorkTests(unittest.TestCase):
    def test_adapter_structural_and_nontransient_errors_stay_pending_and_charged(self):
        bundle, requirements, resource, budgets, render = self.fixture()
        plan = plan_work(
            "reassessment",
            bundle,
            requirements[:1],
            budgets=budgets,
            render=render,
            authority_digest="f" * 64,
        )
        for error, diagnostic in (
            (ReviewFormatError("synthetic format failure"), "invalid_provider_output"),
            (ReviewInputError("synthetic input failure"), "invalid_provider_output"),
            (ProviderError("synthetic provider failure"), "provider_failed"),
        ):
            with self.subTest(error=type(error).__name__):

                class Provider:
                    name = "fixture"
                    model = "fixture"
                    calls = 0

                    def complete(self, request):
                        self.calls += 1
                        raise error

                provider = Provider()
                tracker = ResourceBudgetTracker(resource)
                result = execute_plan(
                    plan,
                    provider=provider,
                    render=render,
                    validate=lambda response, batch: response.text,
                    tracker=tracker,
                    budgets=budgets,
                    correction="Return strict JSON.",
                )
                self.assertEqual(result.pending, (("0", diagnostic),))
                self.assertEqual(provider.calls, 1)
                self.assertEqual(tracker.provider_calls, 1)
                self.assertGreater(tracker.prompt_bytes, 0)

    def test_continuation_reuses_completed_batch_without_resetting_budget(self):
        bundle, requirements, resource, budgets, render = self.fixture()
        initial_bundle = EvidenceBundle(bundle.snapshot, bundle.records[:1])
        first_plan = plan_work(
            "reassessment",
            initial_bundle,
            requirements,
            budgets=budgets,
            render=render,
            authority_digest="f" * 64,
        )

        class Provider:
            name = "fixture"
            model = "fixture"

            def __init__(self):
                self.calls = 0

            def complete(self, request):
                self.calls += 1
                return ProviderResponse("{}", self.name, self.model)

        provider = Provider()
        tracker = ResourceBudgetTracker(resource)
        first = execute_plan(
            first_plan,
            provider=provider,
            render=render,
            validate=lambda response, batch: response.text,
            tracker=tracker,
            budgets=budgets,
        )
        self.assertEqual(first.pending_ids, ("1",))
        self.assertEqual(provider.calls, 1)
        expanded_plan = plan_work(
            "reassessment",
            bundle,
            requirements,
            budgets=budgets,
            render=render,
            authority_digest="f" * 64,
        )
        resumed = execute_plan(
            expanded_plan,
            provider=provider,
            render=render,
            validate=lambda response, batch: response.text,
            tracker=tracker,
            budgets=budgets,
            prior=first,
            revalidate_cached=lambda value, batch: value == "{}",
        )
        self.assertFalse(resumed.pending)
        self.assertEqual(provider.calls, 2)
        self.assertEqual(tracker.provider_calls, 2)
        with self.assertRaises(ReviewInputError):
            execute_plan(
                expanded_plan,
                provider=provider,
                render=render,
                validate=lambda response, batch: response.text,
                tracker=ResourceBudgetTracker(resource),
                budgets=budgets,
                prior=first,
                revalidate_cached=lambda value, batch: True,
            )
        self.assertEqual(provider.calls, 2)

    def test_stale_authority_cannot_reuse_prior_decisions(self):
        bundle, requirements, resource, budgets, render = self.fixture()
        provider = AssessingProvider()
        tracker = ResourceBudgetTracker(resource)
        plan = plan_work(
            "reassessment",
            bundle,
            requirements,
            budgets=budgets,
            render=render,
            authority_digest="f" * 64,
        )
        # Budget exhaustion produces a valid trace without a provider call.
        tracker.provider_calls = resource.max_provider_calls
        prior = execute_plan(
            plan,
            provider=provider,
            render=render,
            validate=lambda response, batch: response.text,
            tracker=tracker,
            budgets=budgets,
        )
        changed = plan_work(
            "reassessment",
            bundle,
            requirements,
            budgets=budgets,
            render=render,
            authority_digest="a" * 64,
        )
        with self.assertRaises(ReviewInputError):
            execute_plan(
                changed,
                provider=provider,
                render=render,
                validate=lambda response, batch: response.text,
                tracker=tracker,
                budgets=budgets,
                prior=prior,
                revalidate_cached=lambda value, batch: True,
            )
        self.assertFalse(provider.calls)

    def test_cross_file_requirement_is_atomic_and_never_split_to_fit(self):
        bundle, _, resource, budgets, render = self.fixture()
        required = WorkRequirement(
            "cross-file", tuple(record.evidence_id for record in bundle.records)
        )
        plan = plan_work(
            "reassessment", bundle, (required,), budgets=budgets, render=render
        )
        self.assertFalse(plan.batches)
        self.assertEqual(
            plan.unprocessed, (("cross-file", "required-evidence-oversized"),)
        )

    def test_budget_change_changes_identity_and_cannot_execute_old_plan(self):
        bundle, requirements, resource, budgets, render = self.fixture()
        first = plan_work(
            "reassessment", bundle, requirements, budgets=budgets, render=render
        )
        changed = replace(budgets, max_total_output_bytes=1000)
        second = plan_work(
            "reassessment", bundle, requirements, budgets=changed, render=render
        )
        self.assertNotEqual(first.plan_id, second.plan_id)
        with self.assertRaises(ReviewInputError):
            execute_plan(
                first,
                provider=AssessingProvider(),
                render=render,
                validate=lambda response, batch: response.text,
                tracker=ResourceBudgetTracker(resource),
                budgets=changed,
            )

    def test_malformed_outputs_consume_correction_budget_and_remain_pending(self):
        bundle, requirements, resource, budgets, render = self.fixture()
        plan = plan_work(
            "reassessment",
            bundle,
            requirements,
            budgets=budgets,
            render=render,
            correction="Return strict JSON.",
        )

        class Provider:
            name = "fixture"
            model = "fixture"

            def __init__(self):
                self.calls = []

            def complete(self, request):
                self.calls.append(request)
                return ProviderResponse("malformed", self.name)

        provider = Provider()
        tracker = ResourceBudgetTracker(resource)

        def invalid(response, batch):
            raise ReviewInputError("invalid fixture")

        run = execute_plan(
            plan,
            provider=provider,
            render=render,
            validate=invalid,
            tracker=tracker,
            budgets=budgets,
            correction="Return strict JSON.",
        )
        self.assertFalse(run.completed)
        self.assertEqual(run.pending_ids, ("0", "1"))
        self.assertEqual(len(provider.calls), 2)
        self.assertEqual(tracker.structural_retries, 1)
        self.assertNotIn("malformed", provider.calls[-1].prompt)
        self.assertLessEqual(provider.calls[-1].timeout_seconds, 600)

    def test_mixed_repair_hard_stops_remain_funded_and_sanitized(self):
        from unittest.mock import Mock

        canary = "PRIVATE_DIAGNOSTIC_FROM_ADAPTER"

        class UnmappedCallLimitTracker(ResourceBudgetTracker):
            def admit_call(self, prompt: str) -> str | None:
                # Preserve normal accounting and admission. Replace only an
                # already-denied call's reason to exercise the log allowlist.
                reason = super().admit_call(prompt)
                return canary if reason == "provider_call_limit" else reason

        _, _, resource, budgets, _ = self.fixture()
        for kind, diagnostic, expected_stop, corrections in (
            ("untargeted", "invalid_provider_output", None, 1),
            ("retry", "invalid_provider_output", "structural_retry_limit", 1),
            ("time", "deadline_exceeded", "deadline_exceeded", 2),
            ("unknown", canary, "unknown_stop", 2),
        ):
            with self.subTest(kind=kind):
                budget = replace(
                    resource,
                    max_provider_calls=2 if kind == "unknown" else 4,
                    max_retry_attempts=1 if kind == "retry" else 2,
                )
                now = [0.0]
                tracker_type = (
                    UnmappedCallLimitTracker
                    if kind == "unknown"
                    else ResourceBudgetTracker
                )
                tracker = tracker_type(budget, monotonic=lambda: now[0])
                provider = Mock(spec=["name", "model", "complete"], model="fixture")
                provider.name = "fixture"
                provider.complete.return_value = ProviderResponse("{}", "fixture")

                def validate(response):
                    if tracker.provider_calls == 1:
                        raise ReviewInputError(
                            "scope request exceeds host-approved evidence"
                        )
                    if kind == "time":
                        now[0] += budget.timeout_ms / 1000 + 1
                    raise json.JSONDecodeError("synthetic", "", 0)

                with self.assertLogs("review_sensei.execution") as logs:
                    result = execute_call(
                        ProviderRequest(
                            prompt="test",
                            max_prompt_bytes=8192,
                            max_response_bytes=2048,
                        ),
                        provider=provider,
                        validate=validate,
                        tracker=tracker,
                        budgets=replace(budgets, resource_budget=budget),
                        correction="Return JSON.",
                        allow_mixed_scope_json_repair=kind != "untargeted",
                    )
                self.assertIsNone(result.value)
                self.assertEqual(result.diagnostic, diagnostic)
                self.assertEqual(provider.complete.call_count, 2)
                self.assertEqual(tracker.provider_calls, 2)
                self.assertEqual(tracker.structural_retries, corrections)
                if kind == "untargeted":
                    self.assertNotIn("targeted_repair_stopped", str(logs.output))
                    continue
                terminal = json.loads(
                    logs.output[-1].split("targeted_repair_stopped ", 1)[1]
                )
                self.assertEqual(
                    terminal,
                    {
                        "validation_reasons": [
                            "scope_request_out_of_scope",
                            "json_decode_error",
                        ],
                        "stopped_by": expected_stop,
                    },
                )
                self.assertNotIn(canary, str(logs.output))

    def test_deadline_and_total_prompt_budget_stop_before_dispatch(self):
        bundle, requirements, resource, budgets, render = self.fixture()

        class Provider:
            name = "fixture"
            model = "fixture"

            def complete(self, request):
                raise AssertionError("No dispatch is permitted")

        for timeout, batch_limit in ((0, 1000), (120000, 1)):
            with self.subTest(timeout=timeout, batch_limit=batch_limit):
                effective = replace(
                    budgets,
                    batch_prompt_bytes=batch_limit,
                    resource_budget=replace(resource, timeout_ms=timeout),
                )
                plan = plan_work(
                    "reassessment",
                    bundle,
                    requirements,
                    budgets=effective,
                    render=render,
                )
                run = execute_plan(
                    plan,
                    provider=Provider(),
                    render=render,
                    validate=lambda response, batch: response.text,
                    tracker=ResourceBudgetTracker(
                        replace(resource, timeout_ms=timeout)
                    ),
                    budgets=effective,
                )
                self.assertFalse(run.completed)
                self.assertEqual(run.pending_ids, ("0", "1"))

    def test_correction_context_uses_original_per_request_and_aggregate_limits(self):
        bundle, requirements, resource, budgets, render = self.fixture()

        class Provider:
            name = "fixture"
            model = "fixture"
            calls = 0

            def complete(self, request):
                self.calls += 1
                return ProviderResponse("{}", self.name, self.model)

        def invalid(*_args):
            raise ReviewFormatError("synthetic stage format failure")

        requested_correction = "Return strict JSON."
        witness = "a" * 64
        for per_request, batch_limit in ((48, 1024), (1024, 80)):
            with self.subTest(per_request=per_request, batch_limit=batch_limit):
                effective = replace(budgets, batch_prompt_bytes=batch_limit)

                def bounded_render(batch):
                    return replace(render(batch), max_prompt_bytes=per_request)

                plan = plan_work(
                    "reassessment",
                    bundle,
                    requirements[:1],
                    budgets=effective,
                    render=bounded_render,
                    correction=requested_correction,
                )
                provider = Provider()
                tracker = ResourceBudgetTracker(resource)
                with self.assertLogs("review_sensei.execution"):
                    result = execute_plan(
                        plan,
                        provider=provider,
                        render=bounded_render,
                        validate=invalid,
                        tracker=tracker,
                        budgets=effective,
                        correction=requested_correction,
                        correction_context=lambda _batch: witness,
                    )
                self.assertEqual(result.pending, (("0", "prompt_budget"),))
                self.assertEqual(provider.calls, 1)
                self.assertEqual(tracker.provider_calls, 1)
                self.assertEqual(tracker.structural_retries, 0)

    def test_cumulative_prompt_bytes_above_2mib_succeeds_within_call_and_batch_caps(
        self,
    ):
        resource = ResourceBudget.create(max_provider_calls=12)
        budgets = ReviewWorkBudgets(mode="unified").effective(
            limits=ReviewLimits(),
            resource=resource,
            mode="discovery",
        )
        # 10 batches * 240 KiB = 2.4 MiB (> legacy 2 MiB cumulative ceiling),
        # while each batch fits within the 256 KiB per-batch window and 12 calls.
        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        records = tuple(
            EvidenceRecord(f"f{i}.py", f"@@ -1 +1 @@\n-old\n+new{i}", snapshot)
            for i in range(10)
        )
        bundle = EvidenceBundle(snapshot, records)
        requirements = tuple(
            WorkRequirement(f"r{i}", (records[i].evidence_id,)) for i in range(10)
        )

        def large_render(batch):
            return ProviderRequest(
                prompt="x" * (240 * 1024 * len(batch.requirements)),
                model="fixture",
                max_prompt_bytes=budgets.batch_prompt_bytes,
                max_response_bytes=4096,
            )

        class LargeBatchProvider:
            name = "fixture"
            model = "fixture"

            def complete(self, _request):
                return ProviderResponse("{}", self.name, self.model)

        plan = plan_work(
            "discovery",
            bundle,
            requirements,
            budgets=budgets,
            render=large_render,
            max_batches=10,
        )
        self.assertEqual(len(plan.batches), 10)
        tracker = ResourceBudgetTracker(resource)
        run = execute_plan(
            plan,
            provider=LargeBatchProvider(),
            render=large_render,
            validate=lambda response, _batch: response.text,
            tracker=tracker,
            budgets=budgets,
        )
        self.assertEqual(len(run.completed), 10)
        self.assertEqual(run.pending, ())
        self.assertEqual(tracker.provider_calls, 10)
        self.assertGreater(tracker.prompt_bytes, 2 * 1024 * 1024)

    def test_correction_context_checks_wire_bytes_before_charging_retry(self):
        _, _, resource, budgets, _ = self.fixture()

        class Provider:
            name = "fixture"
            model = "fixture"

            def __init__(self):
                self.bodies = []

            def encode_request(self, request):
                return EncodedRequest(
                    self.name,
                    self.model,
                    "https://fixture.example/api",
                    json.dumps({"prompt": request.prompt}).encode("utf-8"),
                )

            @primary_wire_adapter
            def complete(self, request):
                self.bodies.append(
                    consume_transport(self.encode_request(request), 60)[0]
                )
                return ProviderResponse("{}", self.name, self.model)

        def invalid(_response):
            raise ReviewFormatError("synthetic stage format failure")

        provider = Provider()
        request = ProviderRequest(prompt="Review this.", max_prompt_bytes=80)
        correction = "Return JSON."
        witness = "Δ" * 21
        corrected = replace(
            request, prompt=f"{request.prompt}\n\n{correction}\n\n{witness}"
        )
        self.assertLess(len(corrected.prompt.encode("utf-8")), request.max_prompt_bytes)
        self.assertGreater(
            len(provider.encode_request(corrected).body), request.max_prompt_bytes
        )
        tracker = ResourceBudgetTracker(resource)
        with self.assertLogs("review_sensei.execution") as logs:
            result = execute_call(
                request,
                provider=provider,
                validate=invalid,
                tracker=tracker,
                budgets=replace(budgets, primary_wire_admission=True),
                correction=correction,
                correction_context=lambda: witness,
            )
        self.assertEqual(result.diagnostic, "prompt_budget")
        self.assertEqual(provider.bodies, [provider.encode_request(request).body])
        self.assertEqual(tracker.provider_calls, 1)
        self.assertEqual(tracker.structural_retries, 0)
        self.assertIn('"retrying":false', str(logs.output))

    def test_correction_respects_shared_route_even_without_extra_context(self):
        _, _, resource, budgets, _ = self.fixture()

        class Provider:
            name = "fixture"
            model = "fixture"

            def complete(self, request):
                return ProviderResponse("{}", self.name, self.model)

        def invalid(_response):
            raise ReviewFormatError("synthetic stage format failure")

        tracker = ResourceBudgetTracker(resource)
        tracker.request_window_bytes = 20
        with self.assertLogs("review_sensei.execution") as logs:
            result = execute_call(
                ProviderRequest(prompt="Review this.", max_prompt_bytes=100),
                provider=Provider(),
                validate=invalid,
                tracker=tracker,
                budgets=budgets,
                correction="Return JSON.",
            )
        self.assertEqual(result.diagnostic, "prompt_budget")
        self.assertEqual(tracker.provider_calls, 1)
        self.assertEqual(tracker.structural_retries, 0)
        self.assertIn('"retrying":false', str(logs.output))

    def fixture(self):
        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        records = tuple(
            EvidenceRecord(f"src/{name}.py", "@@ -1 +1 @@\n-old\n+new", snapshot)
            for name in ("a", "b")
        )
        bundle = EvidenceBundle(snapshot, records)
        requirements = tuple(
            WorkRequirement(str(index), (record.evidence_id,))
            for index, record in enumerate(records)
        )
        resource = ResourceBudget.create(max_provider_calls=2)
        budgets = ReviewWorkBudgets(mode="unified", batch_diff_bytes=40).effective(
            limits=ReviewLimits(), resource=resource, mode="reassessment"
        )

        def render(batch):
            return ProviderRequest(
                prompt="assess " + str(batch.requirement_ids),
                max_prompt_bytes=budgets.batch_prompt_bytes,
                max_response_bytes=budgets.batch_output_bytes,
            )

        return bundle, requirements, resource, budgets, render

    def test_same_planner_preserves_unprocessed_identities_and_deterministic_order(
        self,
    ):
        bundle, requirements, resource, budgets, render = self.fixture()
        first = plan_work(
            "reassessment", bundle, requirements, budgets=budgets, render=render
        )
        second = plan_work(
            "reassessment",
            bundle,
            tuple(reversed(requirements)),
            budgets=budgets,
            render=render,
        )
        self.assertEqual(first.plan_id, second.plan_id)
        self.assertEqual(
            [batch.requirement_ids for batch in first.batches], [("0",), ("1",)]
        )
        self.assertEqual(first.unprocessed, ())

    def test_transport_failures_consume_shared_call_budget_and_leave_later_work_pending(
        self,
    ):
        bundle, requirements, resource, budgets, render = self.fixture()
        plan = plan_work(
            "reassessment", bundle, requirements, budgets=budgets, render=render
        )

        class Provider:
            name = "fake"
            model = "fake"

            def __init__(self):
                self.calls = 0

            def complete(self, request):
                self.calls += 1
                if self.calls == 1:
                    raise ProviderError("temporary", transient=True)
                return ProviderResponse("{}", self.name, self.model)

        provider = Provider()
        tracker = ResourceBudgetTracker(resource, sleeper=lambda _: None)
        run = execute_plan(
            plan,
            provider=provider,
            render=render,
            validate=lambda response, batch: response.text,
            tracker=tracker,
            budgets=budgets,
        )
        self.assertEqual(provider.calls, 2)
        self.assertEqual(tracker.provider_calls, 2)
        self.assertEqual(len(run.completed), 1)
        self.assertEqual(run.pending_ids, ("1",))


HUMAN = "This path is intentionally local-only and rejects remote requests before transmitting data."


def large_patch(size):
    text = "return reject_remote_requests(data) " + "x" * size
    return "@@ -1 +1 @@\n-old\n+" + text


class AssessingProvider:
    name = "fixture"
    model = "fixture"

    def __init__(self):
        self.calls = []

    def complete(self, request):
        self.calls.append(request)
        value, _ = json.JSONDecoder().raw_decode(
            request.prompt[request.prompt.index('{"head_sha"') :]
        )
        decisions = [
            {
                "fingerprint": item["fingerprint"],
                "decision": "dismissed",
                "rationale": "The current file patch rejects remote requests before any transmission.",
                "human_evidence": "This path is intentionally local-only",
                "diff_evidence": "reject_remote_requests(data)",
            }
            for item in value["pending"]
        ]
        for decision, item in zip(decisions, value["pending"]):
            if "required_paths" in item:
                decision["related_diff_evidence"] = [
                    {"path": path, "excerpt": "reject_remote_requests(data)"}
                    for path in item["required_paths"]
                    if path != item["path"]
                ]
        return ProviderResponse(
            json.dumps(
                {"body": "Supported by the current evidence.", "assessments": decisions}
            ),
            self.name,
            self.model,
        )


class UnifiedAdaptersTests(unittest.TestCase):
    def test_twenty_five_obligations_reassess_across_batches_without_losing_inventory(
        self,
    ):
        pending, bundle = self.fixture((100,))
        pending = PendingHumanReview(
            pending.base_sha,
            tuple(
                replace(
                    pending.findings[0],
                    fingerprint=f"{i:064x}",
                    body=f"Distinct concern {i}: " + "x" * 2500,
                )
                for i in range(25)
            ),
        )
        provider = AssessingProvider()
        run = reassess(
            provider=provider,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        self.assertGreaterEqual(len(provider.calls), 2)
        self.assertEqual(len(run.reply.decisions), 25)
        self.assertFalse(pending.apply(run.reply.decisions).pending)
        validate_work(
            run,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
        )

    def test_citation_failure_has_no_semantic_correction_retry(self):
        pending, bundle = self.fixture((100,))

        class Provider(AssessingProvider):
            def complete(self, request):
                response = super().complete(request)
                payload = json.loads(response.text)
                payload["assessments"][0]["diff_evidence"] = (
                    "invented unsupported quote"
                )
                return ProviderResponse(json.dumps(payload), self.name)

        provider = Provider()
        run = reassess(
            provider=provider,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        self.assertEqual(len(provider.calls), 1)
        self.assertFalse(run.execution.completed)
        self.assertEqual(pending.apply(run.reply.decisions), pending)

    def test_invalid_json_gets_one_bounded_structural_correction(self):
        pending, bundle = self.fixture((100,))

        class Provider(AssessingProvider):
            def complete(self, request):
                if not self.calls:
                    self.calls.append(request)
                    return ProviderResponse("{", self.name)
                return super().complete(request)

        provider = Provider()
        run = reassess(
            provider=provider,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        self.assertEqual(len(provider.calls), 2)
        self.assertFalse(pending.apply(run.reply.decisions).pending)

    def test_v2_cross_file_inventory_keeps_exact_identity_and_complete_group(self):
        pending, bundle = self.fixture((100, 100))
        finding = replace(
            pending.findings[0],
            required_paths=tuple(record.path for record in bundle.records),
        )
        pending = PendingHumanReview(pending.base_sha, (finding,))
        self.assertEqual(PendingHumanReview.from_dict(pending.to_dict()), pending)
        self.assertEqual(pending.to_dict()["schema_version"], "2")
        provider = AssessingProvider()
        run = reassess(
            provider=provider,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        self.assertFalse(pending.apply(run.reply.decisions).pending)
        self.assertEqual(run.reply.decisions[0].fingerprint, finding.fingerprint)
        self.assertEqual(len(run.execution.completed[0].batch.records), 2)
        self.assertEqual(len(run.reply.decisions[0].related_diff_evidence), 1)

    def test_one_finding_admits_five_and_eight_complete_required_files(self):
        for count in (5, 8):
            with self.subTest(required_files=count):
                pending, bundle = self.fixture((100,) * count)
                finding = replace(
                    pending.findings[0],
                    required_paths=tuple(record.path for record in bundle.records),
                )
                pending = PendingHumanReview(pending.base_sha, (finding,))
                provider = AssessingProvider()
                run = reassess(
                    provider=provider,
                    pending=pending,
                    bundle=bundle,
                    source_body=HUMAN,
                    authority_digest="f" * 64,
                    work_budgets=ReviewWorkBudgets(mode="unified"),
                )
                self.assertEqual(len(provider.calls), 1)
                self.assertFalse(run.execution.pending)
                self.assertFalse(pending.apply(run.reply.decisions).pending)
                self.assertEqual(
                    run.execution.completed[0].batch.records, bundle.records
                )
                self.assertEqual(
                    len(run.reply.decisions[0].related_diff_evidence), count - 1
                )

    def test_two_findings_share_eight_complete_files_in_one_batch(self):
        pending, bundle = self.fixture((100,) * 8)
        paths = tuple(record.path for record in bundle.records)
        pending = PendingHumanReview(
            pending.base_sha,
            tuple(replace(item, required_paths=paths) for item in pending.findings[:2]),
        )
        provider = AssessingProvider()
        run = reassess(
            provider=provider,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        self.assertEqual(len(provider.calls), 1)
        self.assertEqual(len(run.reply.decisions), 2)
        self.assertFalse(pending.apply(run.reply.decisions).pending)
        self.assertEqual(run.execution.completed[0].batch.records, bundle.records)
        self.assertTrue(
            all(len(item.related_diff_evidence) == 7 for item in run.reply.decisions)
        )

    def test_cross_file_groups_remain_pending_on_actual_diff_or_prompt_overflow(self):
        for limit in ("diff", "prompt"):
            with self.subTest(limit=limit):
                size = 100 if limit == "diff" else 40000
                pending, bundle = self.fixture((size,) * 8)
                finding = replace(
                    pending.findings[0],
                    required_paths=tuple(record.path for record in bundle.records),
                )
                pending = PendingHumanReview(pending.base_sha, (finding,))
                work_budgets = ReviewWorkBudgets(
                    mode="unified", batch_diff_bytes=512 if limit == "diff" else 524288
                )
                diff_bytes = len(
                    "\n".join(
                        f"path={record.path}\n{record.patch}"
                        for record in bundle.records
                    ).encode("utf-8")
                )
                if limit == "diff":
                    self.assertGreater(diff_bytes, work_budgets.batch_diff_bytes)
                    self.assertLess(diff_bytes, MIN_PROMPT_BYTES)
                else:
                    self.assertGreater(diff_bytes, MIN_PROMPT_BYTES)
                    self.assertLess(diff_bytes, work_budgets.batch_diff_bytes)
                self.assertTrue(all(record.complete for record in bundle.records))
                provider = AssessingProvider()
                run = reassess(
                    provider=provider,
                    pending=pending,
                    bundle=bundle,
                    source_body=HUMAN,
                    authority_digest="f" * 64,
                    work_budgets=work_budgets,
                )
                self.assertFalse(provider.calls)
                self.assertFalse(run.execution.completed)
                self.assertEqual(
                    run.execution.pending,
                    ((finding.fingerprint, "required-evidence-oversized"),),
                )
                self.assertEqual(pending.apply(run.reply.decisions), pending)

    def test_shared_cross_file_batches_have_stable_coverage_and_keep_call_limit(self):
        pending, bundle = self.fixture((100,) * 8)
        paths = tuple(record.path for record in bundle.records)
        findings = tuple(
            replace(item, required_paths=paths) for item in pending.findings[:7]
        )
        for calls in (1, 2):
            with self.subTest(max_provider_calls=calls):
                plans = []
                for ordered in (findings, tuple(reversed(findings))):
                    inventory = PendingHumanReview(pending.base_sha, ordered)
                    provider = AssessingProvider()
                    run = reassess(
                        provider=provider,
                        pending=inventory,
                        bundle=bundle,
                        source_body=HUMAN,
                        authority_digest="f" * 64,
                        work_budgets=ReviewWorkBudgets(mode="unified"),
                        tracker=ResourceBudgetTracker(
                            ResourceBudget.create(max_provider_calls=calls)
                        ),
                    )
                    plans.append(run.execution.plan)
                    self.assertEqual(len(provider.calls), calls)
                    self.assertEqual(
                        [
                            len(item.batch.requirements)
                            for item in run.execution.completed
                        ],
                        [4] if calls == 1 else [4, 3],
                    )
                    self.assertTrue(
                        all(
                            item.batch.records == bundle.records
                            for item in run.execution.completed
                        )
                    )
                    addressed = {item.fingerprint for item in run.reply.decisions}
                    retained = set(run.execution.pending_ids)
                    expected = {item.fingerprint for item in findings}
                    self.assertFalse(addressed & retained)
                    self.assertEqual(addressed | retained, expected)
                    self.assertEqual(len(addressed), 4 if calls == 1 else 7)
                    self.assertEqual(
                        {
                            item.fingerprint
                            for item in inventory.apply(run.reply.decisions).pending
                        },
                        retained,
                    )
                    self.assertTrue(
                        all(
                            reason == "provider-call-budget"
                            for _, reason in run.execution.pending
                        )
                    )
                self.assertEqual(plans[0].plan_id, plans[1].plan_id)
                self.assertEqual(
                    [batch.batch_id for batch in plans[0].batches],
                    [batch.batch_id for batch in plans[1].batches],
                )

    def test_cross_file_citations_and_all_complete_files_are_mandatory(self):
        for missing in ("patch", "citation"):
            with self.subTest(missing=missing):
                pending, bundle = self.fixture((100, 100))
                finding = replace(
                    pending.findings[0],
                    required_paths=tuple(record.path for record in bundle.records),
                )
                pending = PendingHumanReview(pending.base_sha, (finding,))
                if missing == "patch":
                    bundle = EvidenceBundle(bundle.snapshot, bundle.records[:1])

                class Provider(AssessingProvider):
                    def complete(self, request):
                        response = super().complete(request)
                        payload = json.loads(response.text)
                        for decision in payload["assessments"]:
                            decision.pop("related_diff_evidence", None)
                        return ProviderResponse(json.dumps(payload), self.name)

                provider = Provider()
                run = reassess(
                    provider=provider,
                    pending=pending,
                    bundle=bundle,
                    source_body=HUMAN,
                    authority_digest="f" * 64,
                    work_budgets=ReviewWorkBudgets(mode="unified"),
                )
                self.assertEqual(
                    pending.apply(run.reply.decisions).pending, pending.pending
                )
                self.assertFalse(run.execution.completed)

    def test_reassessment_sizes_complete_decisions_without_a_four_finding_ceiling(self):
        pending, bundle = self.fixture((100,) * 9)
        configured = parse_configuration_text("""schema: 1
advanced:
  review_work:
    mode: unified
    assessment_planning_tokens: 5000
    assessment_framing_tokens: 256
    assessment_tokens_per_finding: 512
""")
        for wire in (None, 8192):
            with self.subTest(wire=wire):
                provider = AssessingProvider()
                provider.max_output_tokens = wire
                run = reassess(
                    provider=provider,
                    pending=pending,
                    bundle=bundle,
                    source_body=HUMAN,
                    authority_digest="f" * 64,
                    work_budgets=configured.advanced.review_work,
                )
                self.assertEqual(len(provider.calls), 1)
                self.assertEqual(provider.calls[0].max_output_tokens, wire)
                self.assertEqual(len(run.reply.decisions), 9)
                self.assertFalse(run.execution.pending_ids)

    def test_one_complete_assessment_must_fit_before_any_dispatch(self):
        pending, bundle = self.fixture((100,))
        for tokens, response_bytes in ((767, 16384), (8192, 100)):
            with self.subTest(tokens=tokens, response_bytes=response_bytes):
                provider = AssessingProvider()
                provider.max_output_tokens = tokens
                run = reassess(
                    provider=provider,
                    pending=pending,
                    bundle=bundle,
                    source_body=HUMAN,
                    authority_digest="f" * 64,
                    work_budgets=ReviewWorkBudgets(
                        mode="unified", max_total_output_bytes=response_bytes
                    ),
                )
                self.assertFalse(provider.calls)
                self.assertEqual(
                    run.execution.pending,
                    ((pending.pending[0].fingerprint, "assessment-output-budget"),),
                )

    def test_configured_output_cap_reduces_finding_batch_size(self):
        pending, bundle = self.fixture((100,) * 5)
        provider = AssessingProvider()
        provider.max_output_tokens = 2048
        run = reassess(
            provider=provider,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        self.assertEqual(
            [len(batch.batch.requirements) for batch in run.execution.completed], [3, 2]
        )
        self.assertTrue(
            all(request.max_output_tokens == 2048 for request in provider.calls)
        )

    def test_complete_hunk_with_missing_later_changes_is_incomplete(self):
        pending, bundle = self.fixture((100,))
        truncated = replace(
            bundle.records[0], expected_additions=2, expected_deletions=2
        )
        bundle = EvidenceBundle(bundle.snapshot, (truncated,))
        provider = AssessingProvider()
        run = reassess(
            provider=provider,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        self.assertFalse(provider.calls)
        self.assertEqual(pending.apply(run.reply.decisions).pending, pending.pending)

    def test_transport_enumeration_failure_keeps_all_findings_pending(self):
        pending, bundle = self.fixture((100,))
        bundle = EvidenceBundle(bundle.snapshot, (), enumeration_complete=False)
        provider = AssessingProvider()
        run = reassess(
            provider=provider,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        self.assertFalse(provider.calls)
        self.assertEqual(run.execution.pending_ids, (pending.findings[0].fingerprint,))

    def fixture(self, sizes):
        snapshot = EvidenceSnapshot("owner/repo", 1, "a" * 40, "b" * 40)
        records = tuple(
            EvidenceRecord(f"src/{index}.py", large_patch(size), snapshot)
            for index, size in enumerate(sizes)
        )
        pending = PendingHumanReview(
            snapshot.base_sha,
            tuple(
                HumanReviewFinding(
                    f"{index:064x}", record.path, "Confirm local-only behavior."
                )
                for index, record in enumerate(records)
            ),
        )
        return pending, EvidenceBundle(snapshot, records)

    def test_77_kib_and_more_than_128_kib_use_complete_file_batches(self):
        for sizes in ((8500,) * 9, (17000,) * 9):
            with self.subTest(sizes=sizes):
                pending, bundle = self.fixture(sizes)
                provider = AssessingProvider()
                run = reassess(
                    provider=provider,
                    pending=pending,
                    bundle=bundle,
                    source_body=HUMAN,
                    authority_digest="f" * 64,
                    work_budgets=ReviewWorkBudgets(mode="unified"),
                )
                self.assertGreater(len(provider.calls), 1)
                self.assertFalse(run.execution.pending)
                self.assertFalse(pending.apply(run.reply.decisions).pending)
                self.assertTrue(
                    all(
                        len(call.prompt.encode()) <= MIN_PROMPT_BYTES
                        for call in provider.calls
                    )
                )
                for batch in run.execution.completed:
                    self.assertTrue(
                        all(record.complete for record in batch.batch.records)
                    )

    def test_oversized_single_file_does_not_clear_that_finding(self):
        pending, bundle = self.fixture((300000, 500))
        provider = AssessingProvider()
        run = reassess(
            provider=provider,
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        self.assertEqual(run.execution.pending_ids, (pending.findings[0].fingerprint,))
        self.assertEqual(
            pending.apply(run.reply.decisions).pending, (pending.findings[0],)
        )
        self.assertEqual(len(provider.calls), 1)

    def test_publisher_validation_rejects_changed_snapshot_and_decision_tampering(self):
        pending, bundle = self.fixture((100,))
        run = reassess(
            provider=AssessingProvider(),
            pending=pending,
            bundle=bundle,
            source_body=HUMAN,
            authority_digest="f" * 64,
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        for body, authority in ((HUMAN + " edited", "a" * 64), (HUMAN, "a" * 64)):
            with self.assertRaises(ReviewInputError):
                validate_work(
                    run,
                    pending=pending,
                    bundle=bundle,
                    source_body=body,
                    authority_digest=authority,
                )
        tampered = replace(run, reply=replace(run.reply, decisions=()))
        with self.assertRaises(ReviewInputError):
            validate_work(
                tampered,
                pending=pending,
                bundle=bundle,
                source_body=HUMAN,
                authority_digest="f" * 64,
            )

    def test_discovery_uses_shared_batches_and_reports_unprocessed_files(self):
        pending, bundle = self.fixture((100, 100))

        class Provider:
            name = "fixture"
            model = "fixture"

            def __init__(self):
                self.calls = []

            def complete(self, request):
                self.calls.append(request)
                return ProviderResponse(
                    '{"summary":"Reviewed.","comments":[]}', self.name, self.model
                )

        provider = Provider()
        stage = Stage(
            name="review",
            prompt_template="Review {diff}",
            outputs=("summary", "comments"),
        )
        service = ReviewService(
            provider,
            stages=(stage,),
            budget=ResourceBudget.create(max_provider_calls=1),
            work_budgets=ReviewWorkBudgets(mode="unified", batch_diff_bytes=300),
        )
        request = ReviewRequest(
            diff="".join(record.diff for record in bundle.records),
            base_sha=bundle.snapshot.base_sha,
            head_sha=bundle.snapshot.head_sha,
        )
        run = service.run(request)
        self.assertEqual(len(provider.calls), 1)
        self.assertEqual(run.outcome.status, "partial")
        self.assertFalse(run.result.coverage.fully_reviewed)

    def test_discovery_splits_exhaustive_hunks_but_not_oversized_hunk(self):
        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        patch = (
            "@@ -1 +1 @@\n-old\n+" + "a" * 100 + "\n@@ -3 +3 @@\n-old\n+" + "b" * 100
        )
        record = EvidenceRecord("src/a.py", patch, snapshot)

        class Provider:
            name = "fixture"
            model = "fixture"

            def complete(self, request):
                return ProviderResponse(
                    '{"summary":"Reviewed.","comments":[]}', self.name
                )

        stage = Stage(
            name="review",
            prompt_template="Review {diff}",
            outputs=("summary", "comments"),
        )
        service = ReviewService(
            Provider(),
            stages=(stage,),
            work_budgets=ReviewWorkBudgets(mode="unified", batch_diff_bytes=250),
        )
        run = service.run(ReviewRequest(diff=record.diff))
        self.assertEqual(run.outcome.provider_calls, 2)
        self.assertEqual(run.outcome.status, "reviewed")
        self.assertTrue(run.result.coverage.fully_reviewed)


class InvalidProviderOutputDiagnosticTests(unittest.TestCase):
    @staticmethod
    def _wrapped_comment_error(cause: BaseException) -> ReviewFormatError:
        try:
            try:
                raise cause
            except BaseException as exc:
                raise ReviewFormatError("comment 0 has an invalid shape") from exc
        except ReviewFormatError as wrapped:
            return wrapped

    def test_classifier_maps_fixed_vocabulary_and_redacts_unknown_messages(self):
        cases = [
            (
                "output_validation",
                False,
                json.JSONDecodeError("Expecting value", "bad", 0),
                "json_decode_error",
            ),
            (
                "output_validation",
                True,
                json.JSONDecodeError("Expecting value", "```json", 0),
                "json_decode_fenced",
            ),
            (
                "output_validation",
                False,
                ReviewFormatError("discovery output fields are invalid"),
                "unexpected_top_level_fields",
            ),
            (
                "output_validation",
                False,
                self._wrapped_comment_error(KeyError("path")),
                "comment_missing_required_field",
            ),
            (
                "output_validation",
                False,
                self._wrapped_comment_error(
                    ReviewInputError("file-level comments must omit line")
                ),
                "comment_file_has_line",
            ),
            (
                "output_validation",
                False,
                self._wrapped_comment_error(
                    ReviewInputError("comment severity must be a non-empty string")
                ),
                "comment_empty_optional_field",
            ),
            (
                "output_validation",
                False,
                self._wrapped_comment_error(
                    ReviewInputError("comment line must be a positive integer")
                ),
                "comment_invalid_line",
            ),
            (
                "output_validation",
                False,
                self._wrapped_comment_error(
                    ReviewInputError("comment body must be a non-empty string")
                ),
                "comment_empty_body",
            ),
            (
                "output_validation",
                False,
                ReviewFormatError(
                    "[review] provider response must contain a non-empty summary"
                ),
                "empty_summary",
            ),
            (
                "output_validation",
                False,
                ReviewFormatError(
                    "[review] comment 0 uses a category that is not declared by the stage"
                ),
                "comment_undeclared_category",
            ),
            (
                "output_validation",
                False,
                ReviewInputError("scope request exceeds host-approved evidence"),
                "scope_request_out_of_scope",
            ),
            (
                "output_validation",
                False,
                ReviewInputError("scope request fields are invalid"),
                "scope_request_fields_invalid",
            ),
            (
                "output_validation",
                False,
                ReviewInputError("scope request array is invalid"),
                "scope_request_array_invalid",
            ),
            (
                "output_validation",
                False,
                ReviewInputError("scope expansion wave exhausted"),
                "scope_expansion_exhausted",
            ),
            (
                "response_bounds",
                False,
                ReviewInputError("provider response must be non-empty"),
                "response_empty",
            ),
            (
                "response_bounds",
                False,
                ReviewInputError("provider response exceeds the configured size limit"),
                "response_oversized",
            ),
            (
                "response_bounds",
                False,
                ReviewInputError("provider response must be valid UTF-8"),
                "response_invalid_utf8",
            ),
            (
                "response_bounds",
                False,
                ReviewInputError("provider response must be a string"),
                "response_not_string",
            ),
            (
                "provider_complete",
                False,
                ReviewFormatError("synthetic adapter format error"),
                "provider_complete_format_error",
            ),
            (
                "provider_complete",
                False,
                ReviewInputError("synthetic adapter input error"),
                "provider_complete_input_error",
            ),
            (
                "provider_response_type",
                False,
                TypeError("wrong"),
                "provider_response_not_object",
            ),
            (
                "finalize_result",
                False,
                ReviewInputError("summary exceeds max_summary_bytes"),
                "finalize_result_input_error",
            ),
            (
                "output_validation",
                False,
                ValueError("SYNTHETIC_SECRET_VALUE /private/source/path raw prose"),
                "unrecognized_validation_error",
            ),
        ]
        for stage, fenced, exc, expected in cases:
            with self.subTest(stage=stage, fenced=fenced, expected=expected):
                reason = classify_invalid_provider_output(
                    exc, stage=stage, fenced_response=fenced
                )
                self.assertEqual(reason, expected)
                self.assertIn(reason, INVALID_PROVIDER_OUTPUT_REASONS)
                self.assertNotIn("SYNTHETIC_SECRET_VALUE", reason)
                self.assertNotIn("/private/source/path", reason)

    def _parse_diagnostic_logs(self, output: list[str]) -> list[dict[str, object]]:
        records: list[dict[str, object]] = []
        prefix = "review-sensei: invalid_provider_output "
        for line in output:
            idx = line.find(prefix)
            if idx != -1:
                records.append(json.loads(line[idx + len(prefix) :]))
        return records

    @staticmethod
    def _run_discovery(text: str, *, budget: ResourceBudget | None = None):
        class Provider:
            name = "fixture"
            model = "fixture"

            def complete(self, request: ProviderRequest) -> ProviderResponse:
                return ProviderResponse(text, self.name, self.model)

        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        record = EvidenceRecord(
            "src/app.py", "@@ -1 +1,2 @@\n keep\n+return value", snapshot
        )
        service = ReviewService(
            Provider(), work_budgets=ReviewWorkBudgets(mode="unified")
        )
        return service.run(ReviewRequest(diff=record.diff), budget=budget)

    def test_unified_discovery_accepts_only_a_complete_json_fence(self):
        payload = json.dumps(
            {
                "summary": "Checked.",
                "comments": [
                    {
                        "path": "src/app.py",
                        "line": 2,
                        "body": "Preserve Ω and \u2028 here.",
                    }
                ],
            },
            ensure_ascii=False,
        )
        for opener, newline in (("```json", "\n"), ("```", "\r\n")):
            with self.subTest(opener=opener):
                text = newline.join((opener, payload, "```"))
                with self.assertNoLogs("review_sensei.execution", level="WARNING"):
                    run = self._run_discovery(text)
                self.assertEqual(run.outcome.status, "reviewed")
                self.assertEqual(run.outcome.provider_calls, 1)
                self.assertEqual(run.outcome.structural_retries, 0)
                self.assertEqual(run.outcome.response_bytes, len(text.encode()))
                self.assertEqual(
                    [c.body for c in run.result.comments],
                    ["Preserve Ω and \u2028 here."],
                )

    def test_discovery_counts_the_fence_against_response_limit(self):
        text = '```json\n{"summary":"Checked.","comments":[]}\n```'
        with self.assertLogs("review_sensei.execution") as logs:
            run = self._run_discovery(
                text,
                budget=ResourceBudget.create(max_output_bytes=len(text.encode()) - 1),
            )
        self.assertEqual(run.outcome.status, "partial")
        self.assertEqual(run.outcome.provider_calls, 1)
        self.assertEqual(run.outcome.response_bytes, len(text.encode()))
        self.assertIn('"reason":"response_oversized"', str(logs.output))

    def test_discovery_fences_do_not_bypass_json_or_stage_validation(self):
        data = '{"summary":"SYNTHETIC_MARKER","comments":[]}'
        fenced = f"```json\n{data}\n```"
        for text, reason in (
            (f"```json\n{data}", "json_decode_fenced"),
            (f"```text\n{data}\n```", "json_decode_fenced"),
            (f"```json extra\n{data}\n```", "json_decode_fenced"),
            (f"{fenced}\ntrailer", "json_decode_fenced"),
            (f"prose\n{fenced}", "json_decode_error"),
            (f"{fenced}\n{fenced}", "json_decode_fenced"),
            (f"```json\n{data}{data}\n```", "json_decode_fenced"),
            (f"```json\n[{data}]\n```", "non_object_json"),
            ('```json\n{"summary":"x","summary":"y"}\n```', "json_decode_fenced"),
            ('```json\n{"summary":NaN}\n```', "json_decode_fenced"),
            (
                '```json\n{"summary":"SYNTHETIC_MARKER","extra":true}\n```',
                "unexpected_top_level_fields",
            ),
            (
                '```json\n{"summary":"SYNTHETIC_MARKER","comments":{}}\n```',
                "comments_not_array",
            ),
            (
                '```json\n{"summary":"SYNTHETIC_MARKER","context_requests":{}}\n```',
                "scope_request_array_invalid",
            ),
        ):
            with self.subTest(reason=reason, text=text):
                with self.assertLogs(
                    "review_sensei.execution", level="WARNING"
                ) as logs:
                    run = self._run_discovery(text)
                self.assertEqual(run.outcome.status, "partial")
                self.assertFalse(run.result.coverage.fully_reviewed)
                self.assertNotIn("SYNTHETIC_MARKER", str(logs.output))
                records = self._parse_diagnostic_logs(logs.output)
                self.assertEqual(
                    [r["reason"] for r in records],
                    [reason] * run.outcome.provider_calls,
                )
                self.assertEqual(
                    run.outcome.provider_calls,
                    1 if reason == "scope_request_array_invalid" else 4,
                )

    def test_discovery_logs_sanitized_retry_and_terminal_validation_reasons(self):
        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        record = EvidenceRecord("src/a.py", "@@ -1 +1 @@\n-old\n+new", snapshot)
        fenced_payload = (
            '```json\n{"summary":"SYNTHETIC_FENCED_MARKER","comments":[],}\n```'
        )
        file_line_zero_payload = json.dumps(
            {
                "summary": "SYNTHETIC_FILE_MARKER",
                "comments": [
                    {
                        "path": "src/a.py",
                        "side": "FILE",
                        "line": 0,
                        "body": "SYNTHETIC_BODY_MARKER",
                    }
                ],
            }
        )

        class Provider:
            name = "fixture"
            model = "fixture"

            def __init__(self) -> None:
                self.calls = 0

            def complete(self, request):
                self.calls += 1
                text = fenced_payload if self.calls == 1 else file_line_zero_payload
                return ProviderResponse(text, self.name, self.model)

        service = ReviewService(
            Provider(),
            stages=(
                Stage(
                    name="review",
                    prompt_template="Review {diff}",
                    outputs=("summary", "comments"),
                ),
            ),
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        with self.assertLogs("review_sensei.execution", level="WARNING") as captured:
            run = service.run(ReviewRequest(diff=record.diff))

        self.assertEqual(run.outcome.status, "partial")
        self.assertEqual(run.outcome.diagnostic, "partial_coverage")
        self.assertEqual(run.outcome.provider_calls, 4)
        self.assertEqual(run.outcome.structural_retries, 3)
        self.assertFalse(run.result.coverage.fully_reviewed)
        self.assertIn("invalid_provider_output", run.result.summary)

        parsed = self._parse_diagnostic_logs(captured.output)
        self.assertEqual(len(parsed), 4)
        self.assertEqual(
            parsed[0],
            {
                "call": 1,
                "reason": "json_decode_fenced",
                "repairable": True,
                "response_bytes": len(fenced_payload.encode("utf-8")),
                "retrying": True,
                "stage": "output_validation",
            },
        )
        for call in (2, 3, 4):
            self.assertEqual(
                parsed[call - 1],
                {
                    "call": call,
                    "reason": "comment_file_has_line",
                    "repairable": True,
                    "response_bytes": len(file_line_zero_payload.encode("utf-8")),
                    "retrying": call < 4,
                    "stage": "output_validation",
                },
            )
        joined = "\n".join(captured.output)
        for canary in (
            "SYNTHETIC_FENCED_MARKER",
            "SYNTHETIC_FILE_MARKER",
            "SYNTHETIC_BODY_MARKER",
            "src/a.py",
        ):
            self.assertNotIn(canary, joined)

    def test_discovery_logs_non_repairable_context_request_without_retry(self):
        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        record = EvidenceRecord("src/a.py", "@@ -1 +1 @@\n-old\n+new", snapshot)
        out_of_scope_payload = json.dumps(
            {
                "summary": "Reviewed.",
                "comments": [],
                "context_requests": [
                    {
                        "reference": "src/a.py",
                        "kind": "discovery",
                        "required_paths": ["src/PRIVATE_OTHER_PATH.py"],
                        "reason": "SYNTHETIC_SCOPE_REASON",
                    }
                ],
            }
        )

        class Provider:
            name = "fixture"
            model = "fixture"

            def complete(self, request):
                return ProviderResponse(out_of_scope_payload, self.name, self.model)

        service = ReviewService(
            Provider(),
            stages=(
                Stage(
                    name="review",
                    prompt_template="Review {diff}",
                    outputs=("summary", "comments"),
                ),
            ),
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        with self.assertLogs("review_sensei.execution", level="WARNING") as captured:
            run = service.run(ReviewRequest(diff=record.diff))

        self.assertEqual(run.outcome.status, "partial")
        self.assertEqual(run.outcome.diagnostic, "partial_coverage")
        self.assertEqual(run.outcome.provider_calls, 1)
        self.assertEqual(run.outcome.structural_retries, 0)
        self.assertFalse(run.result.coverage.fully_reviewed)
        self.assertIn("invalid_provider_output", run.result.summary)

        parsed = self._parse_diagnostic_logs(captured.output)
        self.assertEqual(
            parsed,
            [
                {
                    "call": 1,
                    "reason": "scope_request_out_of_scope",
                    "repairable": False,
                    "response_bytes": len(out_of_scope_payload.encode("utf-8")),
                    "retrying": False,
                    "scope_denial": "required_path_ineligible",
                    "stage": "output_validation",
                }
            ],
        )
        joined = "\n".join(captured.output)
        for canary in (
            "PRIVATE_OTHER_PATH",
            "SYNTHETIC_SCOPE_REASON",
            "src/a.py",
        ):
            self.assertNotIn(canary, joined)

    def test_discovery_logs_finalize_result_diagnostic_on_summary_limit(self):
        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        record = EvidenceRecord("src/a.py", "@@ -1 +1 @@\n-old\n+new", snapshot)

        class Provider:
            name = "fixture"
            model = "fixture"

            def complete(self, request):
                return ProviderResponse(
                    '{"summary":"SYNTHETIC_SUMMARY_MARKER","comments":[]}',
                    self.name,
                    self.model,
                )

        service = ReviewService(
            Provider(),
            stages=(
                Stage(
                    name="review",
                    prompt_template="Review {diff}",
                    outputs=("summary", "comments"),
                ),
            ),
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        with self.assertLogs("review_sensei.execution", level="WARNING") as captured:
            run = service.run(
                ReviewRequest(
                    diff=record.diff,
                    limits=ReviewLimits(max_summary_bytes=16),
                )
            )

        self.assertEqual(run.outcome.status, "provider_failed")
        self.assertEqual(run.outcome.diagnostic, "invalid_provider_output")
        self.assertEqual(run.outcome.provider_calls, 1)
        parsed = self._parse_diagnostic_logs(captured.output)
        self.assertEqual(
            parsed,
            [
                {
                    "call": 1,
                    "reason": "finalize_result_input_error",
                    "repairable": False,
                    "response_bytes": None,
                    "retrying": False,
                    "stage": "finalize_result",
                }
            ],
        )
        joined = "\n".join(captured.output)
        self.assertNotIn("SYNTHETIC_SUMMARY_MARKER", joined)
        self.assertNotIn("src/a.py", joined)

    def test_execute_plan_logs_provider_complete_and_response_type_diagnostics(self):
        snapshot = EvidenceSnapshot(base_sha="a" * 40, head_sha="b" * 40)
        record = EvidenceRecord("src/a.py", "@@ -1 +1 @@\n-old\n+new", snapshot)
        bundle = EvidenceBundle(snapshot, (record,))
        requirements = (WorkRequirement("0", (record.evidence_id,)),)
        resource = ResourceBudget.create()
        budgets = ReviewWorkBudgets(mode="unified").effective(
            limits=ReviewLimits(),
            resource=resource,
            mode="reassessment",
        )

        def render(batch):
            return ProviderRequest(
                prompt="assess " + str(batch.requirement_ids),
                max_prompt_bytes=budgets.batch_prompt_bytes,
                max_response_bytes=budgets.batch_output_bytes,
            )

        plan = plan_work(
            "reassessment",
            bundle,
            requirements,
            budgets=budgets,
            render=render,
            authority_digest="f" * 64,
        )

        class RaisingProvider:
            name = "fixture"
            model = "fixture"

            def complete(self, request):
                raise ReviewFormatError("SYNTHETIC_ADAPTER_SECRET")

        with self.assertLogs("review_sensei.execution", level="WARNING") as captured:
            raised = execute_plan(
                plan,
                provider=RaisingProvider(),
                render=render,
                validate=lambda response, batch: response.text,
                tracker=ResourceBudgetTracker(resource),
                budgets=budgets,
            )
        self.assertEqual(raised.pending, (("0", "invalid_provider_output"),))
        self.assertEqual(
            self._parse_diagnostic_logs(captured.output),
            [
                {
                    "call": 1,
                    "reason": "provider_complete_format_error",
                    "repairable": False,
                    "response_bytes": None,
                    "retrying": False,
                    "stage": "provider_complete",
                }
            ],
        )
        self.assertNotIn("SYNTHETIC_ADAPTER_SECRET", "\n".join(captured.output))

        class WrongTypeProvider:
            name = "fixture"
            model = "fixture"

            def complete(self, request):
                return "SYNTHETIC_RAW_STRING"

        with self.assertLogs("review_sensei.execution", level="WARNING") as captured:
            wrong_type = execute_plan(
                plan,
                provider=WrongTypeProvider(),
                render=render,
                validate=lambda response, batch: response.text,
                tracker=ResourceBudgetTracker(resource),
                budgets=budgets,
            )
        self.assertEqual(wrong_type.pending, (("0", "invalid_provider_output"),))
        self.assertEqual(
            self._parse_diagnostic_logs(captured.output),
            [
                {
                    "call": 1,
                    "reason": "provider_response_not_object",
                    "repairable": False,
                    "response_bytes": None,
                    "retrying": False,
                    "stage": "provider_response_type",
                }
            ],
        )
        self.assertNotIn("SYNTHETIC_RAW_STRING", "\n".join(captured.output))


if __name__ == "__main__":
    unittest.main()
