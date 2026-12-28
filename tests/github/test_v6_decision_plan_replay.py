"""Decision-only historical sizing, using synthetic locally owned receipts."""

from __future__ import annotations

import unittest
from dataclasses import replace
from unittest.mock import Mock

from review_sensei_github.v6_batch_usage import BatchAccounting, BatchUsage
from review_sensei_github.v6_finding_history import PriorFinding
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    finalize_v6_fresh_analysis_result,
    serialize_v6_finding,
)
from review_sensei_github.v6_recovery_engine.decision_plan_replay import (
    decision_plan_replay,
)
from review_sensei_github.v6_recovery_engine.ledger_window import _CollectedLedger
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    CompletionReceiptRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    record_to_dict,
)

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult
from tests.github.test_v6_remaining_review import (
    BASE_SHA,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    _build_three_batch_fixture,
    _make_batch_plan,
)


class TestDecisionPlanReplay(unittest.TestCase):
    def setUp(self):
        self._fixture(1)

    def _fixture(self, count):
        policy, config, inv, batches, hunks, inventory, diff = (
            _build_three_batch_fixture()
        )
        inventory, hunks, batches = inventory[:count], hunks[:count], batches[:count]
        hunks = tuple(b.paths[0] + "#h1" for b in batches)
        batches = tuple(
            replace(b, primary_hunk_ids=(h,), parent_hunk_ids=(h,))
            for b, h in zip(batches, hunks, strict=True)
        )
        inventory = tuple(
            row | {"hunk_ids": [h]} for row, h in zip(inventory, hunks, strict=True)
        )
        diff = "".join(b.diff_text for b in batches)
        inv = canonical_sha256(inventory)
        self.priors = tuple(
            PriorFinding.from_mapping(
                {
                    "path": "src/a.py",
                    "side": "RIGHT",
                    "line": 1,
                    "body": body,
                    "thread_id": thread,
                },
                prior_head_sha=BASE_SHA,
            )
            for thread, body in (
                ("thread-a", "Keep the first range."),
                ("thread-b", "Keep the second range."),
            )
        )

        def sized(priors, current):
            return tuple(
                replace(
                    b,
                    prompt_bytes=100 + len(priors),
                    sized_request_bytes=200 + len(priors),
                )
                for b in current
            )

        self.measure = Mock(side_effect=sized)
        current = sized(
            self.priors[1:], tuple(replace(b, input_window_bytes=4096) for b in batches)
        )
        self.context = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="A fixture",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256=inv,
            inventory=inventory,
            non_text_changes=(),
            policy_digest=policy,
            configuration_digest=config,
            max_provider_calls=4,
            planned_batches=current,
            all_expected_hunk_ids=hunks,
            sub_hunks_by_parent={},
            combined_diff_sha256=canonical_sha256(diff),
            provider_name="fixture",
            model_name="fixture",
            service=None,
            request_window_bytes=4096,
            prior_head_sha=BASE_SHA,
            prior_findings=self.priors[1:],
            measure_retained_priors=self.measure,
        )
        self.op = "original"
        plan, _, _ = _make_batch_plan(
            operation_id=self.op,
            head_sha=HEAD_A,
            inv_sha=inv,
            policy_digest=policy,
            config_digest=config,
            batches=sized(self.priors, current),
            max_provider_calls=4,
        )
        plan = replace(plan, primary_call_budget=True)
        digest = canonical_sha256(record_to_dict(plan))
        decision = {
            "schema_version": "1.2",
            "policy_digest": "3" * 64,
            "input_sha256": "4" * 64,
            "inventory_sha256": "5" * 64,
            "head_sha": HEAD_A,
            "primary_complete": True,
            "candidate_inventory_changed": False,
            "partial_reasons": ["verification_unavailable"],
            "unprocessed_reasons": {},
            "status": "incomplete",
            "provider": "cloud-ollama",
            "model": "fixture",
            "models": [
                {
                    "provider": "fixture",
                    "requested_model": "fixture",
                    "actual_model": "fixture",
                    "actual_provider": None,
                    "input_tokens": 1,
                    "output_tokens": 1,
                }
            ],
            "candidates": [
                {
                    "candidate_id": "c0000",
                    "fingerprint": "fp-0000",
                    "action": "human_review",
                    "status": "assessed",
                    "assessments": {
                        "kind": "behavioral_defect",
                        "evidence": "supported",
                        "next": "verify_further",
                        "duplicate": "different_concern",
                    },
                    "suspected_duplicate": False,
                    "verification": "unavailable",
                }
            ],
            "calls": 1,
            "input_bytes": 80,
            "output_bytes": 10,
            "output_reserved": 0,
            "elapsed_ms": 10,
            "verification_called": False,
        }
        finding = {
            "path": "src/a.py",
            "line": 1,
            "side": "RIGHT",
            "body": "Check the first range.",
            "severity": "medium",
            "blocking": None,
            "effective_blocking": None,
            "needs_human": False,
        }
        # Local native producer: two distinct finding-bearing batches with local
        # c0000 IDs, and an independently completed finding-free third batch.
        # Build the ORIGINAL aggregate through production, not the replay checker.
        outs, sends, per_batch, positions = [], [], [], {}
        usage = BatchUsage(decision_api_calls=0)
        for idx, batch in enumerate(current):
            comment = ReviewComment(**(finding | {"path": batch.paths[0]}))
            comments = (comment,) if idx < 2 else ()
            candidates = [
                dict(
                    decision["candidates"][0],
                    fingerprint=finding_lifecycle_for_comment(c).fingerprint,
                )
                for c in comments
            ]
            dp = dict(decision, candidates=candidates)
            if comments:
                dp["candidate_claims"] = [
                    finding_instance_fingerprint(c) for c in comments
                ]
            else:
                dp.update(
                    status="complete",
                    partial_reasons=[],
                    calls=0,
                    models=[],
                    input_bytes=0,
                    output_bytes=0,
                )
            batch_result = ReviewResult(
                summary="original" if idx == 0 else f"part {idx}",
                comments=comments,
                provider="fixture",
                model="fixture",
                review_status="partial" if comments else "complete",
                decision_pass=dp,
            )
            per_batch.append(batch_result)
            send_id = "dispatch" if idx == 0 else f"dispatch:{idx}"
            out_id = "output" if idx == 0 else f"output:{idx}"
            positions[send_id], positions[out_id] = 2 + idx * 2, 3 + idx * 2
            sends.append(
                BatchDispatchRecord(
                    send_id,
                    self.op,
                    batch.batch_id,
                    1,
                    digest,
                    canonical_sha256(plan.batches[idx]),
                    1,
                    accounting=BatchAccounting(42000, usage),
                )
            )
            new_calls = 1 + len(comments)
            usage = BatchUsage(
                provider_calls=usage.provider_calls + new_calls,
                input_bytes=usage.input_bytes + 111,
                output_bytes=usage.output_bytes + 10,
                decision_api_calls=usage.decision_api_calls + len(comments),
            )
            outs.append(
                BatchOutputRecord(
                    record_id=out_id,
                    operation_id=self.op,
                    batch_id=batch.batch_id,
                    plan_sha256=digest,
                    hunk_ids_reviewed=batch.primary_hunk_ids,
                    findings=tuple(serialize_v6_finding(c) for c in comments),
                    decision_pass=dp,
                    summary=batch_result.summary,
                    provider=batch_result.provider,
                    model=batch_result.model,
                    review_status=batch_result.review_status,
                    attempt=1,
                    provider_calls=new_calls,
                    accounting=BatchAccounting(42000, usage),
                )
            )
        original_context = replace(
            self.context,
            planned_batches=sized(self.priors, current),
            prior_findings=self.priors,
        )
        env = finalize_v6_fresh_analysis_result(original_context, per_batch)[0][0]
        self.payload = (env,)
        payload_sha = canonical_sha256(self.payload)
        tags = tuple(
            f"v6:{k}:{getattr(self.context, k)}"
            for k in (
                "base_sha",
                "merge_base_sha",
                "inventory_sha256",
                "policy_digest",
                "configuration_digest",
            )
        )
        tags += tuple(
            f"v6:{alias}:{getattr(self.context, key)}"
            for alias, key in zip(
                ("base", "merge_base", "inventory", "policy", "config"),
                (
                    "base_sha",
                    "merge_base_sha",
                    "inventory_sha256",
                    "policy_digest",
                    "configuration_digest",
                ),
                strict=True,
            )
        )
        self.result = UnresolvedResultRecord(
            "result",
            self.op,
            HEAD_A,
            payload_sha,
            self.payload,
            (
                f"diff:sha256:{self.context.combined_diff_sha256}",
                "v6:post_batch_provider_calls:0",
                "v6:post_batch_primary_calls:0",
                *tags,
            ),
        )
        receipt = CompletionReceiptRecord(
            "receipt", self.op, 1, 11, payload_sha, "2026-01-01T00:00:00Z"
        )
        intent = WriteIntentRecord(
            "intent",
            self.op,
            1,
            HEAD_A,
            "pr_review_publish",
            payload_sha,
            "fixture",
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        positions.update(
            {
                "result": 10 + 2 * count,
                "intent": 11 + 2 * count,
                "receipt": 12 + 2 * count,
            }
        )
        self.ledger = _CollectedLedger(
            owners=(),
            intents=(intent,),
            receipts=(receipt,),
            non_submissions=(),
            holds=(),
            unresolved_results=(self.result,),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id=positions,
            owner_comment_ids_by_generation={},
            batch_plans=(plan,),
            batch_dispatches=tuple(sends),
            batch_outputs=tuple(outs),
        )
        self.disposed = frozenset((self.priors[0].instance,))

    def recover(self, **kwargs):
        args = {
            "context": self.context,
            "ledger": self.ledger,
            "unresolved_results": (self.result,),
            "disposed_instances": self.disposed,
            "allowed_operations": None,
            "current_operation": "remaining",
        }
        return decision_plan_replay(**(args | kwargs))

    def test_only_complete_primary_outputs_under_exact_remeasured_plan_are_adopted(
        self,
    ):
        replay = self.recover()
        ctx, coverage = replay.context, replay.coverage
        self.assertEqual(replay.original_accounting.deadline_ms, 42000)
        self.assertEqual(replay.original_accounting.usage.provider_calls, 2)
        self.assertEqual(ctx.prior_findings, self.context.prior_findings)
        self.assertEqual(
            ctx.planned_batches[0].to_plan_dict(), self.ledger.batch_plans[0].batches[0]
        )
        self.assertFalse(coverage.remaining_batch_ids)
        self.assertEqual(
            coverage.completed_batch_ids, (ctx.planned_batches[0].batch_id,)
        )
        self.assertEqual(coverage.source_operation_id, self.op)
        self.measure.assert_called_once_with(self.priors, self.context.planned_batches)

    def test_missing_or_inapplicable_proof_stays_held(self):
        output = self.ledger.batch_outputs[0]
        for kwargs in (
            {"disposed_instances": frozenset()},
            {"disposed_instances": frozenset((self.priors[0].fingerprint,))},
            {"allowed_operations": frozenset(("other",))},
            {"ledger": replace(self.ledger, receipts=())},
            {"ledger": replace(self.ledger, intents=())},
            {"ledger": replace(self.ledger, batch_outputs=())},
            {
                "ledger": replace(
                    self.ledger, batch_outputs=(replace(output, plan_sha256="c" * 64),)
                )
            },
            {"context": replace(self.context, head_sha="c" * 40)},
            {"context": replace(self.context, policy_digest="c" * 64)},
            {"context": replace(self.context, prior_findings=())},
            {"unresolved_results": (replace(self.result, payload_sha256="c" * 64),)},
            {
                "context": replace(
                    self.context,
                    planned_batches=(
                        replace(
                            self.context.planned_batches[0],
                            primary_hunk_ids=("different",),
                        ),
                    ),
                )
            },
        ):
            with self.subTest(kwargs=tuple(kwargs)):
                self.assertIsNone(self.recover(**kwargs))

    def test_no_remaining_prior_head_or_all_resolved_does_not_rebuild(self):
        self.assertIsNone(
            self.recover(
                context=replace(self.context, prior_head_sha=None, prior_findings=())
            )
        )
        self.measure.assert_not_called()

    def test_source_or_consumed_remaining_event_never_opens_another_window(self):
        self.assertIsNone(self.recover(current_operation=self.op))
        stub = replace(self.ledger.batch_dispatches[0], operation_id="remaining")
        self.assertIsNone(
            self.recover(
                ledger=replace(
                    self.ledger, batch_dispatches=(*self.ledger.batch_dispatches, stub)
                )
            )
        )
        self.measure.assert_not_called()

    def test_only_separately_bound_new_event_gets_ordinary_base(self):
        from review_sensei_github.v6_credential_matrix import GitHubEventKind
        from review_sensei_github.v6_maintainer_commands import (
            V6MaintainerDisposition,
            V6MaintainerState,
        )
        from review_sensei_github.v6_pilot_runner import (
            V6PilotRunConfig,
            _historical_remaining_dispositions,
        )
        from review_sensei_github.v6_workflow_event import WorkflowOperation

        from tests.github.test_v6_remaining_review import REPO_ID

        op = WorkflowOperation(
            HEAD_A, "review", lambda: None, source_id=17, review_remaining=True
        )
        cfg = V6PilotRunConfig(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.ISSUE_COMMENT,
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:17",
            workflow_operation=op,
        )
        dis = V6MaintainerDisposition(
            fingerprint=self.priors[0].instance,
            action="dismiss",
            reason="Qualified by the owner.",
            actor="owner",
            head_sha=HEAD_A,
            recorded_at="2026-01-01T01:00:00Z",
        )
        state = V6MaintainerState(head_sha=HEAD_A, dispositions=(dis,))
        self.assertEqual(
            _historical_remaining_dispositions(cfg, state, eligible=True), self.disposed
        )
        for changed in (
            replace(cfg, run_attempt=2),
            replace(cfg, operation_id="other-source"),
            replace(cfg, event=GitHubEventKind.PULL_REQUEST),
            replace(cfg, workflow_operation=None),
            replace(cfg, workflow_operation=replace(op, review_remaining=False)),
            replace(cfg, workflow_operation=replace(op, head_sha=BASE_SHA)),
        ):
            self.assertFalse(
                _historical_remaining_dispositions(changed, state, eligible=True)
            )
        self.assertFalse(_historical_remaining_dispositions(cfg, state, eligible=False))
        self.assertFalse(
            _historical_remaining_dispositions(
                cfg, replace(state, head_sha=BASE_SHA), eligible=True
            )
        )
        # Spent source work and its clock stay intact, irrespective of the newer event.
        replay = self.recover()
        self.assertEqual(replay.original_call_limit, 4)
        self.assertEqual(replay.original_accounting.deadline_ms, 42000)

    def test_no_ignored_sizing_fields(self):
        self.measure.side_effect = lambda prior, batches: tuple(
            replace(b, prompt_bytes=b.prompt_bytes + 1) for b in batches
        )
        self.assertIsNone(self.recover())

    def test_engine_reaches_only_deferred_decision_in_new_window(self):
        self._assert_decision_boundary()

    def test_multiple_primary_partitions_use_the_authentic_aggregate_and_charges(self):
        self._fixture(3)
        self.assertEqual(
            [c["candidate_id"] for c in self.payload[0]["decision_pass"]["candidates"]],
            ["c0000", "c0001"],
        )
        self.assertEqual(
            [len(o.findings) for o in self.ledger.batch_outputs], [1, 1, 0]
        )
        replay = self.recover()
        self.assertIsNotNone(
            replay, "three complete native batches should survive changed prior sizing"
        )
        self.assertEqual(
            replay.coverage.completed_batch_ids,
            tuple(o.batch_id for o in self.ledger.batch_outputs),
        )
        self.assertEqual(replay.original_accounting.usage.provider_calls, 5)
        self.assertEqual(replay.original_accounting.usage.decision_api_calls, 2)
        self._assert_decision_boundary()

    def test_all_source_partitions_are_required_and_cannot_be_reordered_or_swapped(
        self,
    ):
        self._fixture(3)
        good = self.ledger
        first, second, clean = good.batch_outputs

        def retained(*rows):
            return replace(good, batch_outputs=rows)

        wrong_claims = dict(
            first.decision_pass,
            candidate_claims=second.decision_pass["candidate_claims"],
        )
        unclassified = {
            k: v for k, v in first.findings[0].items() if k != "effective_blocking"
        }
        reordered_pairs = good.comment_ids_by_record_id | {
            "dispatch": 4,
            "output": 5,
            "dispatch:1": 2,
            "output:1": 3,
        }
        for why, bad in {
            "missing finding-free output": retained(first, second),
            "extra original output": retained(
                first, second, clean, replace(clean, record_id="extra")
            ),
            "out of order primary results": replace(
                good, comment_ids_by_record_id=reordered_pairs
            ),
            "last output recorded only after publication": replace(
                good,
                comment_ids_by_record_id=good.comment_ids_by_record_id
                | {"output:2": 99},
            ),
            "output moved to a different partition": retained(
                replace(
                    first, findings=second.findings, decision_pass=second.decision_pass
                ),
                second,
                clean,
            ),
            "source candidate/claim mismatch": retained(
                replace(first, decision_pass=wrong_claims), second, clean
            ),
            "finding missing original classification": retained(
                replace(first, findings=(unclassified,)), second, clean
            ),
            "unbound empty classification": retained(
                first, second, replace(clean, decision_pass=None)
            ),
            "different subject or head": retained(
                replace(first, plan_sha256="e" * 64), second, clean
            ),
            "unpaired last charge": replace(
                good, batch_dispatches=good.batch_dispatches[:2]
            ),
            "changed original allowance": retained(
                first,
                second,
                replace(clean, accounting=replace(clean.accounting, deadline_ms=41000)),
            ),
        }.items():
            with self.subTest(why=why):
                self.ledger = bad
                self.assertIsNone(self.recover())
                self._assert_decision_boundary(expect=False, events=(True,))

    def test_aggregate_must_match_native_global_candidate_order_and_all_spend(self):
        self._fixture(3)
        ledger, original = self.ledger, self.result
        env = original.findings_payload[0]
        dp = env["decision_pass"]
        swapped = [
            dict(r, candidate_id=f"c{i:04d}")
            for i, r in enumerate(reversed(dp["candidates"]))
        ]
        for why, new_env, tags in (
            (
                "swapped aggregate rows",
                env | {"decision_pass": dp | {"candidates": swapped}},
                original.required_evidence_digests,
            ),
            (
                "different aggregate candidate map",
                env
                | {
                    "decision_pass": dp
                    | {"candidate_claims": dp["candidate_claims"][::-1]}
                },
                original.required_evidence_digests,
            ),
            (
                "incomplete aggregate coverage",
                env | {"coverage": env["coverage"] | {"fully_reviewed": False}},
                original.required_evidence_digests,
            ),
            (
                "missing classification",
                {k: v for k, v in env.items() if k != "finding_classification"},
                original.required_evidence_digests,
            ),
            (
                "unrecognized envelope field",
                env | {"future_admission": True},
                original.required_evidence_digests,
            ),
            (
                "coverage-only partial contradicts completed primary work",
                env | {"coverage_only_partial": True},
                original.required_evidence_digests,
            ),
            (
                "missing binding",
                env,
                original.required_evidence_digests[1:],
            ),
            (
                "duplicate binding",
                env,
                original.required_evidence_digests
                + original.required_evidence_digests[:1],
            ),
            (
                "unverified post-batch Decision spend",
                env,
                tuple(
                    "v6:post_batch_provider_calls:1"
                    if t == "v6:post_batch_provider_calls:0"
                    else t
                    for t in original.required_evidence_digests
                ),
            ),
        ):
            with self.subTest(why=why):
                digest = canonical_sha256((new_env,))
                self.result = replace(
                    original,
                    findings_payload=(new_env,),
                    payload_sha256=digest,
                    required_evidence_digests=tags,
                )
                self.ledger = replace(
                    ledger,
                    unresolved_results=(self.result,),
                    intents=(replace(ledger.intents[0], payload_sha256=digest),),
                    receipts=(replace(ledger.receipts[0], payload_sha256=digest),),
                )
                self.assertIsNone(self.recover())
                self._assert_decision_boundary(expect=False, events=(True,))

    def test_partitioned_primary_is_accepted_only_with_authentic_original_parts(self):
        from review_sensei_github.v6_credential_matrix import GitHubEventKind
        from review_sensei_github.v6_recovery_engine.batch_planning import (
            _evidence_binding_for_request,
            _partition_storage_id,
            _request_input_digest,
        )
        from review_sensei_github.v6_recovery_ledger import (
            ResultPartRecord,
            _to_json_compatible,
        )

        from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
        from tests.github.test_v6_remaining_review import _make_recovery_request

        self._fixture(3)
        ctx = self.context
        req = replace(
            _make_recovery_request(
                operation_id=self.op, event=GitHubEventKind.PULL_REQUEST
            ),
            base_sha=ctx.base_sha,
            merge_base_sha=ctx.merge_base_sha,
            inventory_sha256=ctx.inventory_sha256,
            policy_digest=ctx.policy_digest,
            configuration_digest=ctx.configuration_digest,
        )
        binding = _evidence_binding_for_request(req, pr_head_sha=ctx.head_sha)
        input_digest = _request_input_digest(req, pr_head_sha=ctx.head_sha)
        output = self.ledger.batch_outputs[1]
        doc = _to_json_compatible(
            {
                "summary": output.summary,
                "findings": list(output.findings),
                "decision_pass": output.decision_pass,
            }
        )
        parts = partition_evidence(doc, binding=binding, item_count=1)
        ids = [
            f"batch-part:{self.op}:{ctx.head_sha[:12]}:{input_digest}:{output.batch_id}:{i:03d}"
            for i in range(len(parts))
        ]
        manifest = evidence_manifest(
            doc,
            binding=binding,
            item_count=1,
            parts=parts,
            storage_ids=tuple(
                _partition_storage_id(i, rid) for i, rid in enumerate(ids)
            ),
        )
        digest = canonical_sha256(doc)
        saved = []
        for i, (content, rid) in enumerate(zip(parts, ids, strict=True)):
            content = dict(content)
            if i == 0:
                content["_batch_manifest"] = manifest
            saved.append(
                ResultPartRecord(
                    rid,
                    self.op,
                    ctx.head_sha,
                    digest,
                    i,
                    len(parts),
                    canonical_sha256(content),
                    content,
                )
            )
        part_output = replace(
            output,
            findings=(),
            decision_pass=None,
            summary=f"__partitioned__:{digest}:{len(parts)}",
        )
        before = self.ledger
        # Use distinct physical slots in the original dispatch/output window.
        positions = {k: v * 10 for k, v in before.comment_ids_by_record_id.items()}
        positions.update(
            {
                v.record_id: positions[output.record_id] - len(saved) + i
                for i, v in enumerate(saved)
            }
        )
        self.ledger = replace(
            before,
            batch_outputs=(
                before.batch_outputs[0],
                part_output,
                before.batch_outputs[2],
            ),
            result_parts=tuple(saved),
            comment_ids_by_record_id=positions,
        )
        self.assertIsNotNone(self.recover(request=req))
        self._assert_decision_boundary()
        all_parts = self.ledger
        for why, wrong in (
            (
                "before dispatch",
                {
                    saved[0].record_id: positions[before.batch_dispatches[1].record_id]
                    - 1
                },
            ),
            ("after output", {saved[-1].record_id: positions[output.record_id] + 1}),
        ):
            with self.subTest(why=why):
                self.ledger = replace(
                    all_parts, comment_ids_by_record_id=positions | wrong
                )
                self.assertIsNone(self.recover(request=req))
                self._assert_decision_boundary(expect=False, events=(True,))
        self.ledger = replace(all_parts, result_parts=())
        self.assertIsNone(self.recover(request=req))
        self._assert_decision_boundary(expect=False, events=(True,))

    def test_multi_batch_native_engine_does_not_clear_unavailable_decision(self):
        self._fixture(3)
        self._assert_decision_boundary(events=(True,), native_unconfigured=True)

    def test_saved_aggregate_is_the_specific_inline_or_split_physical_record(self):
        from review_sensei_github.v6_recovery_engine.batch_planning import (
            _evidence_binding_for_request,
            _reconstruct_partitioned_result,
        )
        from review_sensei_github.v6_recovery_ledger import (
            ResultManifestRecord,
            ResultPartRecord,
            _to_json_compatible,
        )

        from review_sensei.bounded_evidence import evidence_manifest, partition_evidence

        # A stale inline record id does not become authoritative because its content matches.
        self.assertIsNone(
            self.recover(unresolved_results=(replace(self.result, record_id="stale"),))
        )
        ctx = self.context
        _, request, _ = self._engine_fixture()
        request = replace(
            request,
            base_sha=ctx.base_sha,
            merge_base_sha=ctx.merge_base_sha,
            policy_digest=ctx.policy_digest,
            configuration_digest=ctx.configuration_digest,
            inventory_sha256=ctx.inventory_sha256,
        )
        binding = _evidence_binding_for_request(request, pr_head_sha=ctx.head_sha)
        doc = _to_json_compatible({"findings_payload": self.result.findings_payload})
        chunks = partition_evidence(doc, binding=binding, item_count=1)
        mf = evidence_manifest(
            doc,
            binding=binding,
            item_count=1,
            parts=chunks,
            storage_ids=tuple(f"part_{i}" for i in range(len(chunks))),
        )
        parts = tuple(
            ResultPartRecord(
                f"original-part:{i}",
                self.op,
                ctx.head_sha,
                self.result.payload_sha256,
                i,
                len(chunks),
                canonical_sha256(c),
                c,
            )
            for i, c in enumerate(chunks)
        )
        part_ids = tuple(range(40, 40 + len(parts)))
        manifest = ResultManifestRecord(
            "result-manifest:original",
            self.op,
            ctx.head_sha,
            self.result.payload_sha256,
            tuple(r.record_id for r in parts),
            part_ids,
            mf,
            self.result.required_evidence_digests,
        )
        positions = (
            self.ledger.comment_ids_by_record_id
            | dict(zip(manifest.part_record_ids, part_ids, strict=True))
            | {manifest.record_id: 60, "intent": 61, "receipt": 62}
        )
        reconstructed = _reconstruct_partitioned_result(
            request=request,
            manifest_rec=manifest,
            result_parts=parts,
            comment_ids_by_record_id=positions,
        )
        ledger = replace(
            self.ledger,
            unresolved_results=(),
            result_manifests=(manifest,),
            result_parts=parts,
            comment_ids_by_record_id=positions,
        )
        self.assertIsNotNone(
            self.recover(
                ledger=ledger, request=request, unresolved_results=(reconstructed,)
            )
        )
        for retained, normalized in (
            (replace(ledger, result_parts=()), reconstructed),
            (ledger, replace(reconstructed, record_id=self.result.record_id)),
        ):
            with self.subTest(
                root=normalized.record_id, parts=len(retained.result_parts)
            ):
                self.assertIsNone(
                    self.recover(
                        ledger=retained,
                        request=request,
                        unresolved_results=(normalized,),
                    )
                )

    def test_native_deferred_verification_requires_both_accounting_windows(self):
        from contextlib import nullcontext
        from unittest.mock import patch

        from review_sensei_github.v6_batch_usage import unverified_accounting
        from review_sensei_github.v6_decision_evidence import (
            build_authenticated_file_evidence_index,
        )
        from review_sensei_github.v6_recovery_engine import (
            RecoveryCompleted,
            RecoveryHold,
        )

        from review_sensei.diff import analyze_materialized_file_diff
        from review_sensei.request_packing import consume_transport
        from review_sensei.service import ReviewService
        from tests.github.test_v6_decision_evidence_and_deferred_pass import (
            _decision_settings,
            _DummyReviewProvider,
            _RecordingClefAdapter,
        )

        class Verifier(_DummyReviewProvider):
            def complete(self, request):
                # Perform the real transport admission; no HTTP. Respond to the
                # original candidate ID with its actual supplied evidence digest.
                data, timeout = consume_transport(
                    self.encode_request(request), request.timeout_seconds
                )
                assert data == request.prompt.encode()
                return super().complete(replace(request, timeout_seconds=timeout))

        for case, blocker in (
            ("valid", None),
            ("missing source charge", "v6_remaining_requires_retained_coverage"),
            ("missing packed mode", "v6_remaining_requires_retained_coverage"),
            ("unreadable current accounting", "v6_batch_accounting_unverified"),
        ):
            with self.subTest(case=case):
                self._fixture(3)
                ctx, ledger = self.context, self.ledger
                settings = _decision_settings()
                triage, verifier = _RecordingClefAdapter(settings), Verifier()
                service = ReviewService(
                    verifier, decision_configuration=settings, decision_provider=triage
                )
                index = build_authenticated_file_evidence_index(
                    base_sha=ctx.merge_base_sha,
                    head_sha=ctx.head_sha,
                    file_records=[
                        (
                            analyze_materialized_file_diff(b.diff_text).file_records[0],
                            b.primary_hunk_ids,
                        )
                        for b in ctx.planned_batches
                    ],
                    inventory=ctx.inventory,
                    fragment_units=(),
                )
                self.context = replace(
                    ctx,
                    service=service,
                    decision_file_evidence=index,
                    decision_file_hunk_ids={
                        b.paths[0]: b.primary_hunk_ids for b in ctx.planned_batches
                    },
                    request_window_bytes=None
                    if case == "missing packed mode"
                    else ctx.request_window_bytes,
                )
                if case == "missing source charge":
                    self.ledger = replace(
                        ledger,
                        batch_outputs=(
                            *ledger.batch_outputs[:-1],
                            replace(ledger.batch_outputs[-1], accounting=None),
                        ),
                    )
                engine, request, _ = self._engine_fixture()
                # The selector still validates the real source; fail only the
                # subsequent current-window read for this independent control.
                with (
                    patch(
                        "review_sensei_github.v6_recovery_engine.engine_batch_runner.restore_batch_accounting",
                        side_effect=unverified_accounting(),
                    )
                    if case == "unreadable current accounting"
                    else nullcontext(),
                    patch(
                        "review_sensei_github.v6_recovery_engine.execute_v6_batch",
                        side_effect=AssertionError("primary repeated"),
                    ),
                    patch(
                        "review_sensei_github.v6_recovery_engine.verify_context_carried_forward_fixes",
                        side_effect=AssertionError(
                            "optional carried verification not authorized"
                        ),
                    ),
                ):
                    outcome = engine.recover_and_publish(request)
                self.assertEqual(
                    triage.requests, []
                )  # neither paid Decision assessment is repeated
                if blocker is not None:
                    self.assertIsInstance(outcome, RecoveryHold)
                    self.assertEqual(outcome.blocker, blocker)
                    self.assertEqual(outcome.model_calls_started, 0)
                    self.assertEqual(verifier.calls, [])
                else:
                    self.assertIsInstance(outcome, RecoveryCompleted)
                    self.assertEqual(len(verifier.calls), outcome.model_calls_started)
                    self.assertEqual(outcome.model_calls_started, 2)
                    decision = outcome.published_payloads[0]["decision_pass"]
                    self.assertEqual(
                        decision["candidate_claims"],
                        self.payload[0]["decision_pass"]["candidate_claims"],
                    )
                    self.assertEqual(
                        [row["verification"] for row in decision["candidates"]],
                        ["supported", "supported"],
                    )

    def _engine_fixture(self, enabled=True):
        from review_sensei_github.v6_credential_matrix import GitHubEventKind
        from review_sensei_github.v6_recovery_engine import (
            MutationSanityBound,
            V6RecoveryEngine,
        )
        from review_sensei_github.v6_recovery_ledger import format_v6_record_marker
        from review_sensei_github.v6_transport import DualCredentialGitHubClient

        from tests.github.test_v6_remaining_review import (
            REPO_ID,
            SLOT_REM,
            _fence_verifier,
            _make_owner_record,
            _make_recovery_request,
            _ScriptedTransport,
            _SimulatedPRSurface,
        )

        pr = _SimulatedPRSurface(head_sha=HEAD_A)
        pr.base_sha = self.context.base_sha
        pr.native_review_diff = "".join(
            b.diff_text for b in self.context.planned_batches
        )
        source_owner = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=self.op,
            pr_head_sha=HEAD_A,
        )
        for marker in (
            source_owner,
            *self.ledger.batch_plans,
            *sorted(
                (
                    *self.ledger.batch_dispatches,
                    *self.ledger.batch_outputs,
                    *self.ledger.result_parts,
                    *self.ledger.unresolved_results,
                    *self.ledger.result_manifests,
                    *self.ledger.intents,
                    *self.ledger.receipts,
                ),
                key=lambda r: self.ledger.comment_ids_by_record_id.get(r.record_id, 0),
            ),
        ):
            pr.add_comment(format_v6_record_marker(marker), is_app=True)
        op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:17"
        request = _make_recovery_request(
            operation_id=op,
            event=GitHubEventKind.ISSUE_COMMENT,
            context_loader=lambda: self.context,
            review_remaining=True,
            generation=2,
            owner_marker=_make_owner_record(
                slot_key=SLOT_REM,
                generation=2,
                lease_epoch=2,
                operation_id=op,
                pr_head_sha=HEAD_A,
            ),
        )
        request = replace(
            request,
            remaining_disposed_instances=self.disposed if enabled else frozenset(),
        )
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                broker_app_transport=_ScriptedTransport(pr.handle_app),
            ),
            now_fn=lambda: 1700000000.0,
            sleeper=lambda _: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )
        return engine, request, pr

    def _assert_decision_boundary(
        self, *, expect=True, events=(False, True), native_unconfigured=False
    ):
        from unittest.mock import patch

        from review_sensei_github.v6_deferred_decision import (
            DeferredDecisionPassOutcome,
            run_deferred_decision_pass,
        )
        from review_sensei_github.v6_recovery_engine import (
            RecoveryCompleted,
            RecoveryHold,
        )

        for enabled in events:
            with self.subTest(new_authenticated_event=enabled):
                engine, request, pr = self._engine_fixture(enabled)
                op = request.operation_id

                # Stop at the paid Decision boundary instead of pretending a fixture
                # verified a finding or cleared a real review.
                def stop_at_decision(**kw):
                    self.assertEqual(
                        kw["context"].prior_findings, self.context.prior_findings
                    )
                    self.assertTrue(kw["reset_window_allowance"])
                    self.assertEqual(kw["remaining_review_calls"], 4)
                    self.assertEqual(set(kw["verified_output_plans"]), {op, self.op})
                    self.assertEqual(
                        [
                            output.operation_id
                            for output in kw["outputs_by_id"].values()
                        ],
                        [self.op] * len(self.context.planned_batches),
                    )
                    if native_unconfigured:
                        return run_deferred_decision_pass(**kw)
                    return DeferredDecisionPassOutcome(
                        tuple(kw["batch_results"]),
                        hold_blocker="v6_deferred_decision_budget_exhausted",
                    )

                with (
                    patch(
                        "review_sensei_github.v6_recovery_engine.execute_v6_batch",
                        side_effect=AssertionError("primary must not run"),
                    ) as primary,
                    patch(
                        "review_sensei_github.v6_recovery_engine.run_deferred_decision_pass",
                        side_effect=stop_at_decision,
                    ) as decision,
                ):
                    out = engine.recover_and_publish(request)
                if native_unconfigured:
                    self.assertIsInstance(out, RecoveryCompleted)
                    self.assertEqual(out.model_calls_started, 0)
                    self.assertEqual([r["state"] for r in pr.reviews], ["COMMENTED"])
                    self.assertEqual(len(out.published_payloads), 1)
                    retained = out.published_payloads[0]
                    self.assertEqual(retained["review_status"], "partial")
                    self.assertEqual(
                        retained["decision_pass"], self.payload[0]["decision_pass"]
                    )
                    self.assertTrue(retained["coverage"]["fully_reviewed"])
                    self.assertEqual(
                        [r["thread_id"] for r in retained["carried_forward_findings"]],
                        [p.thread_id for p in self.context.prior_findings],
                    )
                    primary.assert_not_called()
                    decision.assert_called_once()
                    continue
                self.assertIsInstance(out, RecoveryHold)
                self.assertEqual(out.model_calls_started, 0)
                self.assertEqual(
                    out.blocker,
                    "v6_deferred_decision_budget_exhausted"
                    if enabled and expect
                    else "v6_remaining_requires_retained_coverage",
                )
                self.assertEqual(decision.call_count, int(enabled and expect))
                primary.assert_not_called()

    def test_old_reserve_is_verified_but_is_not_a_new_base_grant(self):
        plan = replace(
            self.ledger.batch_plans[0], max_provider_calls=1, provider_call_reserve=2
        )
        digest = canonical_sha256(record_to_dict(plan))
        ledger = replace(
            self.ledger,
            batch_plans=(plan,),
            batch_dispatches=(
                replace(self.ledger.batch_dispatches[0], plan_sha256=digest),
            ),
            batch_outputs=(replace(self.ledger.batch_outputs[0], plan_sha256=digest),),
        )
        self.assertIsNone(
            self.recover(ledger=ledger)
        )  # trusted configuration disagrees
        replay = self.recover(
            ledger=ledger, context=replace(self.context, provider_call_reserve=2)
        )
        self.assertEqual(replay.original_call_limit, 1)
        self.assertEqual(plan.effective_provider_calls, 3)
        self.assertEqual(replay.original_accounting.usage.provider_calls, 2)

    def test_even_matching_sizes_do_not_substitute_for_the_reviewed_findings(self):
        output = self.ledger.batch_outputs[0]
        finding = dict(output.findings[0])
        finding["body"] = "A different finding at the same line."
        self.assertIsNone(
            self.recover(
                ledger=replace(
                    self.ledger, batch_outputs=(replace(output, findings=(finding,)),)
                )
            )
        )
        # Native aggregate has a separate checked row for every original prior.
        # A partially retained carried list cannot establish the original input.
        env = dict(self.payload[0])
        env["prior_finding_dispositions"] = env["prior_finding_dispositions"][:1]
        digest = canonical_sha256((env,))
        result = replace(self.result, findings_payload=(env,), payload_sha256=digest)
        ret = replace(
            self.ledger,
            intents=(replace(self.ledger.intents[0], payload_sha256=digest),),
            receipts=(replace(self.ledger.receipts[0], payload_sha256=digest),),
        )
        self.assertIsNone(self.recover(ledger=ret, unresolved_results=(result,)))

    def _build_mixed_prior_fixture(
        self,
        *,
        priors: tuple[PriorFinding, ...],
        fixed_indices: tuple[int, ...],
        live_indices: tuple[int, ...],
        resolved_indices: tuple[int, ...] | None = None,
        disposed_indices: tuple[int, ...] = (),
        context_prior_head_sha: str | None = BASE_SHA,
        count: int = 1,
    ):
        from review_sensei_github.v6_finding_history import (
            PriorFindingResolution,
            exact_prior_thread_key,
        )

        self._fixture(count)
        resolved_idxs = fixed_indices if resolved_indices is None else resolved_indices
        live_priors = tuple(priors[i] for i in live_indices)
        resolved_priors = tuple(priors[i] for i in resolved_idxs)
        self.disposed = frozenset(priors[i].instance for i in disposed_indices)

        def sized(selected, current, *, prior_head_sha=None):
            effective_sha = (
                context_prior_head_sha if prior_head_sha is None else prior_head_sha
            )
            sha_tag = 0 if effective_sha is None else 1
            return tuple(
                replace(
                    b,
                    prompt_bytes=100 + len(selected) + sha_tag,
                    sized_request_bytes=200 + len(selected) + sha_tag,
                )
                for b in current
            )

        self.measure = Mock(side_effect=sized)
        base_batches = tuple(
            replace(b, input_window_bytes=4096) for b in self.context.planned_batches
        )
        # Compute Run 1 plan using BASE_SHA (via explicit prior_head_sha=BASE_SHA)
        # and Run 2 current plan with only live_priors.
        original_batches = sized(priors, base_batches, prior_head_sha=BASE_SHA)
        current_batches = sized(
            live_priors,
            base_batches,
            prior_head_sha=context_prior_head_sha,
        )
        self.context = replace(
            self.context,
            planned_batches=current_batches,
            prior_head_sha=context_prior_head_sha,
            prior_findings=live_priors,
            resolved_prior_findings=resolved_priors,
            measure_retained_priors=self.measure,
        )
        plan, _, _ = _make_batch_plan(
            operation_id=self.op,
            head_sha=HEAD_A,
            inv_sha=self.context.inventory_sha256,
            policy_digest=self.context.policy_digest,
            config_digest=self.context.configuration_digest,
            batches=original_batches,
            max_provider_calls=4,
        )
        plan = replace(plan, primary_call_budget=True)
        digest = canonical_sha256(record_to_dict(plan))
        sends = tuple(
            replace(
                d,
                plan_sha256=digest,
                prompt_sha256=canonical_sha256(plan.batches[i]),
            )
            for i, d in enumerate(self.ledger.batch_dispatches)
        )
        outs = tuple(replace(o, plan_sha256=digest) for o in self.ledger.batch_outputs)
        per_batch = [
            ReviewResult(
                summary=o.summary,
                comments=(),
                provider=o.provider,
                model=o.model,
                review_status=o.review_status,
                decision_pass=o.decision_pass,
            )
            for o in outs
        ]
        # Restore batch comments from outputs so finalize_v6_fresh_analysis_result
        # produces the exact production aggregate.
        from review_sensei_github.v6_fresh_analysis import restore_v6_finding

        per_batch = [
            replace(r, comments=tuple(restore_v6_finding(f) for f in o.findings))
            for r, o in zip(per_batch, outs, strict=True)
        ]
        assessments = {}
        for idx in fixed_indices:
            pf = priors[idx]
            key = exact_prior_thread_key(pf, HEAD_A)
            self.assertIsNotNone(key)
            assessments[key] = PriorFindingResolution(
                fingerprint=pf.fingerprint,
                head_sha=HEAD_A,
                status="fixed",
                reason="Verified exact replacement adds explicit guard check.",
                evidence_path=pf.path,
                evidence_excerpt="+    if value is None: return None",
            )
        original_context = replace(
            self.context,
            planned_batches=original_batches,
            prior_head_sha=BASE_SHA,
            prior_findings=priors,
            resolved_prior_findings=(),
        )
        env = finalize_v6_fresh_analysis_result(
            original_context, per_batch, assessments=assessments
        )[0][0]
        self.payload = (env,)
        payload_sha = canonical_sha256(self.payload)
        self.result = replace(
            self.result,
            findings_payload=self.payload,
            payload_sha256=payload_sha,
        )
        self.ledger = replace(
            self.ledger,
            batch_plans=(plan,),
            batch_dispatches=sends,
            batch_outputs=outs,
            unresolved_results=(self.result,),
            intents=(replace(self.ledger.intents[0], payload_sha256=payload_sha),),
            receipts=(replace(self.ledger.receipts[0], payload_sha256=payload_sha),),
        )
        return env, digest

    def _blocking_priors(self, count: int) -> tuple[PriorFinding, ...]:
        return tuple(
            PriorFinding.from_mapping(
                {
                    "path": "src/a.py",
                    "side": "RIGHT",
                    "line": i + 1,
                    "body": f"Require bounds check for case {i}.",
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                    "thread_id": f"thread-{i}",
                },
                prior_head_sha=BASE_SHA,
            )
            for i in range(count)
        )

    def test_auto_resolved_single_prior_1_to_0_replays_without_dispositions(self):
        # Shape of review-sensei#920: 1 prior blocking thread auto-resolved as fixed,
        # live prior_findings == (), disposed_instances == (), no carried_forward_findings.
        for context_prior_head in (BASE_SHA, None):
            with self.subTest(context_prior_head=context_prior_head):
                priors = self._blocking_priors(1)
                env, plan_sha = self._build_mixed_prior_fixture(
                    priors=priors,
                    fixed_indices=(0,),
                    live_indices=(),
                    disposed_indices=(),
                    context_prior_head_sha=context_prior_head,
                )
                self.assertNotIn("carried_forward_findings", env)
                self.assertIn("verified_prior_thread_fixes", env)
                self.assertEqual(self.context.prior_findings, ())
                replay = self.recover()
                self.assertIsNotNone(replay)
                self.assertEqual(
                    replay.context.planned_batches[0].to_plan_dict(),
                    self.ledger.batch_plans[0].batches[0],
                )
                self.assertEqual(replay.coverage.source_operation_id, self.op)
                self.assertEqual(
                    canonical_sha256(record_to_dict(self.ledger.batch_plans[0])),
                    plan_sha,
                )
                if context_prior_head is None:
                    self.measure.assert_called_once_with(
                        priors,
                        self.context.planned_batches,
                        prior_head_sha=BASE_SHA,
                    )
                else:
                    self.measure.assert_called_once_with(
                        priors, self.context.planned_batches
                    )

    def test_mixed_fixed_and_uncertain_replays_without_dispositions(self):
        # Shape of qa-sensei#107: 2 auto-resolved fixed + 2 open uncertain threads.
        priors = self._blocking_priors(4)
        env, _ = self._build_mixed_prior_fixture(
            priors=priors,
            fixed_indices=(0, 2),
            live_indices=(1, 3),
            disposed_indices=(),
        )
        self.assertEqual(len(env["carried_forward_findings"]), 2)
        self.assertEqual(len(env["verified_prior_thread_fixes"]["rows"]), 2)
        self.assertEqual(
            [row["status"] for row in env["prior_finding_dispositions"]],
            ["fixed", "uncertain", "fixed", "uncertain"],
        )
        replay = self.recover()
        self.assertIsNotNone(replay)
        self.assertEqual(
            replay.context.planned_batches[0].to_plan_dict(),
            self.ledger.batch_plans[0].batches[0],
        )
        self.measure.assert_called_once_with(priors, self.context.planned_batches)

    def test_mixed_fixed_and_maintainer_disposed_replays(self):
        priors = self._blocking_priors(3)
        self._build_mixed_prior_fixture(
            priors=priors,
            fixed_indices=(0,),
            live_indices=(2,),
            disposed_indices=(1,),
        )
        replay = self.recover()
        self.assertIsNotNone(replay)
        self.assertEqual(
            replay.context.planned_batches[0].to_plan_dict(),
            self.ledger.batch_plans[0].batches[0],
        )
        self.measure.assert_called_once_with(priors, self.context.planned_batches)

    def test_partial_resolution_sweep_keeps_still_open_fixed_row_live(self):
        # RS-1024AD: Run 1 verified fixes for both thread-0 and thread-1,
        # resolved thread-0, and stopped before resolving thread-1.
        # thread-1 remains in context.prior_findings and must be reconstructed
        # from the authenticated live row while staying open in replay.context.
        priors = self._blocking_priors(2)
        env, _ = self._build_mixed_prior_fixture(
            priors=priors,
            fixed_indices=(0, 1),
            live_indices=(1,),
            resolved_indices=(0,),
            disposed_indices=(),
        )
        self.assertEqual(
            [row["status"] for row in env["prior_finding_dispositions"]],
            ["fixed", "fixed"],
        )
        replay = self.recover()
        self.assertIsNotNone(replay)
        self.assertEqual(replay.context.prior_findings, (priors[1],))
        self.assertEqual(
            replay.context.planned_batches[0].to_plan_dict(),
            self.ledger.batch_plans[0].batches[0],
        )
        self.measure.assert_called_once_with(priors, self.context.planned_batches)

        # Fail closed if a fixed thread appears in both live and resolved inputs.
        self.assertIsNone(
            self.recover(
                context=replace(
                    self.context,
                    resolved_prior_findings=(priors[0], priors[1]),
                )
            )
        )

    def test_mixed_fixed_replay_fails_closed_on_missing_or_tampered_proof(self):
        # 1. status == "fixed" missing from verified_prior_thread_fixes
        priors = self._blocking_priors(2)
        env, _ = self._build_mixed_prior_fixture(
            priors=priors, fixed_indices=(0,), live_indices=(1,), disposed_indices=()
        )
        no_proof = {k: v for k, v in env.items() if k != "verified_prior_thread_fixes"}
        no_proof_sha = canonical_sha256((no_proof,))
        res = replace(
            self.result, findings_payload=(no_proof,), payload_sha256=no_proof_sha
        )
        led = replace(
            self.ledger,
            unresolved_results=(res,),
            intents=(replace(self.ledger.intents[0], payload_sha256=no_proof_sha),),
            receipts=(replace(self.ledger.receipts[0], payload_sha256=no_proof_sha),),
        )
        self.assertIsNone(self.recover(ledger=led, unresolved_results=(res,)))

        # 2. status == "uncertain" missing without maintainer disposition
        self._build_mixed_prior_fixture(
            priors=priors, fixed_indices=(0,), live_indices=(), disposed_indices=()
        )
        self.assertIsNone(self.recover())

        # 3. tampered resolved thread text/fingerprint
        self._build_mixed_prior_fixture(
            priors=priors, fixed_indices=(0,), live_indices=(1,), disposed_indices=()
        )
        tampered = replace(priors[0], body="Tampered prior finding prose.")
        self.assertIsNone(
            self.recover(
                context=replace(self.context, resolved_prior_findings=(tampered,))
            )
        )

        # 4. mismatched prior_head_sha on context
        self.assertIsNone(
            self.recover(context=replace(self.context, prior_head_sha="e" * 40))
        )

        # 5. mismatched prior_head_sha inside prior_finding_dispositions
        bad_disp_env = dict(env)
        bad_disp_env["prior_finding_dispositions"] = [
            dict(row, prior_head_sha="e" * 40) if idx == 0 else row
            for idx, row in enumerate(env["prior_finding_dispositions"])
        ]
        bad_disp_sha = canonical_sha256((bad_disp_env,))
        res_bad = replace(
            self.result,
            findings_payload=(bad_disp_env,),
            payload_sha256=bad_disp_sha,
        )
        led_bad = replace(
            self.ledger,
            unresolved_results=(res_bad,),
            intents=(replace(self.ledger.intents[0], payload_sha256=bad_disp_sha),),
            receipts=(replace(self.ledger.receipts[0], payload_sha256=bad_disp_sha),),
        )
        self.assertIsNone(self.recover(ledger=led_bad, unresolved_results=(res_bad,)))

        # 6. all uncertain with empty disposed_instances
        self._build_mixed_prior_fixture(
            priors=priors, fixed_indices=(), live_indices=(1,), disposed_indices=()
        )
        self.assertIsNone(self.recover())

        # 7. duplicate resolved prior finding sharing thread_id
        self._build_mixed_prior_fixture(
            priors=priors, fixed_indices=(0,), live_indices=(1,), disposed_indices=()
        )
        self.assertIsNone(
            self.recover(
                context=replace(
                    self.context,
                    resolved_prior_findings=(priors[0], priors[0]),
                )
            )
        )

        # 8. verified_prior_thread_fixes present with no fixed disposition row
        self._build_mixed_prior_fixture(
            priors=priors, fixed_indices=(0,), live_indices=(1,), disposed_indices=()
        )
        inconsistent = dict(env)
        inconsistent["prior_finding_dispositions"] = [
            dict(row, status="uncertain") if row["status"] == "fixed" else row
            for row in env["prior_finding_dispositions"]
        ]
        inc_sha = canonical_sha256((inconsistent,))
        res_inc = replace(
            self.result,
            findings_payload=(inconsistent,),
            payload_sha256=inc_sha,
        )
        led_inc = replace(
            self.ledger,
            unresolved_results=(res_inc,),
            intents=(replace(self.ledger.intents[0], payload_sha256=inc_sha),),
            receipts=(replace(self.ledger.receipts[0], payload_sha256=inc_sha),),
        )
        self.assertIsNone(self.recover(ledger=led_inc, unresolved_results=(res_inc,)))

        # 9. malformed/unhashable disposition status values fail closed (RS-F1689F / RS-810FD3):
        # keep the valid fixed row and its proof intact and mutate the uncertain row
        # so execution reaches the isinstance(status, str) guard directly.
        self.assertEqual(env["prior_finding_dispositions"][0]["status"], "fixed")
        self.assertEqual(env["prior_finding_dispositions"][1]["status"], "uncertain")
        for bad_status in (["fixed"], {"status": "fixed"}, None, 123):
            with self.subTest(bad_status=bad_status):
                malformed = dict(env)
                malformed["prior_finding_dispositions"] = [
                    dict(row, status=bad_status) if idx == 1 else row
                    for idx, row in enumerate(env["prior_finding_dispositions"])
                ]
                mal_sha = canonical_sha256((malformed,))
                res_mal = replace(
                    self.result,
                    findings_payload=(malformed,),
                    payload_sha256=mal_sha,
                )
                led_mal = replace(
                    self.ledger,
                    unresolved_results=(res_mal,),
                    intents=(replace(self.ledger.intents[0], payload_sha256=mal_sha),),
                    receipts=(
                        replace(self.ledger.receipts[0], payload_sha256=mal_sha),
                    ),
                )
                self.assertIsNone(
                    self.recover(ledger=led_mal, unresolved_results=(res_mal,))
                )

    def test_engine_routes_empty_disposed_fixed_priors_to_deferred_decision(self):
        from unittest.mock import patch

        from review_sensei_github.v6_deferred_decision import (
            DeferredDecisionPassOutcome,
        )
        from review_sensei_github.v6_recovery_engine import RecoveryHold

        priors = self._blocking_priors(1)
        self._build_mixed_prior_fixture(
            priors=priors,
            fixed_indices=(0,),
            live_indices=(),
            disposed_indices=(),
            context_prior_head_sha=BASE_SHA,
        )
        engine, request, _ = self._engine_fixture(enabled=False)
        self.assertEqual(request.remaining_disposed_instances, frozenset())

        def stop_at_decision(**kw):
            self.assertEqual(kw["context"].prior_findings, ())
            self.assertTrue(kw["reset_window_allowance"])
            self.assertEqual(kw["remaining_review_calls"], 4)
            return DeferredDecisionPassOutcome(
                tuple(kw["batch_results"]),
                hold_blocker="v6_deferred_decision_budget_exhausted",
            )

        with (
            patch(
                "review_sensei_github.v6_recovery_engine.execute_v6_batch",
                side_effect=AssertionError("primary must not run"),
            ) as primary,
            patch(
                "review_sensei_github.v6_recovery_engine.run_deferred_decision_pass",
                side_effect=stop_at_decision,
            ) as decision,
        ):
            out = engine.recover_and_publish(request)
        self.assertIsInstance(out, RecoveryHold)
        self.assertEqual(out.blocker, "v6_deferred_decision_budget_exhausted")
        self.assertEqual(out.model_calls_started, 0)
        decision.assert_called_once()
        primary.assert_not_called()

    def test_cold_replay_via_real_load_prior_finding_history_after_auto_resolve(self):
        # RS-B5B9BB: start from a real published prior review whose thread is
        # marked resolved, load history via load_prior_finding_history, and run
        # review remaining with no maintainer disposition.
        from unittest.mock import patch

        from review_sensei_github.v6_credential_matrix import (
            WORKFLOW_READ_ONLY_SCOPES,
            GitHubEventKind,
        )
        from review_sensei_github.v6_deferred_decision import (
            DeferredDecisionPassOutcome,
        )
        from review_sensei_github.v6_finding_history import (
            PriorFindingResolution,
            exact_prior_thread_key,
            load_prior_finding_history,
        )
        from review_sensei_github.v6_fresh_analysis import restore_v6_finding
        from review_sensei_github.v6_recovery_engine import (
            MutationSanityBound,
            RecoveryHold,
            V6RecoveryEngine,
            _effect_tag,
        )
        from review_sensei_github.v6_recovery_ledger import format_v6_record_marker
        from review_sensei_github.v6_transport import DualCredentialGitHubClient

        from tests.github.test_v6_remaining_review import (
            REPO_ID,
            SLOT_REM,
            _fence_verifier,
            _make_owner_record,
            _make_recovery_request,
            _ScriptedTransport,
        )
        from tests.github.test_v6_wave2b_integration import APP_ID, _Wave2BHarness

        harness = _Wave2BHarness("runTest")
        harness.setUp()
        # addCleanup runs LIFO: register doCleanups first so tearDown runs before
        # doCleanups, matching unittest.TestCase.run() and restoring os.environ.
        self.addCleanup(harness.doCleanups)
        self.addCleanup(harness.tearDown)

        prior_comment = ReviewComment(
            path="src/a.py",
            line=1,
            side="RIGHT",
            body="Require bounds check for case 0.",
            blocking=True,
            effective_blocking=True,
            needs_human=False,
        )
        harness._seed_review_envelope_and_thread(
            comments=(prior_comment,), review_head=BASE_SHA
        )
        harness.pr.review_threads[0]["isResolved"] = True
        thread_id = harness.pr.review_threads[0]["id"]
        bot_user_id = harness.pr.reviews[-1]["user"]["id"]

        def read_wf(call):
            if call["path"] == f"/repos/{OWNER}/{REPO}/compare/{BASE_SHA}...{HEAD_A}":
                return (
                    200,
                    {},
                    {
                        "status": "identical",
                        "merge_base_commit": {"sha": BASE_SHA},
                        "files": [],
                    },
                )
            return harness.pr.handle_wf(call)

        # Observe the resolved prior thread through the real history loader.
        history = load_prior_finding_history(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            current_head_sha=HEAD_A,
            workflow_token_transport=_ScriptedTransport(read_wf),
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_user_id=bot_user_id,
        )
        self.assertEqual(history.prior_head_sha, BASE_SHA)
        self.assertEqual(history.prior_findings, ())
        self.assertEqual(len(history.resolved_prior_findings), 1)
        resolved_pf = history.resolved_prior_findings[0]
        self.assertEqual(resolved_pf.thread_id, thread_id)

        # Build Run 1's retained partial result & ledger using resolved_pf as
        # the prior finding that Run 1 auto-resolved as fixed.
        self._fixture(1)
        priors = (resolved_pf,)

        def sized(selected, current, *, prior_head_sha=None):
            effective_sha = (
                history.prior_head_sha if prior_head_sha is None else prior_head_sha
            )
            sha_tag = 0 if effective_sha is None else 1
            return tuple(
                replace(
                    b,
                    prompt_bytes=100 + len(selected) + sha_tag,
                    sized_request_bytes=200 + len(selected) + sha_tag,
                )
                for b in current
            )

        base_batches = tuple(
            replace(b, input_window_bytes=4096) for b in self.context.planned_batches
        )
        original_batches = sized(priors, base_batches, prior_head_sha=BASE_SHA)
        current_batches = sized(
            history.prior_findings,
            base_batches,
            prior_head_sha=history.prior_head_sha,
        )
        context = replace(
            self.context,
            planned_batches=current_batches,
            prior_head_sha=history.prior_head_sha,
            prior_findings=history.prior_findings,
            resolved_prior_findings=history.resolved_prior_findings,
            measure_retained_priors=Mock(side_effect=sized),
        )
        plan, _, _ = _make_batch_plan(
            operation_id=self.op,
            head_sha=HEAD_A,
            inv_sha=context.inventory_sha256,
            policy_digest=context.policy_digest,
            config_digest=context.configuration_digest,
            batches=original_batches,
            max_provider_calls=4,
        )
        plan = replace(plan, primary_call_budget=True)
        plan_digest = canonical_sha256(record_to_dict(plan))
        sends = tuple(
            replace(
                d,
                plan_sha256=plan_digest,
                prompt_sha256=canonical_sha256(plan.batches[i]),
            )
            for i, d in enumerate(self.ledger.batch_dispatches)
        )
        outs = tuple(
            replace(o, plan_sha256=plan_digest) for o in self.ledger.batch_outputs
        )
        per_batch = [
            ReviewResult(
                summary=o.summary,
                comments=tuple(restore_v6_finding(f) for f in o.findings),
                provider=o.provider,
                model=o.model,
                review_status=o.review_status,
                decision_pass=o.decision_pass,
            )
            for o in outs
        ]
        key = exact_prior_thread_key(resolved_pf, HEAD_A)
        self.assertIsNotNone(key)
        env = finalize_v6_fresh_analysis_result(
            replace(
                context,
                planned_batches=original_batches,
                prior_head_sha=BASE_SHA,
                prior_findings=priors,
                resolved_prior_findings=(),
            ),
            per_batch,
            assessments={
                key: PriorFindingResolution(
                    fingerprint=resolved_pf.fingerprint,
                    head_sha=HEAD_A,
                    status="fixed",
                    reason="Verified exact replacement adds explicit guard check.",
                    evidence_path=resolved_pf.path,
                    evidence_excerpt="+    if value is None: return None",
                )
            },
        )[0][0]
        payload = (env,)
        payload_sha = canonical_sha256(payload)
        result = replace(
            self.result, findings_payload=payload, payload_sha256=payload_sha
        )
        intent = replace(self.ledger.intents[0], payload_sha256=payload_sha)
        receipt = replace(self.ledger.receipts[0], payload_sha256=payload_sha)

        harness.pr.base_sha = context.base_sha
        harness.pr.native_review_diff = "".join(
            b.diff_text for b in context.planned_batches
        )
        source_owner = _make_owner_record(
            slot_key=SLOT_REM,
            generation=1,
            lease_epoch=1,
            operation_id=self.op,
            pr_head_sha=HEAD_A,
        )
        for marker in (source_owner, plan, *sends, *outs, result, intent, receipt):
            harness.pr.add_comment(format_v6_record_marker(marker), is_app=True)
        harness.pr.add_review(
            f"Partial review\n\n{_effect_tag(self.op, payload_sha)}",
            commit_id=HEAD_A,
            is_app=True,
            state="COMMENTED",
        )

        op = f"v6:{REPO_ID}:{PR_NUMBER}:rescan:18"
        request = replace(
            _make_recovery_request(
                operation_id=op,
                event=GitHubEventKind.ISSUE_COMMENT,
                context_loader=lambda: context,
                review_remaining=True,
                generation=2,
                owner_marker=_make_owner_record(
                    slot_key=SLOT_REM,
                    generation=2,
                    lease_epoch=2,
                    operation_id=op,
                    pr_head_sha=HEAD_A,
                ),
            ),
            remaining_disposed_instances=frozenset(),
        )
        engine = V6RecoveryEngine(
            DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(read_wf),
                broker_app_transport=_ScriptedTransport(harness.pr.handle_app),
            ),
            now_fn=lambda: 1700000000.0,
            sleeper=lambda _: None,
            broker_fence_verifier=_fence_verifier,
            mutation_bound=MutationSanityBound(max_writes=64),
        )

        def stop_at_decision(**kw):
            self.assertEqual(kw["context"].prior_findings, ())
            self.assertEqual(kw["context"].prior_head_sha, BASE_SHA)
            self.assertEqual(
                kw["context"].planned_batches[0].to_plan_dict(), plan.batches[0]
            )
            self.assertTrue(kw["reset_window_allowance"])
            self.assertEqual(kw["remaining_review_calls"], 4)
            # Current remaining window performed zero primary calls; Run 1's
            # original primary-call accounting is preserved on outputs_by_id.
            self.assertEqual(kw["primary_usage"].provider_calls, 0)
            output = next(iter(kw["outputs_by_id"].values()))
            self.assertEqual(output.operation_id, self.op)
            self.assertEqual(output.accounting.usage.provider_calls, 2)
            self.assertEqual(output.accounting.usage.decision_api_calls, 1)
            self.assertEqual(output.accounting.deadline_ms, 42000)
            return DeferredDecisionPassOutcome(
                tuple(kw["batch_results"]),
                hold_blocker="v6_deferred_decision_budget_exhausted",
            )

        with (
            patch(
                "review_sensei_github.v6_recovery_engine.execute_v6_batch",
                side_effect=AssertionError("primary must not run"),
            ) as primary,
            patch(
                "review_sensei_github.v6_recovery_engine.run_deferred_decision_pass",
                side_effect=stop_at_decision,
            ) as decision,
        ):
            out = engine.recover_and_publish(request)
        self.assertIsInstance(out, RecoveryHold)
        self.assertEqual(out.blocker, "v6_deferred_decision_budget_exhausted")
        self.assertEqual(out.model_calls_started, 0)
        decision.assert_called_once()
        primary.assert_not_called()
