"""Portable hosted regression: durable admissions, unchanged-head retargets and actual proof projections."""

import unittest
from dataclasses import replace

from review_sensei_github.approval import evaluate_auto_approval
from review_sensei_github.v6_deferred_decision import run_deferred_decision_pass
from review_sensei_github.v6_exception_policy import (
    eligible_repository_change,
    project_authenticated_result,
)
from review_sensei_github.v6_post_delivery import V6ReviewBinding
from review_sensei_github.v6_recovery_ledger import (
    BatchPlanRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    record_to_dict,
)

from review_sensei.decision_diagnostics import DecisionReason
from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.outcomes import ResourceBudget
from review_sensei.review_decision_exception import (
    initialize_exception_record,
    record_dispatch,
)
from review_sensei.service import ReviewService
from tests.core.test_decision_disproven_witness import CLAIM, HEAD, examine
from tests.github.test_v6_decision_evidence_and_deferred_pass import (
    HEAD_A,
    _build_two_batch_split_context,
    _decision_settings,
    _DummyReviewProvider,
    _make_sample_dp,
    _RecordingClefAdapter,
)


class HostedExceptionTests(unittest.TestCase):
    def test_narrow_class_uses_two_repository_ids_and_original_rename_path(self):
        pr = {key: {"repo": {"id": 10}} for key in ("base", "head")}
        self.assertTrue(eligible_repository_change(pr, [{"path": "docs/user.md"}], 10))
        for path in (
            "src/user.py",
            "tests/test_auth.py",
            "tests/../../secrets",
            ".github/workflows/test.yml",
        ):
            self.assertFalse(
                eligible_repository_change(
                    pr, [{"path": "docs/user.md", "previous_path": path}], 10
                )
            )
        self.assertFalse(
            eligible_repository_change(
                {**pr, "head": {"repo": {"id": 11}}}, [{"path": "docs/user.md"}], 10
            )
        )

    def test_verdict_only_projection_does_not_resolve_a_carried_claim_or_mutate_evidence(
        self,
    ):
        original = examine(
            finding_classification="validated-inputs-v1",
            unresolved_carried_blockers=False,
        )
        digest = original.decision_pass["policy_digest"]
        envelope = {
            "finding_classification": "validated-inputs-v1",
            "exception_binding": {
                "eligible": True,
                "head_sha": HEAD,
                "base_sha": "2" * 40,
                "configuration_digest": "c" * 64,
                "decision_digest": digest,
                "repository_id": 7,
                "primary_complete": True,
            },
        }
        args = dict(
            envelope=envelope,
            head_sha=HEAD,
            policy_digest=digest,
            base_sha="2" * 40,
            configuration_digest="c" * 64,
            repository_id=7,
            carried_instances=frozenset(),
            has_carried_obligation=False,
        )
        projected = project_authenticated_result(original, **args)
        self.assertTrue(projected.authenticated)
        self.assertTrue(
            evaluate_auto_approval(
                result=projected.result,
                enabled=True,
                app_authored=False,
                has_open_review_threads=False,
            ).approved
        )
        self.assertFalse(
            evaluate_auto_approval(
                result=projected.result,
                enabled=True,
                app_authored=False,
                has_open_review_threads=True,
            ).approved
        )
        self.assertTrue(original.comments[0].blocks_approval)
        self.assertEqual(projected.cleared, {finding_instance_fingerprint(CLAIM)})
        for update in (
            {"base_sha": "f" * 40},
            {"head_sha": "e" * 40},
            {"configuration_digest": "1" * 64},
            {"policy_digest": "2" * 64},
            {"repository_id": 8},
            {
                "carried_instances": frozenset([finding_instance_fingerprint(CLAIM)]),
                "has_carried_obligation": True,
            },
        ):
            observed = project_authenticated_result(original, **(args | update))
            self.assertFalse(observed.cleared)

    def test_same_head_retarget_or_changed_partition_cannot_reuse_a_proof(self):
        settings = _decision_settings(verdict_mode="enforce")
        service = ReviewService(
            _DummyReviewProvider(),
            decision_provider=_RecordingClefAdapter(settings),
            decision_configuration=settings,
        )
        ctx, _ = _build_two_batch_split_context(service=service)
        plan = BatchPlanRecord(
            "plan",
            "op",
            ctx.base_sha,
            ctx.merge_base_sha,
            ctx.head_sha,
            ctx.inventory_sha256,
            ctx.policy_digest,
            ctx.configuration_digest,
            ctx.max_provider_calls,
            tuple(b.to_plan_dict() for b in ctx.planned_batches),
        )
        bind = {
            "head_sha": ctx.head_sha,
            "base_sha": ctx.base_sha,
            "merge_base_sha": ctx.merge_base_sha,
            "policy_digest": ctx.policy_digest,
            "configuration_digest": ctx.configuration_digest,
            "plan_sha256": canonical_sha256(record_to_dict(plan)),
            "diff_sha256": ctx.combined_diff_sha256,
            "inventory_sha256": ctx.inventory_sha256,
        }
        tags = tuple(
            [
                f"v6:{k}:{bind[k]}"
                for k in (
                    "base_sha",
                    "merge_base_sha",
                    "policy_digest",
                    "configuration_digest",
                    "inventory_sha256",
                )
            ]
            + [f"diff:sha256:{ctx.combined_diff_sha256}"]
        )
        bind["decision_digest"] = settings.digest()
        items = (
            {
                "exception_binding": bind,
                "file_inventory": list(ctx.inventory),
                "decision_pass": {
                    "schema_version": "2.0",
                    "head_sha": ctx.head_sha,
                    "policy_digest": settings.digest(),
                },
            },
        )

        saved = UnresolvedResultRecord(
            "saved", "op", ctx.head_sha, canonical_sha256(items), items, tags
        )
        V6ReviewBinding(
            ctx.base_sha, ctx.policy_digest, ctx.configuration_digest
        ).verify(saved, plan)
        for changed in (
            None,
            replace(plan, base_sha="e" * 40),
            replace(plan, merge_base_sha="e" * 40),
            replace(plan, inventory_sha256="e" * 64),
            replace(plan, batches=tuple(reversed(plan.batches))),
        ):
            with self.assertRaises(ReviewInputError):
                V6ReviewBinding(
                    ctx.base_sha, ctx.policy_digest, ctx.configuration_digest
                ).verify(saved, changed)

    def test_deferred_mixed_sent_states_replay_and_ambiguous_intent(self):
        settings = _decision_settings(verdict_mode="enforce")
        adapter = _RecordingClefAdapter(settings)
        service = ReviewService(
            _DummyReviewProvider(),
            budget=ResourceBudget.create(max_provider_calls=64),
            decision_provider=adapter,
            decision_configuration=settings,
        )
        ctx, plan = _build_two_batch_split_context(service=service)
        path = ctx.planned_batches[0].paths[0]
        comments = tuple(
            ReviewComment(
                path=path,
                side="FILE",
                line=None,
                body=f"finding {n}",
                blocking=True,
                effective_blocking=True,
            )
            for n in range(3)
        )

        def batch(items):
            dp = _make_sample_dp(
                items,
                status="partial" if items else "complete",
                calls=1,
                input_bytes=600,
                output_bytes=19,
                output_reserved=240,
                elapsed_ms=10,
                unprocessed_indices=tuple(range(len(items))),
                unprocessed_reason="analysis_incomplete",
            )
            dp.update(
                schema_version="2.0",
                status="incomplete" if items else "complete",
                policy_digest=settings.digest(),
                head_sha=HEAD_A,
                primary_complete=True,
                evidence_fetch_calls=0,
                evidence_fetch_bytes=0,
                unprocessed_reasons={
                    "analysis_incomplete": 1,
                    "transport_timeout": 1,
                    "refusal": 1,
                }
                if items
                else {},
            )
            prov = {}
            for idx, (row, comment) in enumerate(zip(dp["candidates"], items)):
                initialize_exception_record(
                    row, comment, finding_classification="validated-inputs-v1"
                )
                state, reason = (
                    ("never_sent", "analysis_incomplete"),
                    ("possibly_accepted", "transport_timeout"),
                    ("completed", "refusal"),
                )[idx]
                record_dispatch(row, str(idx) * 64 if idx else None, state, reason)
                prov[row["candidate_id"]] = {"dispatch_state": state, "reason": reason}
            return ReviewResult(
                "Summary",
                items,
                "cloud-ollama",
                review_status="partial" if items else "complete",
                decision_pass=dp,
                decision_origin_provenance={
                    "schema_version": "2.0",
                    "absolute_deadline_ms": 1_030_500,
                    "candidates": prov,
                },
            )

        results = (batch(()), batch(comments))
        parts = []
        kw = dict(
            context=ctx,
            plan_sha256=plan,
            operation_id="o",
            batch_results=results,
            outputs_by_id=None,
            remaining_review_calls=8,
            verify_deadline_ms=1_090_000,
            now_fn=lambda: 1000.0,
            persist_part=lambda p: parts.append(p) or len(parts),
        )
        from unittest.mock import patch

        from review_sensei.review_decision_evidence import DecisionEvidenceSession

        def session():
            return DecisionEvidenceSession(settings, lambda **kwargs: (), ctx.head_sha)

        def simulate_confirmed_fetch(*args, evidence_session, **kwargs):
            evidence_session.restore_spend(1, 1234)
            return False

        active_session = session()
        with patch(
            "review_sensei.review_decision.run_exception_followups",
            side_effect=simulate_confirmed_fetch,
        ):
            first = run_deferred_decision_pass(
                existing_parts=[],
                **(kw | {"context": replace(ctx, evidence_session=active_session)}),
            )
        self.assertEqual(active_session.total_calls_used, 1)
        self.assertEqual(active_session.total_bytes_used, 1234)
        self.assertIsNone(first.hold_blocker)
        self.assertEqual(len(adapter.requests), 1)
        fresh = first.batch_results[1].decision_pass["candidates"]
        self.assertEqual(
            [r["dispatch_state"] for r in fresh],
            ["completed", "possibly_accepted", "completed"],
        )
        self.assertEqual([len(r["attempt_ids"]) for r in fresh], [1, 1, 1])
        cold_session = session()
        second = run_deferred_decision_pass(
            existing_parts=list(parts),
            **(kw | {"context": replace(ctx, evidence_session=cold_session)}),
        )
        self.assertIsNone(second.hold_blocker, second.hold_missing_evidence)
        self.assertEqual(second.batch_results[1].decision_pass["candidates"], fresh)
        self.assertEqual(cold_session.total_calls_used, 1)
        self.assertEqual(cold_session.total_bytes_used, 1234)
        for key, n in (("evidence_fetch_calls", 1), ("evidence_fetch_bytes", 1234)):
            self.assertEqual(first.batch_results[1].decision_pass[key], n)
            self.assertEqual(second.batch_results[1].decision_pass[key], n)
        self.assertEqual(len(adapter.requests), 1)
        unconfirmed = run_deferred_decision_pass(
            existing_parts=[p for p in parts if p.part_payload["kind"] != "outcome"],
            **kw,
        )
        self.assertEqual(
            unconfirmed.hold_blocker, "ambiguous_deferred_decision_outcome"
        )
        self.assertEqual(len(adapter.requests), 1)

        bad = list(parts)
        idx = next(
            i for i, part in enumerate(bad) if part.part_payload["kind"] == "outcome"
        )
        bad[idx] = replace(
            bad[idx],
            part_payload=bad[idx].part_payload
            | {
                "actual_charge": bad[idx].part_payload["actual_charge"]
                | {"evidence_fetch_bytes": settings.max_total_evidence_fetch_bytes + 1}
            },
        )
        malformed = run_deferred_decision_pass(
            existing_parts=bad,
            **(kw | {"context": replace(ctx, evidence_session=session())}),
        )
        self.assertEqual(
            malformed.hold_blocker, "v6_deferred_decision_checkpoint_unverified"
        )
        self.assertEqual(len(adapter.requests), 1)

        frozen_parts = []
        locked = kw | {
            "operation_id": "bounded-window",
            "remaining_review_calls": 0,
            "persist_part": lambda p: frozen_parts.append(p) or len(frozen_parts),
        }
        exhausted = run_deferred_decision_pass(existing_parts=[], **locked)
        self.assertIsNone(exhausted.hold_blocker)
        self.assertTrue(any(p.part_payload["kind"] == "window" for p in frozen_parts))
        self.assertEqual(len(adapter.requests), 1)
        cannot_widen = run_deferred_decision_pass(
            existing_parts=list(frozen_parts),
            **(locked | {"remaining_review_calls": 8}),
        )
        self.assertIsNone(cannot_widen.hold_blocker)
        self.assertEqual(len(adapter.requests), 1)

        # A never-sent observation may legally lack a per-row diagnostic.
        # Rebuilding the aggregate must neither invalidate the receipt nor admit it.
        def never_sent(packets, request, provider, work, records, selected, *, plan):
            for packet in packets:
                record_dispatch(
                    records[packet["candidate_id"]], None, "never_sent", None
                )
            return None, DecisionReason.UNKNOWN.value

        with patch(
            "review_sensei.review_decision.dispatch_exception_batch", never_sent
        ):
            unsent = run_deferred_decision_pass(
                existing_parts=[],
                **(kw | {"operation_id": "unsent", "persist_part": lambda _: 1}),
            )
        self.assertIsNone(unsent.hold_blocker, unsent.hold_missing_evidence)
        dp = unsent.batch_results[1].decision_pass
        self.assertEqual(dp["status"], "incomplete")
        self.assertIsNone(dp["candidates"][0]["dispatch_reason"])
        self.assertEqual(
            dp["unprocessed_reasons"],
            {DecisionReason.UNKNOWN.value: 1, "transport_timeout": 1, "refusal": 1},
        )
        self.assertEqual(len(adapter.requests), 1)

    def test_scope_and_merge_preserve_unsent_without_a_reason_as_unclassified(self):
        from review_sensei_github.v6_fresh_analysis import (
            _merge_decision_passes,
            scope_v6_batch_result_to_paths,
        )

        from review_sensei.review_decision_receipt import canonical_decision_receipt

        comments = tuple(
            replace(CLAIM, path=f"tests/{name}.py") for name in ("first", "second")
        )
        dp = _make_sample_dp(comments, unprocessed_indices=(0, 1))
        dp.update(
            schema_version="2.0",
            head_sha=HEAD,
            primary_complete=True,
            evidence_fetch_calls=0,
            evidence_fetch_bytes=0,
            unprocessed_reasons={
                DecisionReason.UNKNOWN.value: 1,
                "analysis_incomplete": 1,
            },
        )
        for index, (row, comment) in enumerate(zip(dp["candidates"], comments)):
            initialize_exception_record(
                row, comment, finding_classification="validated-inputs-v1"
            )
            if index:
                record_dispatch(row, None, "never_sent", "analysis_incomplete")
        source = ReviewResult(
            "Summary",
            comments,
            "fixture",
            review_status="partial",
            decision_pass=canonical_decision_receipt(dp),
        )
        scoped = tuple(
            scope_v6_batch_result_to_paths(source, (c.path,)) for c in comments
        )
        first = canonical_decision_receipt(scoped[0].decision_pass)
        self.assertEqual(
            first["unprocessed_reasons"], {DecisionReason.UNKNOWN.value: 1}
        )
        self.assertIsNone(first["candidates"][0]["dispatch_reason"])
        merged = _merge_decision_passes(
            scoped,
            kept_candidates=(),
            merged_comments=comments,
            merged_summary="Summary",
        )
        self.assertEqual(merged["status"], "incomplete")
        self.assertEqual(merged["unprocessed_reasons"], dp["unprocessed_reasons"])
        self.assertIsNone(merged["candidates"][0]["dispatch_reason"])

    def _verify_saved_receipt(self, gh, kwargs, *, route):
        from types import SimpleNamespace
        from unittest.mock import Mock

        from review_sensei_github.v6_maintainer_commands import (
            _build_next_state_record,
            format_maintainer_state_comment,
        )
        from review_sensei_github.v6_pilot_runner import V6PilotRunConfig, V6PilotRunner
        from review_sensei_github.v6_recovery_engine import (
            RecoveryHold,
            RecoveryRequest,
        )
        from review_sensei_github.v6_workflow_event import WorkflowOperation

        from tests.github import test_v6_post_delivery as host

        head = kwargs["head_sha"]
        state = kwargs.get("maintainer_state") or host.V6MaintainerState(head_sha=head)
        prior_reassessments = tuple(
            sorted(state.reassessed_fingerprints_for_head(head))
        )
        if prior_reassessments:
            # Incremental records require the earlier authenticated command;
            # the current verify record does not repeat its reassessments.
            previous_record = _build_next_state_record(
                previous_state=host.V6MaintainerState(head_sha=head),
                operation_id="prior-human-reassessment",
                head_sha=head,
                paused=False,
                extra_reassessed_fingerprints=prior_reassessments,
                actor="maintainer",
                updated_at="2026-12-11T00:00:00Z",
            )
            gh.comments.append(
                {
                    "id": 98,
                    "body": format_maintainer_state_comment(previous_record),
                    **host._app_meta(),
                }
            )
        record = _build_next_state_record(
            previous_state=state,
            operation_id="current-dispositions",
            head_sha=head,
            paused=False,
            actor="maintainer",
            updated_at="2026-12-12T00:00:00Z",
        )
        gh.comments.append(
            {
                "id": 99,
                "body": format_maintainer_state_comment(record),
                **host._app_meta(),
            }
        )
        scope = {
            k: kwargs[k] for k in ("owner", "repo", "repository_id", "pull_request")
        }
        event = host.GitHubEventKind.ISSUE_COMMENT
        binding = kwargs["current_binding"]
        config = V6PilotRunConfig(
            **scope,
            event=event,
            head_sha=head,
            operation_id="verify-saved-receipt",
            workflow_operation=WorkflowOperation(
                head,
                "command",
                Mock(),
                source_id=501,
                command_body="@reviewsensei verify",
                command_actor="maintainer",
            ),
        )
        ownership = SimpleNamespace(
            writer_epoch=1,
            pr_head_sha=head,
            operation_id=config.operation_id,
            repository_id=scope["repository_id"],
            pull_request=scope["pull_request"],
        )
        grant = SimpleNamespace(
            generation=1,
            lease_epoch=1,
            to_ownership_proof=Mock(return_value=ownership),
        )
        request = RecoveryRequest(
            **scope,
            operation_id=config.operation_id,
            ownership_proof=ownership,
            event=event,
            visibility=config.visibility,
            granted_scopes=config.granted_scopes,
        )
        runner = V6PilotRunner(coordinator=Mock(), workflow_token_transport=Mock())
        engine = Mock()
        engine._post_publication_record.return_value = {"id": 900}
        engine._persist_completion_receipt.return_value = (
            SimpleNamespace(record_id="receipt:verify-saved-receipt:1"),
            0,
            902,
        )
        engine.recover_and_publish.return_value = RecoveryHold(
            operation_id="verify-saved-receipt:verify",
            blocker="fixture_intercepted_analysis",
            missing_evidence=(),
        )
        native_before = list(gh.reviews)
        out = runner._execute_maintainer_command(
            config=config,
            grant=grant,
            dual_client=kwargs["dual_client"],
            engine=engine,
            request=request,
            expected_app_id=host.APP_ID,
            current_binding=binding,
            configuration=kwargs["configuration"],
            owner_comment_id=99,
        )
        # Routing may acknowledge the command, but the proof probe cannot
        # publish a check, approve or enter the provider path itself.
        self.assertEqual(gh.reviews, native_before)
        self.assertEqual(gh.check_runs, [])
        self.assertTrue(all(not t["isResolved"] for t in gh.threads))
        if route == "fresh":
            self.assertEqual(engine.recover_and_publish.call_count, 1, out[2:3])
            selected = engine.recover_and_publish.call_args.args[0]
            self.assertEqual(selected.operation_id, "verify-saved-receipt:verify")
            self.assertFalse(selected.review_remaining)
        else:
            engine.recover_and_publish.assert_not_called()
        if route == "hold":
            self.assertEqual(out[7], ())
            self.assertIsNotNone(out[2])
        elif route == "reuse":
            self.assertEqual(
                tuple(out[7]), kwargs["recovery_outcome"].published_payloads
            )
            self.assertEqual(out[7][0]["review_status"], "partial")
            self.assertEqual(out[7][0]["decision_pass"]["status"], "incomplete")
            latest_reply = next(
                c["body"]
                for c in reversed(gh.comments)
                if "<!-- reviewsensei:command-reply op=" in c["body"]
            )
            self.assertIn("Rechecking the recorded review", latest_reply)
            self.assertEqual(engine._post_publication_record.call_count, 1)
            self.assertEqual(engine._persist_completion_receipt.call_count, 1)
            return {
                **kwargs,
                "event": event,
                "recovery_outcome": None,
                "effect_kind": "issue_reply",
                "effect_endpoint_id": "issue_reply",
                "review_published_payloads": out[7],
                "maintainer_state": out[6],
            }
        return kwargs

    def test_confirmed_native_check_and_approval_use_the_same_view_of_current_proof(
        self,
    ):
        from review_sensei_github.v6_fresh_analysis import (
            _review_result_to_unresolved_payload,
        )

        from tests.core.test_decision_disproven_witness import DIFF
        from tests.core.test_decision_optional_abstention import Fail
        from tests.core.test_review_decision_engine import configuration
        from tests.github import test_v6_post_delivery as host

        decision = configuration(verdict_mode="enforce")
        config = replace(host._config_with_reviews("auto-approve"), decision=decision)
        from hashlib import sha256

        from review_sensei_github.v6_fresh_analysis import (
            V6PlannedBatch,
            _compute_hunk_id,
        )

        from review_sensei.diff import analyze_diff

        for case in (
            "witness",
            "optional",
            "human_reassessed",
            "human_unanswered",
            "human_stale_reassessment",
            "human_wrong_instance",
            "human_mixed_coverage",
            "human_missing_native_review",
            "reassessed_blocker",
            "same_head_retarget",
            "wrong_repository",
            "missing_binding",
            "missing_native_review",
            "native_id_on_reply",
        ):
            with self.subTest(case=case):
                human = case.startswith("human_")
                nonblocking = case == "optional" or human

                claim = replace(
                    CLAIM,
                    path="tests/sample.py",
                    blocking=not nonblocking,
                    effective_blocking=not nonblocking,
                    needs_human=human,
                )
                result = examine(
                    claim,
                    diff=DIFF.replace("app.py", claim.path),
                    decision=Fail("presend")
                    if nonblocking or case == "reassessed_blocker"
                    else None,
                    finding_classification="validated-inputs-v1",
                    unresolved_carried_blockers=False,
                )
                if human or case == "reassessed_blocker":
                    self.assertEqual(result.review_status, "partial")
                if case == "human_mixed_coverage":
                    from review_sensei.coverage import CoverageManifest, FileCoverage

                    result = replace(
                        result,
                        coverage=CoverageManifest(
                            enumeration_complete=True,
                            enumerated_paths=(claim.path, "fixture.bin"),
                            files=(
                                FileCoverage(claim.path, "reviewed"),
                                FileCoverage(
                                    "fixture.bin", "unsupported", reason="binary"
                                ),
                            ),
                        ),
                    )
                recid, operation = 900, "result-test-operation"

                class Repository(host._FakeGitHub):
                    def handle_wf(self, call):
                        status, headers, body = super().handle_wf(call)
                        if (
                            call["path"]
                            == f"/repos/{host.OWNER}/{host.REPO}/pulls/{host.PR_NUMBER}"
                            and isinstance(body, dict)
                        ):
                            body = {
                                **body,
                                "head": {
                                    **body["head"],
                                    "repo": {
                                        "id": host.REPO_ID
                                        if case != "wrong_repository"
                                        else 4321
                                    },
                                },
                                "base": {
                                    "sha": "f" * 40
                                    if case == "same_head_retarget"
                                    else host.BASE_A,
                                    "repo": {"id": host.REPO_ID},
                                },
                            }
                        return status, headers, body

                gh = Repository()
                gh.head_sha = HEAD
                # Bind the saved hunk inventory, exact ref tuple and reviewed bytes
                # to an App-authored plan before recording the actual review effect.
                diff = DIFF.replace("app.py", claim.path)
                digest = sha256(diff.encode()).hexdigest()
                hunk = _compute_hunk_id(claim.path, analyze_diff(diff).hunk_records[0])
                batch = V6PlannedBatch(
                    "batch-000-" + digest[:12],
                    diff,
                    digest,
                    len(diff.encode()),
                    (claim.path,),
                    (hunk,),
                    (hunk,),
                )
                inv = (
                    {
                        "path": claim.path,
                        "status": "modified",
                        "disposition": "text",
                        "hunk_ids": [hunk],
                    },
                )
                if case == "human_mixed_coverage":
                    inv += (
                        {
                            "path": "fixture.bin",
                            "status": "modified",
                            "disposition": "binary",
                            "hunk_ids": [],
                        },
                    )
                plan = BatchPlanRecord(
                    "plan",
                    operation,
                    host.BASE_A,
                    "2" * 40,
                    HEAD,
                    canonical_sha256(inv),
                    "b" * 64,
                    "f" * 64,
                    64,
                    (batch.to_plan_dict(),),
                    non_text_changes=inv[1:],
                )
                bind = {
                    "eligible": True,
                    "primary_complete": True,
                    "repository_id": host.REPO_ID,
                    "head_sha": HEAD,
                    "base_sha": host.BASE_A,
                    "merge_base_sha": plan.merge_base_sha,
                    "diff_sha256": digest,
                    "plan_sha256": canonical_sha256(record_to_dict(plan)),
                    "inventory_sha256": plan.inventory_sha256,
                    "policy_digest": plan.policy_digest,
                    "configuration_digest": plan.configuration_digest,
                    "decision_digest": decision.digest(),
                }
                payload, tags = _review_result_to_unresolved_payload(
                    result,
                    diff_sha256=bind["diff_sha256"],
                    file_inventory=inv,
                    publication_scope=(host.REPO_ID, host.PR_NUMBER, HEAD, host.BASE_A),
                    exception_binding=bind if case != "missing_binding" else None,
                    binding_metadata={
                        k: bind[k]
                        for k in (
                            "base_sha",
                            "merge_base_sha",
                            "policy_digest",
                            "inventory_sha256",
                            "configuration_digest",
                        )
                    },
                )
                sha = canonical_sha256(payload)
                native = {
                    "commit_id": HEAD,
                    "event": "COMMENT",
                    "body": payload[0]["review_body"].rstrip()
                    + "\n\n"
                    + host._effect_tag(operation, sha),
                    "comments": payload[0]["comments"],
                }
                receipt = replace(
                    host._receipt(operation), github_effect_id=recid, payload_sha256=sha
                )
                records = [
                    plan,
                    UnresolvedResultRecord(
                        "test-result", operation, HEAD, sha, tuple(payload), tuple(tags)
                    ),
                    host.WriteIntentRecord(
                        record_id="test-intent",
                        operation_id=operation,
                        writer_epoch=1,
                        pr_head_sha=HEAD,
                        effect_kind="pr_review_publish",
                        payload_sha256=sha,
                        target_digest=canonical_sha256(native),
                        target_location=f"/repos/{host.OWNER}/{host.REPO}/pulls/{host.PR_NUMBER}/reviews",
                    ),
                    receipt,
                ]
                for record in records:
                    gh.comments.append(
                        {
                            "id": len(gh.comments) + 1,
                            "body": host.format_v6_record_marker(record),
                            **host._app_meta(),
                        }
                    )
                gh.reviews.append(
                    {
                        "id": recid,
                        "state": "COMMENTED",
                        "commit_id": HEAD,
                        "body": native["body"],
                        **host._app_meta(),
                    }
                )
                gh.threads.append(
                    {
                        "id": "thread-original",
                        "isResolved": False,
                        "path": claim.path,
                        "originalLine": claim.line,
                        "diffSide": claim.side,
                        "comments": {
                            "nodes": [
                                {
                                    "databaseId": recid,
                                    "body": native["comments"][0]["body"],
                                    "author": {
                                        "login": "reviewsensei",
                                        "__typename": "Bot",
                                    },
                                    "originalCommit": {"oid": HEAD},
                                    "pullRequestReview": {
                                        "databaseId": recid,
                                        "commit": {"oid": HEAD},
                                    },
                                }
                            ]
                        },
                    }
                )
                outcome = host.RecoveryCompleted(
                    operation,
                    HEAD,
                    receipt,
                    recid,
                    False,
                    False,
                    published_payloads=tuple(payload),
                )
                client, _, _ = gh.client()
                kwargs = dict(
                    approval_writer=host.V6ApprovalWriter(1, 1, lambda *_: None),
                    dual_client=client,
                    owner=host.OWNER,
                    repo=host.REPO,
                    repository_id=host.REPO_ID,
                    pull_request=host.PR_NUMBER,
                    head_sha=HEAD,
                    event=host.GitHubEventKind.PULL_REQUEST,
                    visibility=host.RepositoryVisibility.PUBLIC,
                    granted_scopes=host.WORKFLOW_READ_ONLY_SCOPES,
                    capabilities=("review_publish", "check_publish"),
                    outcome_status="completed",
                    recovery_outcome=outcome,
                    configuration=config,
                    expected_app_id=host.APP_ID,
                    expected_bot_login=host.BOT_LOGIN,
                    expected_bot_user_id=host.BOT_USER_ID,
                    current_binding=V6ReviewBinding(
                        host.BASE_A, plan.policy_digest, plan.configuration_digest
                    ),
                )
                if case == "native_id_on_reply":
                    fake_reply = replace(
                        outcome,
                        operation_id="ask-maintainer",
                        github_effect_id=9900,
                        receipt=host._receipt("ask-maintainer"),
                        published_payloads=(),
                    )
                    kwargs |= dict(
                        effect_kind="inline_reply",
                        review_published_payloads=tuple(payload),
                        recovery_outcome=fake_reply,
                    )
                if (
                    human and case != "human_unanswered"
                ) or case == "reassessed_blocker":
                    target = finding_instance_fingerprint(claim)
                    kwargs["maintainer_state"] = host.V6MaintainerState(
                        head_sha=HEAD,
                        reassessed_human_by_head={
                            (
                                "d" * 40 if case == "human_stale_reassessment" else HEAD
                            ): ("e" * 64 if case == "human_wrong_instance" else target,)
                        },
                    )
                if case in {"missing_native_review", "human_missing_native_review"}:
                    gh.reviews.clear()
                if case in {
                    "human_reassessed",
                    "human_unanswered",
                    "human_stale_reassessment",
                    "human_wrong_instance",
                    "human_mixed_coverage",
                    "human_missing_native_review",
                }:
                    kwargs = self._verify_saved_receipt(
                        gh,
                        kwargs,
                        route=(
                            "reuse"
                            if case == "human_reassessed"
                            else "hold"
                            if case == "human_missing_native_review"
                            else "fresh"
                        ),
                    )
                out = host.run_v6_post_delivery(**kwargs)
                if case in {
                    "witness",
                    "optional",
                    "native_id_on_reply",
                    "human_reassessed",
                }:
                    self.assertTrue(out.approval_review_id, out)
                    self.assertEqual(gh.check_runs[-1]["conclusion"], "success")
                    self.assertEqual(
                        [r["state"] for r in gh.reviews], ["COMMENTED", "APPROVED"]
                    )
                else:
                    self.assertIsNone(out.approval_review_id, out)
                    self.assertNotEqual(out.check_conclusion, "success", out)
                self.assertTrue(
                    any(claim.body in c["body"] for c in native["comments"])
                )
                self.assertEqual(result.comments[0].blocking, not nonblocking)
                self.assertEqual(result.comments[0].needs_human, human)

    def test_duplicate_annotation_requires_exactly_one_open_association_and_never_clears(
        self,
    ):
        from review_sensei_github.v6_exception_policy import (
            link_confirmed_original_threads,
        )

        from tests.core.test_review_decision_engine import DecisionFixture

        result = examine(
            decision=DecisionFixture(answers={"duplicate": "same_concern"})
        )
        original = result.decision_pass["candidates"][0]
        self.assertEqual(original["settlement"], "needs_human")
        row = {
            "new_finding_id": finding_instance_fingerprint(CLAIM),
            "status": "still_present",
            "head_sha": HEAD,
            "evidence_path": CLAIM.path,
            "evidence_excerpt": "return False",
            "thread_id": "PRRT_test123",
        }
        observed = link_confirmed_original_threads(result, (row,), HEAD)
        self.assertEqual(
            observed.decision_pass["candidates"][0]["settlement"], "same_as_open"
        )
        self.assertEqual(
            observed.decision_pass["candidates"][0]["open_thread_id"], row["thread_id"]
        )
        self.assertEqual(observed.comments, result.comments)
        self.assertEqual(observed.review_status, result.review_status)
        self.assertTrue(observed.comments[0].blocks_approval)
        for rows in (
            ({**row, "head_sha": "3" * 40},),
            ({**row, "thread_id": None},),
            ({**row, "evidence_path": "other.py"},),
            (row, {**row, "thread_id": "competing"}),
        ):
            self.assertEqual(
                link_confirmed_original_threads(result, rows, HEAD), result
            )
