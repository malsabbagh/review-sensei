"""Safe settlement needs new exact App evidence, not a historical partial receipt."""

from __future__ import annotations

import unittest
from dataclasses import replace

import test_review_decision_engine as fixtures
import test_v6_post_delivery as hosted
from review_sensei_github.v6_fresh_analysis import (
    _merge_batch_results,
    _review_result_to_unresolved_payload,
    serialize_v6_finding,
)
from review_sensei_github.v6_legacy_settlement import (
    LEGACY_SETTLEMENT_BINDING,
    build_legacy_settlement_binding,
    project_legacy_settlement,
    verify_legacy_settlement_binding,
)
from review_sensei_github.v6_maintainer_commands import (
    V6MaintainerDisposition,
    V6MaintainerState,
)
from review_sensei_github.v6_post_delivery import V6ReviewBinding, run_v6_post_delivery
from review_sensei_github.v6_recovery_engine import RecoveryCompleted, _effect_tag
from review_sensei_github.v6_recovery_ledger import (
    BatchOutputRecord,
    BatchPlanRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    format_v6_record_marker,
    parse_v6_record_marker,
    record_to_dict,
)

from review_sensei.coverage import CoverageManifest, FileCoverage
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewResult
from review_sensei.review_decision_receipt import strip_legacy_completeness

HEAD = "b" * 40
BASE = "a" * 40
HUNK = "src/a.py#h1:1,1+1,1:0a0b0c0d0e0f0001"
CLEAN_HUNK = "src/a.py#h2:8,1+8,1:0a0b0c0d0e0f0002"
DIFF = "f" * 64


class LegacySettlementProofTests(unittest.TestCase):
    def _review(self, comments):
        local = fixtures.ReviewDecisionEngineTests()
        return (
            local.service(
                fixtures.ReviewFixture(comments=comments),
                fixtures.DecisionFixture(answers={"next": "human_review"}),
            )
            .run(
                local.request(
                    "src/a.py",
                    repository="owner/repo",
                    pull_request_number=7,
                    base_sha=BASE,
                    head_sha=HEAD,
                )
            )
            .result
        )

    def setUp(self) -> None:
        self.result = self._review(
            [
                fixtures.comment("src/a.py", body="Proof for first human question."),
                fixtures.comment("src/a.py", body="Proof for separate human question."),
            ]
        )
        self.claims = tuple(
            finding_instance_fingerprint(c) for c in self.result.comments
        )
        self.assertEqual(len(set(self.claims)), 2)
        self._publish(self.result)

    def _publish(self, merged, *, include_clean=False):
        batches = [{"batch_id": "batch-one", "primary_hunk_ids": [HUNK]}]
        if include_clean:
            batches.append({"batch_id": "batch-two", "primary_hunk_ids": [CLEAN_HUNK]})
        hunks = [h for batch in batches for h in batch["primary_hunk_ids"]]
        inv = [
            {
                "path": "src/a.py",
                "disposition": "text",
                "status": "modified",
                "hunk_ids": hunks,
            }
        ]
        self.plan = BatchPlanRecord(
            record_id="plan",
            operation_id="op",
            base_sha=BASE,
            merge_base_sha=BASE,
            pr_head_sha=HEAD,
            inventory_sha256=canonical_sha256(inv),
            policy_digest="c" * 64,
            configuration_digest="d" * 64,
            max_provider_calls=8,
            batches=tuple(batches),
        )
        plan_sha = canonical_sha256(record_to_dict(self.plan))
        proof = build_legacy_settlement_binding(
            result=merged,
            repository_id=1,
            head_sha=HEAD,
            plan_sha256=plan_sha,
            diff_sha256=DIFF,
            covered_hunks=hunks,
        )
        self.assertIsNotNone(proof)
        payload, tags = _review_result_to_unresolved_payload(
            merged,
            diff_sha256=DIFF,
            file_inventory=inv,
            binding_metadata={
                "base_sha": BASE,
                "merge_base_sha": BASE,
                "policy_digest": self.plan.policy_digest,
                "configuration_digest": self.plan.configuration_digest,
                "inventory_sha256": self.plan.inventory_sha256,
            },
            legacy_settlement_binding=proof,
        )
        self.publication = UnresolvedResultRecord(
            record_id="result",
            operation_id="op",
            pr_head_sha=HEAD,
            payload_sha256=canonical_sha256(payload),
            findings_payload=tuple(payload),
            required_evidence_digests=tuple(tags),
        )
        self.output = BatchOutputRecord(
            record_id="batch-output",
            operation_id="op",
            batch_id="batch-one",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=(HUNK,),
            findings=tuple(serialize_v6_finding(c) for c in self.result.comments),
            summary=self.result.summary,
            provider=self.result.provider,
            model=self.result.model,
            review_status="partial",
            decision_pass=self.result.decision_pass,
        )

    def _proof(self, publication, plan, records, *, repo_id=1):
        return verify_legacy_settlement_binding(
            result=publication,
            plan=plan,
            records=records,
            repository_id=repo_id,
        )

    def _project(
        self, result=None, claims=None, authenticated=True, head=HEAD, carried=False
    ):
        return project_legacy_settlement(
            self.result if result is None else result,
            authenticated=authenticated,
            head_sha=head,
            accepted_instances=frozenset(self.claims if claims is None else claims),
            has_carried_obligation=carried,
        )

    def test_proof_requires_all_batches_and_every_exact_instance(self):
        self.assertTrue(self._proof(self.publication, self.plan, [self.output]))
        projection = self._project()
        self.assertEqual(projection.review_status, "complete")
        self.assertIsNone(projection.decision_pass)
        self.assertIsNotNone(self.result.decision_pass)
        self.assertEqual(projection.comments, self.result.comments)
        alias = self.result.decision_pass["candidates"][0]["fingerprint"]
        for claims in ((), self.claims[:1], (alias,)):
            with self.subTest(claims=claims):
                self.assertIs(self._project(claims=claims), self.result)

    def test_reviewed_clean_batch_preserves_exact_claims_but_never_replaces_proof(self):
        clean = self._review([])
        self.assertNotIn("candidate_claims", clean.decision_pass)
        self.assertEqual(clean.decision_pass["candidates"], [])

        def merge(held, clean_first):
            return _merge_batch_results(
                (clean, held) if clean_first else (held, clean),
                provider_name=self.result.provider,
                model_name=self.result.model,
                has_unsupported=False,
            )

        unbound = dict(self.result.decision_pass)
        del unbound["candidate_claims"]
        for first in (True, False):
            with self.subTest(clean_first=first):
                missing = merge(replace(self.result, decision_pass=unbound), first)
                self.assertNotIn("candidate_claims", missing.decision_pass)
                self.assertIs(self._project(result=missing), missing)
                merged = merge(self.result, first)
                self.assertEqual(merged.review_status, "partial")
                self.assertEqual(
                    merged.decision_pass["candidate_claims"], list(self.claims)
                )
                self._publish(merged, include_clean=True)
                other = replace(
                    self.output,
                    record_id="clean-output",
                    batch_id="batch-two",
                    hunk_ids_reviewed=(CLEAN_HUNK,),
                    summary=clean.summary,
                    findings=(),
                    review_status=clean.review_status,
                    decision_pass=clean.decision_pass,
                )
                outputs = (other, self.output) if first else (self.output, other)
                publication, plan, *replayed = (
                    parse_v6_record_marker(format_v6_record_marker(r))
                    for r in (self.publication, self.plan, *outputs)
                )
                authenticated = self._proof(publication, plan, replayed)
                self.assertTrue(authenticated)
                self.assertEqual(
                    self._project(
                        result=merged, authenticated=authenticated
                    ).review_status,
                    "complete",
                )
                for invalid in (
                    [self.output],
                    [self.output, replace(other, review_status="partial")],
                    [self.output, replace(other, hunk_ids_reviewed=(HUNK,))],
                    [other, replace(self.output, decision_pass=unbound)],
                ):
                    self.assertFalse(self._proof(publication, plan, invalid))

    def test_missing_stale_or_conflicting_plans_are_not_proof(self):
        for plan in (
            None,
            replace(self.plan, pr_head_sha="e" * 40),
            replace(self.plan, base_sha="e" * 40),
            replace(self.plan, operation_id="other-op"),
        ):
            with self.subTest(plan=plan):
                self.assertFalse(self._proof(self.publication, plan, [self.output]))
        self.assertFalse(
            self._proof(self.publication, self.plan, [self.output], repo_id=2)
        )
        for rows in (
            [],
            [self.output, self.output],
            [replace(self.output, hunk_ids_reviewed=("wrong",))],
            [replace(self.output, decision_pass=None)],
            [replace(self.output, findings=self.output.findings[:1])],
        ):
            with self.subTest(rows=rows):
                self.assertFalse(self._proof(self.publication, self.plan, rows))

    def test_candidate_swaps_recheck_original_scope_and_dispositions(self):
        row = dict(self.result.decision_pass)
        row["candidate_claims"] = list(reversed(self.claims))
        swapped = replace(self.result, decision_pass=row)
        self.assertIs(self._project(result=swapped), swapped)
        altered = self.result.to_dict()["decision_pass"]
        altered["candidates"][0]["verification"] = "supported"
        self.assertFalse(
            self._proof(
                self.publication,
                self.plan,
                [replace(self.output, decision_pass=altered)],
            )
        )
        self.assertIs(self._project(authenticated=False), self.result)
        self.assertIs(self._project(head="e" * 40), self.result)
        self.assertIs(self._project(carried=True), self.result)
        self.assertFalse(
            self._proof(
                replace(self.publication, required_evidence_digests=()),
                self.plan,
                [self.output],
            )
        )

    def test_absent_provenance_and_unsupported_or_unknown_states_stay_partial(self):
        legacy = replace(
            self.result,
            decision_pass=strip_legacy_completeness(self.result.decision_pass),
        )
        self.assertIs(self._project(result=legacy), legacy)
        unbound = tuple(
            {k: v for k, v in envelope.items() if k != LEGACY_SETTLEMENT_BINDING}
            for envelope in self.publication.findings_payload
        )
        self.assertFalse(
            self._proof(
                replace(
                    self.publication,
                    findings_payload=unbound,
                    payload_sha256=canonical_sha256(unbound),
                ),
                self.plan,
                [self.output],
            )
        )
        for flags in (
            {
                "coverage": CoverageManifest(
                    enumeration_complete=True,
                    enumerated_paths=("src/a.py",),
                    files=(FileCoverage("src/a.py", "unsupported", reason="binary"),),
                ),
            },
            {"persistence_status": "capacity-exceeded"},
            {"coverage_mode": "incremental"},
        ):
            with self.subTest(flags=flags):
                invalid = replace(self.result, **flags)
                self.assertIs(self._project(result=invalid), invalid)

    def _hosted_case(
        self,
        *,
        missing_plan=False,
        foreign_native=False,
        stale_disposition=False,
        head_race=False,
        deferred=False,
    ):
        class SameRepository(hosted._FakeGitHub):
            def handle_wf(self, call):
                code, headers, body = super().handle_wf(call)
                if (
                    call["method"] == "GET"
                    and call["path"]
                    == f"/repos/{hosted.OWNER}/{hosted.REPO}/pulls/{hosted.PR_NUMBER}"
                ):
                    body = {
                        **body,
                        "draft": False,
                        "head": {
                            "sha": "e" * 40 if head_race else self.head_sha,
                            "repo": {"id": hosted.REPO_ID},
                        },
                        "base": {"sha": BASE, "repo": {"id": hosted.REPO_ID}},
                    }
                return code, headers, body

        gh = SameRepository()
        gh.head_sha = HEAD
        proof = build_legacy_settlement_binding(
            result=self.result,
            repository_id=hosted.REPO_ID,
            head_sha=HEAD,
            plan_sha256=canonical_sha256(record_to_dict(self.plan)),
            diff_sha256=DIFF,
            covered_hunks=(HUNK,),
        )
        payload = (
            {
                **self.publication.findings_payload[0],
                LEGACY_SETTLEMENT_BINDING: proof,
            },
        )
        digest = canonical_sha256(payload)
        result_record = replace(
            self.publication, findings_payload=payload, payload_sha256=digest
        )
        native = {
            "commit_id": HEAD,
            "event": "COMMENT",
            "body": f"{payload[0]['review_body'].rstrip()}\n\n{_effect_tag(self.plan.operation_id, digest)}",
            "comments": payload[0]["comments"],
        }
        intent = WriteIntentRecord(
            record_id="intent-v1",
            operation_id=self.plan.operation_id,
            writer_epoch=1,
            pr_head_sha=HEAD,
            effect_kind="pr_review_publish",
            payload_sha256=digest,
            target_digest=canonical_sha256(native),
            target_location=f"/repos/{hosted.OWNER}/{hosted.REPO}/pulls/{hosted.PR_NUMBER}/reviews",
        )
        receipt = replace(
            hosted._receipt(self.plan.operation_id),
            github_effect_id=7008,
            payload_sha256=digest,
            writer_epoch=1,
        )
        records = (() if missing_plan else (self.plan,)) + (
            self.output,
            result_record,
            intent,
            receipt,
        )
        for rec in records:
            gh.comments.append(
                {
                    "id": len(gh.comments) + 1,
                    "body": format_v6_record_marker(rec),
                    **hosted._app_meta(),
                }
            )
        gh.reviews.append(
            {
                "id": 7008,
                "state": "COMMENTED",
                "commit_id": HEAD,
                "body": native["body"],
                **(
                    {"user": hosted._human_user()}
                    if foreign_native
                    else hosted._app_meta()
                ),
            }
        )
        disposition = V6MaintainerState(
            head_sha=HEAD,
            dispositions=tuple(
                V6MaintainerDisposition(
                    fingerprint=claim,
                    action="defer" if deferred else "accept-risk",
                    reason="independently assessed",
                    actor="maintainer",
                    head_sha="e" * 40 if stale_disposition else HEAD,
                    recorded_at="2026-12-11T03:00:00Z",
                )
                for claim in self.claims
            ),
        )
        client, _, _ = gh.client()
        return run_v6_post_delivery(
            dual_client=client,
            owner=hosted.OWNER,
            repo=hosted.REPO,
            repository_id=hosted.REPO_ID,
            pull_request=hosted.PR_NUMBER,
            head_sha=HEAD,
            event=hosted.GitHubEventKind.ISSUE_COMMENT,
            visibility=hosted.RepositoryVisibility.PUBLIC,
            granted_scopes=hosted.WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id=self.plan.operation_id,
                pr_head_sha=HEAD,
                receipt=receipt,
                github_effect_id=7008,
                reconciled_from_existing_effect=True,
                used_pr_resident_result=True,
                published_payloads=payload,
            ),
            expected_app_id=hosted.APP_ID,
            expected_bot_login=hosted.BOT_LOGIN,
            expected_bot_user_id=hosted.BOT_USER_ID,
            configuration=hosted._config_with_reviews("auto-approve"),
            maintainer_state=disposition,
            approval_writer=hosted.V6ApprovalWriter(1, 1, lambda *_: None),
            current_binding=V6ReviewBinding(
                BASE, self.plan.policy_digest, self.plan.configuration_digest
            ),
        )

    def test_hosted_gate_rechecks_durable_native_and_current_head_proof(self):
        yes = self._hosted_case()
        self.assertEqual(yes.check_conclusion, "success", yes.diagnostics)
        self.assertIsNotNone(yes.approval_review_id, yes.diagnostics)
        for bad in (
            "missing_plan",
            "foreign_native",
            "stale_disposition",
            "head_race",
            "deferred",
        ):
            with self.subTest(bad=bad):
                result = self._hosted_case(**{bad: True})
                self.assertEqual(
                    result.check_conclusion, "action_required", result.diagnostics
                )
                self.assertIsNone(result.approval_review_id)

    def test_unavailable_verification_cannot_be_disposed_into_complete(self):
        dp = self.result.to_dict()["decision_pass"]
        dp["candidates"][0]["verification"] = "unavailable"
        dp["partial_reasons"] = ["human_review_required", "verification_unavailable"]
        result = ReviewResult.from_dict({**self.result.to_dict(), "decision_pass": dp})
        self.assertIs(self._project(result=result), result)
        self.assertFalse(
            self._proof(
                self.publication,
                self.plan,
                [replace(self.output, decision_pass=dp)],
            )
        )

    def test_multi_run_adopted_outputs_and_deferred_outcomes_authenticate_legacy_settlement(
        self,
    ) -> None:
        from copy import deepcopy

        from review_sensei_github.v6_recovery_engine import (
            _split_batch_plan_into_parts,
        )
        from review_sensei_github.v6_recovery_ledger import (
            ReassessmentPartRecord,
            _to_json_compatible,
        )

        from review_sensei.review_decision_receipt import (
            LEGACY_CLAIMS,
            strip_legacy_completeness,
            with_legacy_completeness,
        )

        # Op 1 produces batch-one (with c0000 initially verification="unavailable"),
        # Op 2 produces clean batch-two and sets c0000 to verify_further (settled
        # post-op to human_review/unavailable), and Op 3 (split manifest+parts)
        # verifies c0000 using op2's updated originating_output_sha256.
        clean = self._review([])
        merged = _merge_batch_results(
            (self.result, clean),
            provider_name=self.result.provider,
            model_name=self.result.model,
            has_unsupported=False,
        )
        b1_dict = {"batch_id": "batch-one", "primary_hunk_ids": [HUNK]}
        b2_dict = {"batch_id": "batch-two", "primary_hunk_ids": [CLEAN_HUNK]}
        inv = [
            {
                "path": "src/a.py",
                "disposition": "text",
                "status": "modified",
                "hunk_ids": [HUNK, CLEAN_HUNK],
            }
        ]
        inv_sha = canonical_sha256(inv)
        p1 = BatchPlanRecord(
            record_id="plan-op1",
            operation_id="op1",
            base_sha=BASE,
            merge_base_sha=BASE,
            pr_head_sha=HEAD,
            inventory_sha256=inv_sha,
            policy_digest="c" * 64,
            configuration_digest="d" * 64,
            max_provider_calls=8,
            batches=(b1_dict, b2_dict),
        )
        p2 = replace(p1, record_id="plan-op2", operation_id="op2")
        p3 = replace(p1, record_id="plan-op3", operation_id="op3")
        p1_sha = canonical_sha256(record_to_dict(p1))
        p2_sha = canonical_sha256(record_to_dict(p2))
        p3_sha, p3_parts, p3_manifest = _split_batch_plan_into_parts(
            p3, input_digest="in3"
        )

        dp1_unavail = deepcopy(self.result.decision_pass)
        dp1_unavail["candidates"][0]["verification"] = "unavailable"
        dp1_unavail["partial_reasons"] = [
            "human_review_required",
            "verification_unavailable",
        ]
        out1 = BatchOutputRecord(
            record_id="out-op1-b1",
            operation_id="op1",
            batch_id="batch-one",
            plan_sha256=p1_sha,
            hunk_ids_reviewed=(HUNK,),
            findings=tuple(serialize_v6_finding(c) for c in self.result.comments),
            summary=self.result.summary,
            provider=self.result.provider,
            model=self.result.model,
            review_status="partial",
            decision_pass=dp1_unavail,
        )
        out2 = BatchOutputRecord(
            record_id="out-op2-b2",
            operation_id="op2",
            batch_id="batch-two",
            plan_sha256=p2_sha,
            hunk_ids_reviewed=(CLEAN_HUNK,),
            findings=(),
            summary=clean.summary,
            provider=clean.provider,
            model=clean.model,
            review_status="complete",
            decision_pass=clean.decision_pass,
        )
        out1_dict = record_to_dict(out1)
        out1_sha = canonical_sha256(
            {
                "output_record": out1_dict,
                "decision_pass": _to_json_compatible(dp1_unavail),
            }
        )
        zero_charge = {
            "calls": 1,
            "input_bytes": 100,
            "output_bytes": 50,
            "output_reserved": 50,
            "elapsed_ms": 10,
        }
        # Superseded output for batch-two with its own deferred intent/outcome.
        superseded_out2 = replace(
            out2,
            record_id="out-op1-b2-old",
            operation_id="op1",
            plan_sha256=p1_sha,
        )
        sup_binding = canonical_sha256({"b": "op1-b2-0"})
        sup_digest = canonical_sha256({"req": "sup"})
        sup_intent = ReassessmentPartRecord(
            record_id="deferred-decision:op1:intent:batch-two:000:sup",
            operation_id="op1",
            pr_head_sha=HEAD,
            binding=sup_binding,
            part_payload={
                "kind": "intent",
                "originating_batch_id": "batch-two",
                "originating_output_record_id": superseded_out2.record_id,
                "originating_output_sha256": canonical_sha256(
                    {
                        "output_record": record_to_dict(superseded_out2),
                        "decision_pass": _to_json_compatible(
                            superseded_out2.decision_pass
                        ),
                    }
                ),
                "request_kind": "verification",
                "request_seq": 0,
                "candidate_ids": ["c0000"],
                "request_digest": sup_digest,
            },
        )
        sup_outcome = ReassessmentPartRecord(
            record_id="deferred-decision:op1:outcome:batch-two:000:sup",
            operation_id="op1",
            pr_head_sha=HEAD,
            binding=sup_binding,
            part_payload={
                "kind": "outcome",
                "intent_record_id": sup_intent.record_id,
                "originating_batch_id": "batch-two",
                "request_kind": "verification",
                "request_seq": 0,
                "candidate_ids": ["c0000"],
                "request_digest": sup_digest,
                "actual_charge": dict(zero_charge),
                "status": "verified",
                "candidate_updates": [],
            },
        )
        bind2 = canonical_sha256({"b": "op2-b1-0"})
        req2 = canonical_sha256({"req": "op2"})
        intent2 = ReassessmentPartRecord(
            record_id="deferred-decision:op2:intent:batch-one:000:mid",
            operation_id="op2",
            pr_head_sha=HEAD,
            binding=bind2,
            part_payload={
                "kind": "intent",
                "originating_batch_id": "batch-one",
                "originating_output_record_id": out1.record_id,
                "originating_output_sha256": out1_sha,
                "request_kind": "decision",
                "request_seq": 0,
                "candidate_ids": ["c0000"],
                "request_digest": req2,
            },
        )
        intermediate_cand = dict(self.result.decision_pass["candidates"][0])
        intermediate_cand["action"] = "verify_further"
        intermediate_cand["verification"] = "not_requested"
        outcome2 = ReassessmentPartRecord(
            record_id="deferred-decision:op2:outcome:batch-one:000:mid",
            operation_id="op2",
            pr_head_sha=HEAD,
            binding=bind2,
            part_payload={
                "kind": "outcome",
                "intent_record_id": intent2.record_id,
                "originating_batch_id": "batch-one",
                "request_kind": "decision",
                "request_seq": 0,
                "candidate_ids": ["c0000"],
                "request_digest": req2,
                "actual_charge": dict(zero_charge),
                "status": "assessed",
                "candidate_updates": [intermediate_cand],
            },
        )
        # Op 2 post-op receipt settles verify_further -> human_review/unavailable
        # and increments counters from op2's charge.
        op2_cand = {
            **intermediate_cand,
            "action": "human_review",
            "verification": "unavailable",
        }
        op2_dp = with_legacy_completeness(
            {
                **strip_legacy_completeness(dp1_unavail),
                "schema_version": "1.0",
                "status": "incomplete",
                "candidates": [op2_cand, *dp1_unavail["candidates"][1:]],
                "calls": dp1_unavail["calls"] + 1,
                "input_bytes": dp1_unavail["input_bytes"] + 100,
                "output_bytes": dp1_unavail["output_bytes"] + 50,
                "output_reserved": dp1_unavail["output_reserved"] + 50,
                "elapsed_ms": dp1_unavail["elapsed_ms"] + 10,
                "verification_called": bool(dp1_unavail.get("verification_called")),
            },
            head_sha=HEAD,
            claims=dp1_unavail[LEGACY_CLAIMS],
            primary_complete=True,
            inventory_changed=False,
        )
        op2_sha = canonical_sha256(
            {"output_record": out1_dict, "decision_pass": op2_dp}
        )
        binding = canonical_sha256({"b": "op3-b1-0"})
        req_digest = canonical_sha256({"req": 0})
        intent3 = ReassessmentPartRecord(
            record_id="deferred-decision:op3:intent:batch-one:000:abc",
            operation_id="op3",
            pr_head_sha=HEAD,
            binding=binding,
            part_payload={
                "kind": "intent",
                "originating_batch_id": "batch-one",
                "originating_output_record_id": out1.record_id,
                "originating_output_sha256": op2_sha,
                "request_kind": "verification",
                "request_seq": 0,
                "candidate_ids": ["c0000"],
                "request_digest": req_digest,
            },
        )
        outcome3 = ReassessmentPartRecord(
            record_id="deferred-decision:op3:outcome:batch-one:000:abc",
            operation_id="op3",
            pr_head_sha=HEAD,
            binding=binding,
            part_payload={
                "kind": "outcome",
                "intent_record_id": intent3.record_id,
                "originating_batch_id": "batch-one",
                "request_kind": "verification",
                "request_seq": 0,
                "candidate_ids": ["c0000"],
                "request_digest": req_digest,
                "actual_charge": dict(zero_charge),
                "status": "verified",
                "candidate_updates": [self.result.decision_pass["candidates"][0]],
            },
        )

        proof = build_legacy_settlement_binding(
            result=merged,
            repository_id=1,
            head_sha=HEAD,
            plan_sha256=p3_sha,
            diff_sha256=DIFF,
            covered_hunks=[HUNK, CLEAN_HUNK],
        )
        self.assertIsNotNone(proof)
        payload, tags = _review_result_to_unresolved_payload(
            merged,
            diff_sha256=DIFF,
            file_inventory=inv,
            binding_metadata={
                "base_sha": BASE,
                "merge_base_sha": BASE,
                "policy_digest": p3.policy_digest,
                "configuration_digest": p3.configuration_digest,
                "inventory_sha256": inv_sha,
            },
            legacy_settlement_binding=proof,
            prior_head_sha="e" * 40,
            carried_forward_findings=[{"finding": "prior"}],
            prior_finding_dispositions=[{"status": "fixed"}],
        )
        pub = UnresolvedResultRecord(
            record_id="result-op3",
            operation_id="op3",
            pr_head_sha=HEAD,
            payload_sha256=canonical_sha256(payload),
            findings_payload=tuple(payload),
            required_evidence_digests=tuple(tags),
        )
        records = [
            p1,
            superseded_out2,
            out1,
            sup_intent,
            sup_outcome,
            p2,
            out2,
            intent2,
            outcome2,
            *p3_parts,
            p3_manifest,
            intent3,
            outcome3,
        ]
        self.assertTrue(
            verify_legacy_settlement_binding(
                result=pub,
                plan=p3,
                records=records,
                repository_id=1,
            )
        )
        # Reversing op3 -> op2 leaves c0000 unavailable -> chronological order matters.
        self.assertFalse(
            verify_legacy_settlement_binding(
                result=pub,
                plan=p3,
                records=[
                    p1,
                    out1,
                    *p3_parts,
                    p3_manifest,
                    p2,
                    out2,
                    intent3,
                    outcome3,
                    intent2,
                    outcome2,
                ],
                repository_id=1,
            )
        )
        # Projecting remains blocked if carried obligation is still open.
        self.assertIs(self._project(result=merged, carried=True), merged)
        self.assertEqual(
            self._project(result=merged, carried=False).review_status, "complete"
        )
        # Tampered originating_output_sha256 -> fails closed.
        bad_intent = replace(
            intent3,
            part_payload={
                **intent3.part_payload,
                "originating_output_sha256": "0" * 64,
            },
        )
        self.assertFalse(
            verify_legacy_settlement_binding(
                result=pub,
                plan=p3,
                records=[
                    p1,
                    out1,
                    p2,
                    out2,
                    intent2,
                    outcome2,
                    *p3_parts,
                    p3_manifest,
                    bad_intent,
                    outcome3,
                ],
                repository_id=1,
            )
        )
        # Out-of-scope candidate_updates (candidate_id not in intent candidate_ids) -> fails closed.
        other_cand = {
            **self.result.decision_pass["candidates"][0],
            "candidate_id": "c9999",
        }
        bad_scope_outcome = replace(
            outcome3,
            part_payload={
                **outcome3.part_payload,
                "candidate_updates": [other_cand],
            },
        )
        self.assertFalse(
            verify_legacy_settlement_binding(
                result=pub,
                plan=p3,
                records=[
                    p1,
                    out1,
                    p2,
                    out2,
                    intent2,
                    outcome2,
                    *p3_parts,
                    p3_manifest,
                    intent3,
                    bad_scope_outcome,
                ],
                repository_id=1,
            )
        )
        # Missing deferred outcome leaves verification="unavailable" -> fails closed.
        self.assertFalse(
            verify_legacy_settlement_binding(
                result=pub,
                plan=p3,
                records=[
                    p1,
                    out1,
                    p2,
                    out2,
                    intent2,
                    outcome2,
                    *p3_parts,
                    p3_manifest,
                    intent3,
                ],
                repository_id=1,
            )
        )
        # Tampered deferred binding -> fails closed.
        bad_outcome = replace(outcome3, binding="0" * 64)
        self.assertFalse(
            verify_legacy_settlement_binding(
                result=pub,
                plan=p3,
                records=[
                    p1,
                    out1,
                    p2,
                    out2,
                    intent2,
                    outcome2,
                    *p3_parts,
                    p3_manifest,
                    intent3,
                    bad_outcome,
                ],
                repository_id=1,
            )
        )
