"""Safe settlement needs new exact App evidence, not a historical partial receipt."""

from __future__ import annotations

import unittest
from dataclasses import replace

import test_review_decision_engine as fixtures
import test_v6_post_delivery as hosted
from review_sensei_github.v6_fresh_analysis import (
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
    record_to_dict,
)

from review_sensei.coverage import CoverageManifest, FileCoverage
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewResult
from review_sensei.review_decision_receipt import strip_legacy_completeness

HEAD = "b" * 40
BASE = "a" * 40
HUNK = "src/a.py#h1:1,1+1,1:0a0b0c0d0e0f0001"
DIFF = "f" * 64


class LegacySettlementProofTests(unittest.TestCase):
    def setUp(self) -> None:
        local = fixtures.ReviewDecisionEngineTests()
        self.result = (
            local.service(
                fixtures.ReviewFixture(
                    comments=[
                        fixtures.comment(
                            "src/a.py", body="Proof for first human question."
                        ),
                        fixtures.comment(
                            "src/a.py", body="Proof for separate human question."
                        ),
                    ]
                ),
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
        self.claims = tuple(
            finding_instance_fingerprint(c) for c in self.result.comments
        )
        self.assertEqual(len(set(self.claims)), 2)
        inv = [
            {
                "path": "src/a.py",
                "disposition": "text",
                "status": "modified",
                "hunk_ids": [HUNK],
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
            batches=({"batch_id": "batch-one", "primary_hunk_ids": [HUNK]},),
        )
        plan_sha = canonical_sha256(record_to_dict(self.plan))
        proof = build_legacy_settlement_binding(
            result=self.result,
            repository_id=1,
            head_sha=HEAD,
            plan_sha256=plan_sha,
            diff_sha256=DIFF,
            covered_hunks=(HUNK,),
        )
        self.assertIsNotNone(proof)
        payload, tags = _review_result_to_unresolved_payload(
            self.result,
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
