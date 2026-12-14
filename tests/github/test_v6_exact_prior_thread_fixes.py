"""A proved historical thread fix cannot clear a related current finding or a Decision hold."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest import mock

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_finding_history import (
    PriorFinding,
    exact_fixed_prior_threads,
    fixed_prior_rows,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
    finalize_v6_fresh_analysis_result,
    serialize_v6_finding,
    verify_context_carried_forward_fixes,
)
from review_sensei_github.v6_post_delivery import (
    V6ApprovalWriter,
    V6ReviewBinding,
    run_v6_post_delivery,
)
from review_sensei_github.v6_recovery_engine import RecoveryCompleted, _effect_tag
from review_sensei_github.v6_recovery_ledger import (
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    format_v6_record_marker,
)

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ProviderResponse, ReviewComment, ReviewResult
from tests.github.test_v6_post_delivery import (
    APP_ID,
    BASE_A,
    BOT_LOGIN,
    BOT_USER_ID,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    _app_meta,
    _config_with_reviews,
    _FakeGitHub,
    _receipt,
)

OLD = "e" * 40
PATH = "docs/setup.md"
EXCERPT = "+Copying the setup skill does not include the official resource. Fetch it from upstream."
UNCHANGED_PLUS = "+The setup skill lists the official resource in the old index."
DIFF = (
    "diff --git a/docs/setup.md b/docs/setup.md\n"
    "index 1234567..1234568 100644\n--- a/docs/setup.md\n+++ b/docs/setup.md\n"
    "@@ -1,2 +1,2 @@\n-Use the official resource from the setup skill.\n"
    f"{EXCERPT}\n {UNCHANGED_PLUS}\n"
)
POLICY = "f" * 64
CONFIGURATION = "1" * 64


def _as_prior(
    finding: ReviewComment, thread_id: str, *, head: str = OLD
) -> PriorFinding:
    prior = PriorFinding.from_mapping(
        serialize_v6_finding(finding), prior_head_sha=head
    )
    assert prior is not None
    return replace(prior, thread_id=thread_id)


class _Repo(_FakeGitHub):
    base_sha = BASE_A
    rest_base_sha = None

    def handle_wf(self, call):
        status, headers, body = super().handle_wf(call)
        if call["path"] == "/graphql" and not self.fail_threads_graphql:
            body["data"]["repository"]["pullRequest"]["baseRefOid"] = self.base_sha
        if call["path"] == f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}":
            body["base"] = {"sha": self.rest_base_sha or self.base_sha}
        return status, headers, body


def _case(*, distinct=False):
    original = ReviewComment(
        path=PATH,
        line=1,
        body=(
            "The setup skill points to the official resource, which is not copied. "
            "Tell readers to fetch the official resource from upstream. "
            + "Keep the reviewed source reference explicit. "
            * 16
        ),
        blocking=True,
    )
    optional = replace(
        original,
        body="Check that the setup skill filename is consistent.",
        blocking=False,
    )
    current = replace(
        original,
        body=(
            "The setup skill still requires documenting support for the separate runner."
            if distinct
            else "The setup skill claims to copy the upstream resource without a separate step."
        ),
    )
    assert (
        finding_lifecycle_for_comment(original).fingerprint
        == finding_lifecycle_for_comment(optional).fingerprint
    )
    assert (
        finding_lifecycle_for_comment(original).fingerprint
        == finding_lifecycle_for_comment(current).fingerprint
    )
    old = _as_prior(original, "THREAD-FIXED")
    other = _as_prior(optional, "THREAD-OPTIONAL")
    batch = V6PlannedBatch(
        "batch-test", DIFF, "a" * 64, 100, (PATH,), ("h-1",), ("h-1",)
    )
    inventory = ({"path": PATH, "disposition": "text"},)
    holder = SimpleNamespace()
    context = V6FreshAnalysisContext(
        OWNER,
        REPO,
        PR_NUMBER,
        None,
        BASE_A,
        BASE_A,
        HEAD_A,
        canonical_sha256(inventory),
        inventory,
        (),
        POLICY,
        CONFIGURATION,
        1,
        (batch,),
        ("h-1",),
        {},
        "d" * 64,
        "test",
        "reviewer",
        holder,
        repository_id=REPO_ID,
        prior_head_sha=OLD,
        prior_findings=(old, other),
        incremental_changed_paths=(PATH,),
        incremental_diff_text=DIFF,
        incremental_diff_covered_paths=(PATH,),
    )
    result = ReviewResult(
        summary="The primary reviewer finished. Decision remains incomplete.",
        comments=(current,),
        provider="test",
        model="reviewer",
        review_status="partial",
        decision_pass={
            "schema_version": "1.0",
            "status": "incomplete",
            "provider": "test",
            "model": "decision",
            "policy_digest": POLICY,
            "input_sha256": "2" * 64,
            "inventory_sha256": "3" * 64,
            "models": [],
            "candidates": [
                {
                    "candidate_id": "c0000",
                    "fingerprint": finding_instance_fingerprint(current),
                    "action": "verify_further",
                    "status": "unprocessed",
                    "assessments": {},
                    "suspected_duplicate": False,
                    "verification": "unavailable",
                }
            ],
            "calls": 1,
            "input_bytes": 100,
            "output_bytes": 100,
            "output_reserved": 100,
            "elapsed_ms": 100,
            "verification_called": False,
        },
    )
    return context, result, original, optional


def _evaluate(context, result, *, scenario="fixed", batches=None, remaining=1):
    original = context.prior_findings[0]
    current = result.comments[0]
    current_instance = finding_instance_fingerprint(current)

    def complete(request):
        candidates = json.loads(
            request.prompt.split("<untrusted-candidate-findings>\n")[1].split(
                "\n</untrusted-candidate-findings>"
            )[0]
        )["candidates"]
        assert len(candidates) == 1
        row = candidates[0]
        assert row["fingerprint"] == original.instance
        assert row["body"] == original.body and len(original.body) > 600
        assert row["current_claims"] == {current_instance: current.body}
        body = {
            "head_sha": HEAD_A if scenario != "stale" else OLD,
            "assessments": [
                {
                    "fingerprint": original.instance
                    if scenario != "lifecycle"
                    else original.fingerprint,
                    "status": "fixed",
                    "evidence_path": PATH,
                    "evidence_excerpt": EXCERPT
                    if scenario != "context-only"
                    else UNCHANGED_PLUS,
                    "rationale": "The added setup instructions say explicitly to fetch the official resource from upstream.",
                    "current_claims": (
                        {}
                        if scenario == "omit-competitor"
                        else {
                            current_instance: "uncertain"
                            if scenario == "ambiguous"
                            else "distinct_failure"
                            if scenario == "distinct"
                            else "disproved_by_excerpt"
                        }
                    ),
                }
            ],
        }
        return ProviderResponse(
            text=json.dumps(body), provider="test", model="reviewer"
        )

    provider = mock.Mock(spec=["complete"], complete=mock.Mock(side_effect=complete))
    context.service.provider = provider
    assessments, calls = verify_context_carried_forward_fixes(
        context,
        merged_result=result,
        batch_results=(result,) if batches is None else batches,
        remaining_provider_calls=remaining,
    )
    payloads, digests = finalize_v6_fresh_analysis_result(
        context,
        (result,) if batches is None else batches,
        assessments,
        merged_result=result,
    )
    return payloads, digests, calls, provider.complete.call_count


def _deliver(payloads, digests, original, optional, *, negative=None):
    gh = _Repo()
    gh.head_sha = OLD
    gh.add_receipted_thread(original, thread_id="THREAD-FIXED", root_id=49)
    gh.add_receipted_thread(optional, thread_id="THREAD-OPTIONAL", root_id=50)
    gh.head_sha = HEAD_A
    operation = "pr-review-current"
    digest = canonical_sha256(payloads)
    review_id = 60
    native_body = f"{payloads[0]['review_body']}\n\n{_effect_tag(operation, digest)}"
    native_review = {
        "commit_id": HEAD_A,
        "event": "COMMENT",
        "body": native_body,
        "comments": payloads[0]["comments"],
    }
    intent = WriteIntentRecord(
        record_id="intent-current",
        operation_id=operation,
        writer_epoch=1,
        pr_head_sha=HEAD_A,
        effect_kind="pr_review_publish",
        payload_sha256=digest,
        target_digest=canonical_sha256(native_review),
        target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
    )
    receipt = replace(
        _receipt(operation), github_effect_id=review_id, payload_sha256=digest
    )
    result = UnresolvedResultRecord(
        record_id="result-current",
        operation_id=operation,
        pr_head_sha=HEAD_A,
        payload_sha256=digest,
        findings_payload=tuple(payloads),
        required_evidence_digests=tuple(digests),
    )
    for record in (result, intent, receipt):
        gh.comments.append(
            {
                "id": len(gh.comments) + 1,
                "body": format_v6_record_marker(record),
                **_app_meta(),
            }
        )
    gh.reviews.append(
        {
            "id": review_id,
            "state": "COMMENTED",
            "commit_id": HEAD_A,
            "body": native_body,
            **_app_meta(),
        }
    )
    binding = V6ReviewBinding(BASE_A, POLICY, CONFIGURATION)
    if negative == "wrong-native-head":
        gh.reviews[-1]["commit_id"] = OLD
    elif negative == "drifted-base":
        gh.base_sha = "c" * 40
    elif negative == "drifted-base-after-scan":
        gh.rest_base_sha = "c" * 40
    elif negative == "drifted-policy":
        binding = replace(binding, policy_digest="4" * 64)
    elif negative == "unreceipted":
        gh.comments.pop()
    elif negative == "old-finding-is-foreign":
        gh.reviews[0]["performed_via_github_app"] = {"id": APP_ID + 1}
    elif negative == "wrong-original-commit":
        gh.threads[0]["comments"]["nodes"][0]["originalCommit"]["oid"] = "c" * 40
    elif negative == "copied-native-root":
        gh.threads[0]["comments"]["nodes"][0] = gh.threads[1]["comments"]["nodes"][0]
    elif negative == "no-binding":
        binding = None
    fence = mock.Mock()
    client, _, app = gh.client()
    completed = RecoveryCompleted(
        operation_id=operation,
        pr_head_sha=HEAD_A,
        receipt=receipt,
        github_effect_id=review_id,
        reconciled_from_existing_effect=False,
        used_pr_resident_result=False,
        published_payloads=tuple(payloads),
    )

    def run():
        return run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(
                1,
                1,
                lambda *_: None,
                thread_before_write=fence if negative != "no-writer" else None,
            ),
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "thread_resolve", "check_publish"),
            outcome_status="completed",
            recovery_outcome=completed,
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            current_binding=binding,
        )

    return run, gh, fence, app


class PriorThreadTests(unittest.TestCase):
    def test_duplicate_lifecycle_is_not_thread_identity_and_decision_stays_incomplete(
        self,
    ):
        for evidence in ("fixed", "distinct"):
            with self.subTest(evidence=evidence):
                ctx, result, old, sibling = _case(distinct=evidence == "distinct")
                payloads, tags, calls, provider_calls = _evaluate(
                    ctx, result, scenario=evidence
                )
                self.assertEqual((calls, provider_calls), (1, 1))
                envelope = payloads[0]
                self.assertEqual(envelope["review_status"], "partial")
                self.assertEqual(envelope["decision_pass"]["status"], "incomplete")
                self.assertEqual(fixed_prior_rows(envelope, HEAD_A), {})
                self.assertEqual(
                    list(exact_fixed_prior_threads(envelope, HEAD_A)), ["THREAD-FIXED"]
                )
                self.assertEqual(
                    [c["thread_id"] for c in envelope["carried_forward_findings"]],
                    ["THREAD-OPTIONAL"],
                )
                self.assertEqual(
                    envelope["findings"], [serialize_v6_finding(result.comments[0])]
                )
                self.assertEqual(envelope["resolved_finding_fingerprints"], [])
                run, gh, fence, app = _deliver(payloads, tags, old, sibling)
                outcome = run()
                self.assertEqual(outcome.resolved_thread_ids, ("THREAD-FIXED",))
                self.assertEqual(outcome.check_conclusion, "action_required")
                self.assertIsNone(outcome.approval_review_id)
                self.assertEqual(
                    [row["isResolved"] for row in gh.threads], [True, False]
                )
                fence.assert_called_once_with()
                self.assertEqual(run().resolved_thread_ids, ())
                fence.assert_called_once_with()
                self.assertEqual(sum(c["path"] == "/graphql" for c in app.calls), 1)

    def test_ambiguous_or_unscoped_work_keeps_every_thread(self):
        for scenario in (
            "ambiguous",
            "omit-competitor",
            "stale",
            "context-only",
            "lifecycle",
        ):
            with self.subTest(scenario=scenario):
                ctx, result, _, _ = _case()
                payloads, _, calls, provider_calls = _evaluate(
                    ctx, result, scenario=scenario
                )
                self.assertEqual((calls, provider_calls), (1, 1))
                self.assertNotIn("verified_prior_thread_fixes", payloads[0])
                self.assertEqual(len(payloads[0]["carried_forward_findings"]), 2)
        for mode in (
            "missing-coverage",
            "unsupported",
            "missing-planned-hunk",
            "budget",
            "human",
            "same-exact-current",
        ):
            with self.subTest(mode=mode):
                ctx, result, old, _ = _case()
                if mode == "unsupported":
                    ctx = replace(ctx, has_unsupported=True)
                elif mode == "missing-planned-hunk":
                    ctx = replace(ctx, all_expected_hunk_ids=("h-1", "h-2"))
                elif mode == "human":
                    ctx = replace(
                        ctx,
                        prior_findings=(
                            replace(ctx.prior_findings[0], needs_human=True),
                        ),
                    )
                elif mode == "same-exact-current":
                    result = replace(result, comments=(old,))
                payloads, _, calls, provider_calls = _evaluate(
                    ctx,
                    result,
                    batches=() if mode == "missing-coverage" else None,
                    remaining=0 if mode == "budget" else 1,
                )
                self.assertEqual((calls, provider_calls), (0, 0))
                self.assertNotIn("verified_prior_thread_fixes", payloads[0])
                self.assertTrue(payloads[0]["carried_forward_findings"])

    def test_unverified_or_stale_native_receipt_and_fence_do_not_close_threads(self):
        for negative in (
            "wrong-native-head",
            "drifted-base",
            "drifted-base-after-scan",
            "drifted-policy",
            "unreceipted",
            "old-finding-is-foreign",
            "wrong-original-commit",
            "copied-native-root",
            "no-binding",
            "no-writer",
        ):
            with self.subTest(negative=negative):
                ctx, result, old, sibling = _case()
                payloads, tags, _, _ = _evaluate(ctx, result)
                run, gh, fence, app = _deliver(
                    payloads, tags, old, sibling, negative=negative
                )
                outcome = run()
                self.assertEqual(outcome.resolved_thread_ids, ())
                self.assertIsNone(outcome.approval_review_id)
                self.assertEqual(
                    [row["isResolved"] for row in gh.threads], [False, False]
                )
                if negative == "drifted-base-after-scan":
                    fence.assert_called_once_with()
                    self.assertIn(
                        "thread_resolution_write_fence_unverified", outcome.diagnostics
                    )
                else:
                    fence.assert_not_called()
                self.assertFalse(any(c["path"] == "/graphql" for c in app.calls))

    def test_proof_cannot_reuse_one_exact_instance_across_two_roots(self):
        ctx, result, _, _ = _case()
        payloads, _, _, _ = _evaluate(ctx, result)
        proof = payloads[0]["verified_prior_thread_fixes"]
        original = proof["rows"][0]
        duplicate = {
            **proof,
            "rows": [original, {**original, "thread_id": "UNRELATED"}],
        }
        envelope = {**payloads[0], "verified_prior_thread_fixes": duplicate}
        self.assertEqual(exact_fixed_prior_threads(envelope, HEAD_A), {})
