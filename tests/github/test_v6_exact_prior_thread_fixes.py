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
    MAX_PRIOR_VERIFICATION_DIFF_BYTES,
    PriorFinding,
    exact_fixed_prior_threads,
    exact_prior_thread_key,
    fixed_prior_rows,
    load_prior_finding_history,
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
    def test_prior_evidence_keeps_the_complete_target_after_a_large_docs_patch(self):
        docs = "docs/changes.md"
        patch = "@@ -1 +1,401 @@\n Existing text.\n" + ("+" + "é" * 40 + "\n") * 400
        docs_diff = f"diff --git a/{docs} b/{docs}\n--- a/{docs}\n+++ b/{docs}\n{patch}"
        for source in ("json", "raw"):
            with self.subTest(source=source):
                ctx, result, _, _ = _case(distinct=True)
                files = [
                    {"filename": docs, "status": "modified", "patch": patch},
                    {"filename": PATH, "status": "modified", "patch": DIFF},
                ]
                if source == "raw":
                    del files[0]["patch"]
                compare = {
                    "status": "ahead",
                    "merge_base_commit": {"sha": OLD},
                    "files": files,
                }
                transport = mock.Mock(spec=["request"])
                transport.request.side_effect = [(200, {}, compare)]
                if source == "raw":
                    transport.request.side_effect = [
                        (200, {}, compare),
                        (200, {}, docs_diff + DIFF),
                    ]
                with mock.patch(
                    "review_sensei_github.v6_published_findings.published_prior_findings",
                    return_value=(OLD, ctx.prior_findings),
                ):
                    history = load_prior_finding_history(
                        owner=OWNER,
                        repo=REPO,
                        pull_request=PR_NUMBER,
                        current_head_sha=HEAD_A,
                        workflow_token_transport=transport,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    )
                self.assertEqual(set(history.incremental_changed_paths), {docs, PATH})
                self.assertEqual(history.incremental_diff_covered_paths, (PATH,))
                self.assertEqual(history.incremental_diff_text, DIFF)
                for call in transport.request.call_args_list:
                    self.assertEqual(
                        call.args[:2],
                        ("GET", f"/repos/{OWNER}/{REPO}/compare/{OLD}...{HEAD_A}"),
                    )
                ctx = replace(
                    ctx,
                    incremental_changed_paths=history.incremental_changed_paths,
                    incremental_diff_text=history.incremental_diff_text,
                    incremental_diff_covered_paths=history.incremental_diff_covered_paths,
                )
                payloads, _, calls, provider_calls = _evaluate(
                    ctx, result, scenario="distinct"
                )
                self.assertEqual((calls, provider_calls), (1, 1))
                envelope = payloads[0]
                self.assertEqual(envelope["review_status"], "partial")
                self.assertEqual(envelope["decision_pass"]["status"], "incomplete")
                self.assertEqual(
                    list(exact_fixed_prior_threads(envelope, HEAD_A)), ["THREAD-FIXED"]
                )
                self.assertEqual(
                    [row["thread_id"] for row in envelope["carried_forward_findings"]],
                    ["THREAD-OPTIONAL"],
                )
                self.assertEqual(
                    envelope["findings"], [serialize_v6_finding(result.comments[0])]
                )

    def test_prior_evidence_uses_the_old_path_of_a_renamed_file(self):
        ctx, _, _, _ = _case()
        renamed = "docs/setup-guide.md"
        renamed_diff = DIFF.replace(f"b/{PATH}", f"b/{renamed}").replace(
            "index 1234567..1234568 100644\n",
            f"similarity index 66%\nrename from {PATH}\nrename to {renamed}\n",
        )
        transport = mock.Mock(spec=["request"])
        transport.request.return_value = (
            200,
            {},
            {
                "status": "ahead",
                "merge_base_commit": {"sha": OLD},
                "files": [
                    {
                        "filename": "docs/changes.md",
                        "status": "modified",
                        "patch": "@@ -1 +1,401 @@\n Existing text.\n"
                        + ("+" + "é" * 40 + "\n") * 400,
                    },
                    {
                        "filename": renamed,
                        "previous_filename": PATH,
                        "status": "renamed",
                        "patch": renamed_diff,
                    },
                ],
            },
        )
        with mock.patch(
            "review_sensei_github.v6_published_findings.published_prior_findings",
            return_value=(OLD, ctx.prior_findings),
        ):
            history = load_prior_finding_history(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                current_head_sha=HEAD_A,
                workflow_token_transport=transport,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            )

        self.assertEqual(history.incremental_renames, {PATH: renamed})
        self.assertEqual(history.incremental_diff_covered_paths, (PATH, renamed))
        self.assertEqual(history.incremental_diff_text, renamed_diff)
        transport.request.assert_called_once()

    def test_prior_evidence_shares_the_utf8_cap_across_carried_findings(self):
        first, second, third = "docs/first.md", "docs/second.md", "docs/third.md"

        def file_diff(path, rows):
            return (
                f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
                f"@@ -1 +1,{rows + 1} @@\n Existing text.\n"
                + ("+" + "é" * 40 + "\n")
                * rows
            )

        contents = {
            "docs/preface.md": file_diff("docs/preface.md", 400),
            first: file_diff(first, 200),
            second: file_diff(second, 200),
            third: file_diff(third, 1),
        }
        cap = MAX_PRIOR_VERIFICATION_DIFF_BYTES
        competing = contents[first] + contents[second]
        self.assertLessEqual(len(contents[first].encode("utf-8")), cap)
        self.assertLessEqual(len(contents[second].encode("utf-8")), cap)
        self.assertLessEqual(len(competing), cap)
        self.assertGreater(len(competing.encode("utf-8")), cap)
        priors = tuple(
            _as_prior(
                ReviewComment(path=path, line=1, body="Update the example."),
                f"THREAD-{index}",
            )
            for index, path in enumerate((first, second, third))
        )
        transport = mock.Mock(spec=["request"])
        transport.request.return_value = (
            200,
            {},
            {
                "status": "ahead",
                "merge_base_commit": {"sha": OLD},
                "files": [
                    {"filename": path, "status": "modified", "patch": diff}
                    for path, diff in contents.items()
                ],
            },
        )
        with mock.patch(
            "review_sensei_github.v6_published_findings.published_prior_findings",
            return_value=(OLD, priors),
        ):
            history = load_prior_finding_history(
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                current_head_sha=HEAD_A,
                workflow_token_transport=transport,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            )

        self.assertEqual(history.incremental_changed_paths, tuple(contents))
        self.assertEqual(history.incremental_diff_covered_paths, (first, third))
        self.assertEqual(
            history.incremental_diff_text, contents[first] + contents[third]
        )
        self.assertLessEqual(len(history.incremental_diff_text.encode("utf-8")), cap)
        transport.request.assert_called_once()

    def test_prior_evidence_excludes_ambiguous_paths_when_only_one_record_fits(self):
        ctx, _, _, _ = _case()
        docs = "docs/preface.md"
        prefix = {
            "filename": docs,
            "status": "modified",
            "patch": "@@ -1 +1,401 @@\n Preface.\n" + ("+" + "ø" * 40 + "\n") * 400,
        }
        first, second = (
            {
                "filename": PATH,
                "status": "modified",
                "patch": "@@ -1 +1,201 @@\n Existing text.\n"
                + ("+" + character * 40 + "\n") * 200,
            }
            for character in ("é", "à")
        )
        truncated = {
            "filename": "docs/truncated.md",
            "status": "modified",
            "patch": "@@ -1 +1,2 @@\n Existing text.\n",
        }
        unrelated = {
            "filename": "docs/unrelated.md",
            "status": "modified",
            "patch": "@@ -1 +1,2 @@\n Existing text.\n+Keep me covered.\n",
        }
        renamed = "docs/setup-guide.md"
        rename = {
            "filename": renamed,
            "previous_filename": PATH,
            "status": "renamed",
            "patch": DIFF.replace(f"b/{PATH}", f"b/{renamed}").replace(
                "index 1234567..1234568 100644\n",
                f"similarity index 66%\nrename from {PATH}\nrename to {renamed}\n",
            ),
        }
        cases = {
            "duplicate_after_cutoff": [first, second],
            "both_after_cutoff": [prefix, first, second],
            "malformed_tail": [first, second, truncated],
            "rename_with_malformed_tail": [
                rename,
                prefix,
                {**second, "filename": renamed},
                truncated,
            ],
            "rename_destination_duplicate_with_clean_tail": [
                unrelated,
                rename,
                {**prefix, "filename": renamed},
            ],
        }
        for label, files in cases.items():
            with self.subTest(label=label):
                transport = mock.Mock(spec=["request"])
                transport.request.return_value = (
                    200,
                    {},
                    {
                        "status": "ahead",
                        "merge_base_commit": {"sha": OLD},
                        "files": files,
                    },
                )
                with mock.patch(
                    "review_sensei_github.v6_published_findings.published_prior_findings",
                    return_value=(OLD, ctx.prior_findings),
                ):
                    history = load_prior_finding_history(
                        owner=OWNER,
                        repo=REPO,
                        pull_request=PR_NUMBER,
                        current_head_sha=HEAD_A,
                        workflow_token_transport=transport,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    )

                self.assertIn(PATH, history.incremental_changed_paths)
                if label == "rename_with_malformed_tail":
                    self.assertEqual(history.incremental_renames, {PATH: renamed})
                    self.assertEqual(history.incremental_diff_text, rename["patch"])
                    self.assertEqual(history.incremental_diff_covered_paths, ())
                elif label == "rename_destination_duplicate_with_clean_tail":
                    self.assertEqual(history.incremental_renames, {PATH: renamed})
                    self.assertIn(rename["patch"], history.incremental_diff_text)
                    self.assertEqual(
                        history.incremental_diff_covered_paths,
                        (unrelated["filename"],),
                    )
                    self.assertNotIn(PATH, history.incremental_diff_covered_paths)
                    self.assertNotIn(renamed, history.incremental_diff_covered_paths)
                else:
                    self.assertEqual(history.incremental_diff_covered_paths, ())
                self.assertLessEqual(
                    len(history.incremental_diff_text.encode("utf-8")),
                    MAX_PRIOR_VERIFICATION_DIFF_BYTES,
                )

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
            "intervening-head",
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
                elif mode == "intervening-head":
                    ctx = replace(ctx, prior_head_sha="b" * 40)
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


_HEAD_B = "b" * 40
_HEAD_C = "c" * 40
_USERS_PATH = "src/users.py"
_UNIQUE_PATH = "src/unique.py"
_LOOKUP_ADDED = "+    validate_lookup_user(user_id)"
_EXPORT_ADDED = "+    validate_export_report(report_id)"
_UNIQUE_ADDED = "+    enforce_unique_timeout(timeout_ms)"
_SHARED_DIFF = (
    f"diff --git a/{_USERS_PATH} b/{_USERS_PATH}\n"
    "index 1111111..2222222 100644\n"
    f"--- a/{_USERS_PATH}\n+++ b/{_USERS_PATH}\n"
    "@@ -10,2 +10,3 @@\n def lookup_user(user_id):\n"
    f"{_LOOKUP_ADDED}\n"
    "     return load_user(user_id)\n"
    "@@ -40,2 +41,3 @@\n def export_report(report_id):\n"
    f"{_EXPORT_ADDED}\n"
    "     return build_report(report_id)\n"
)
_LOOKUP_ONLY_DIFF = (
    f"diff --git a/{_USERS_PATH} b/{_USERS_PATH}\n"
    "index 1111111..2222222 100644\n"
    f"--- a/{_USERS_PATH}\n+++ b/{_USERS_PATH}\n"
    "@@ -10,2 +10,3 @@\n def lookup_user(user_id):\n"
    f"{_LOOKUP_ADDED}\n"
    "     return load_user(user_id)\n"
)
_MIXED_DIFF = (
    f"diff --git a/{_USERS_PATH} b/{_USERS_PATH}\n"
    "index 1111111..2222222 100644\n"
    f"--- a/{_USERS_PATH}\n+++ b/{_USERS_PATH}\n"
    "@@ -10,2 +10,3 @@\n def lookup_user(user_id):\n"
    f"{_LOOKUP_ADDED}\n"
    "     return load_user(user_id)\n"
    "@@ -41,2 +42,2 @@\n def export_report(report_id):\n"
    "-    return old_report(report_id)\n"
    "+    return build_report(report_id)\n"
    f"diff --git a/{_UNIQUE_PATH} b/{_UNIQUE_PATH}\n"
    "index 3333333..4444444 100644\n"
    f"--- a/{_UNIQUE_PATH}\n+++ b/{_UNIQUE_PATH}\n"
    "@@ -1,2 +1,3 @@\n def run_unique(timeout_ms):\n"
    f"{_UNIQUE_ADDED}\n"
    "     return send_request(timeout_ms)\n"
)


def _pr857_comments():
    rs_ead1dd = ReviewComment(
        path=_USERS_PATH,
        line=11,
        body="lookup_user loads user_id without validate_lookup_user authorization check.",
        blocking=True,
    )
    rs_7e84b7 = ReviewComment(
        path=_USERS_PATH,
        line=42,
        body="export_report builds report_id without validate_export_report authorization check.",
        blocking=True,
    )
    assert (
        finding_lifecycle_for_comment(rs_ead1dd).fingerprint
        == finding_lifecycle_for_comment(rs_7e84b7).fingerprint
    )
    return rs_ead1dd, rs_7e84b7


def _complete_case(
    *,
    head_sha: str,
    prior_head_sha: str,
    priors: tuple[PriorFinding, ...],
    current_comments: tuple[ReviewComment, ...],
    diff_text: str,
    changed_paths: tuple[str, ...],
    max_calls: int = 2,
):
    batches = tuple(
        V6PlannedBatch(
            f"batch-{idx}",
            diff_text,
            "a" * 64,
            100,
            (path,),
            (f"h-{idx}",),
            (f"h-{idx}",),
        )
        for idx, path in enumerate(changed_paths, 1)
    )
    inventory = tuple({"path": path, "disposition": "text"} for path in changed_paths)
    holder = SimpleNamespace()
    context = V6FreshAnalysisContext(
        OWNER,
        REPO,
        PR_NUMBER,
        None,
        BASE_A,
        BASE_A,
        head_sha,
        canonical_sha256(inventory),
        inventory,
        (),
        POLICY,
        CONFIGURATION,
        max_calls,
        batches,
        tuple(f"h-{idx}" for idx in range(1, len(changed_paths) + 1)),
        {},
        "d" * 64,
        "test",
        "reviewer",
        holder,
        repository_id=REPO_ID,
        prior_head_sha=prior_head_sha,
        prior_findings=priors,
        incremental_changed_paths=changed_paths,
        incremental_diff_text=diff_text,
        incremental_diff_covered_paths=changed_paths,
    )
    result = ReviewResult(
        summary="Complete review.",
        comments=current_comments,
        provider="test",
        model="reviewer",
        review_status="complete",
    )
    return context, result


def _deliver_threads(
    payloads,
    digests,
    threads_spec,
    *,
    head_sha: str,
    base_sha: str = BASE_A,
):
    gh = _Repo()
    gh.base_sha = base_sha
    for comment, thread_id, root_id, orig_head in threads_spec:
        gh.head_sha = orig_head
        gh.add_receipted_thread(
            comment,
            thread_id=thread_id,
            root_id=root_id,
        )
    gh.head_sha = head_sha
    operation = "pr-review-current"
    digest = canonical_sha256(payloads)
    review_id = 90
    native_body = f"{payloads[0]['review_body']}\n\n{_effect_tag(operation, digest)}"
    native_review = {
        "commit_id": head_sha,
        "event": "COMMENT",
        "body": native_body,
        "comments": payloads[0]["comments"],
    }
    intent = WriteIntentRecord(
        record_id="intent-current",
        operation_id=operation,
        writer_epoch=1,
        pr_head_sha=head_sha,
        effect_kind="pr_review_publish",
        payload_sha256=digest,
        target_digest=canonical_sha256(native_review),
        target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
    )
    receipt = replace(
        _receipt(operation), github_effect_id=review_id, payload_sha256=digest
    )
    result_rec = UnresolvedResultRecord(
        record_id="result-current",
        operation_id=operation,
        pr_head_sha=head_sha,
        payload_sha256=digest,
        findings_payload=tuple(payloads),
        required_evidence_digests=tuple(digests),
    )
    for record in (result_rec, intent, receipt):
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
            "commit_id": head_sha,
            "body": native_body,
            **_app_meta(),
        }
    )
    binding = V6ReviewBinding(base_sha, POLICY, CONFIGURATION)
    fence = mock.Mock()
    client, _, app = gh.client()
    completed = RecoveryCompleted(
        operation_id=operation,
        pr_head_sha=head_sha,
        receipt=receipt,
        github_effect_id=review_id,
        reconciled_from_existing_effect=False,
        used_pr_resident_result=False,
        published_payloads=tuple(payloads),
    )
    approved_reviews: list[int] = []

    def approve_writer(*_args):
        approved_reviews.append(len(approved_reviews) + 1)
        return 99

    def run():
        return run_v6_post_delivery(
            approval_writer=V6ApprovalWriter(
                1,
                1,
                approve_writer,
                thread_before_write=fence,
            ),
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=head_sha,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=(
                "review_publish",
                "thread_resolve",
                "check_publish",
                "approval_publish",
            ),
            outcome_status="completed",
            recovery_outcome=completed,
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            current_binding=binding,
        )

    return run, gh, fence, app


class CompleteReviewSharedFingerprintTests(unittest.TestCase):
    def test_partial_fix_resolves_only_fixed_instance_and_withholds_approval(self):
        c1, c2 = _pr857_comments()
        pf1 = _as_prior(c1, "THREAD-EAD1DD", head=OLD)
        pf2 = _as_prior(c2, "THREAD-7E84B7", head=OLD)
        c2_id = finding_instance_fingerprint(c2)
        ctx, result = _complete_case(
            head_sha=_HEAD_B,
            prior_head_sha=OLD,
            priors=(pf1, pf2),
            current_comments=(c2,),
            diff_text=_LOOKUP_ONLY_DIFF,
            changed_paths=(_USERS_PATH,),
        )

        def complete(request):
            candidates = json.loads(
                request.prompt.split("<untrusted-candidate-findings>\n")[1].split(
                    "\n</untrusted-candidate-findings>"
                )[0]
            )["candidates"]
            self.assertEqual([row["fingerprint"] for row in candidates], [pf1.instance])
            self.assertEqual(candidates[0]["current_claims"], {c2_id: c2.body})
            return ProviderResponse(
                text=json.dumps(
                    {
                        "head_sha": _HEAD_B,
                        "assessments": [
                            {
                                "fingerprint": pf1.instance,
                                "status": "fixed",
                                "evidence_path": _USERS_PATH,
                                "evidence_excerpt": f" def lookup_user(user_id):\n{_LOOKUP_ADDED}",
                                "rationale": "Added validate_lookup_user before load_user in lookup_user.",
                                "current_claims": {c2_id: "distinct_failure"},
                            }
                        ],
                    }
                ),
                provider="test",
                model="reviewer",
            )

        ctx.service.provider = mock.Mock(
            spec=["complete"], complete=mock.Mock(side_effect=complete)
        )
        assessments, calls = verify_context_carried_forward_fixes(
            ctx,
            merged_result=result,
            batch_results=(result,),
            remaining_provider_calls=2,
        )
        self.assertEqual(calls, 1)
        exact_key = exact_prior_thread_key(pf1, _HEAD_B)
        assert exact_key is not None
        self.assertEqual(assessments[exact_key].status, "fixed")

        payloads, digests = finalize_v6_fresh_analysis_result(
            ctx, (result,), assessments, merged_result=result
        )
        envelope = payloads[0]
        self.assertEqual(envelope["review_status"], "complete")
        self.assertEqual(envelope["resolved_finding_fingerprints"], [])
        self.assertEqual(
            list(exact_fixed_prior_threads(envelope, _HEAD_B)), ["THREAD-EAD1DD"]
        )
        self.assertEqual(
            [row["thread_id"] for row in envelope["carried_forward_findings"]],
            ["THREAD-7E84B7"],
        )

        run, gh, fence, _ = _deliver_threads(
            payloads,
            digests,
            [(c1, "THREAD-EAD1DD", 41, OLD), (c2, "THREAD-7E84B7", 42, OLD)],
            head_sha=_HEAD_B,
        )
        outcome = run()
        self.assertEqual(outcome.resolved_thread_ids, ("THREAD-EAD1DD",))
        self.assertEqual([t["isResolved"] for t in gh.threads], [True, False])
        self.assertIsNone(outcome.approval_review_id)
        self.assertEqual(outcome.check_conclusion, "failure")
        fence.assert_called_once_with()

    def test_both_colliding_fixed_together_resolves_both_and_allows_approval(self):
        c1, c2 = _pr857_comments()
        pf1 = _as_prior(c1, "THREAD-EAD1DD", head=OLD)
        pf2 = _as_prior(c2, "THREAD-7E84B7", head=OLD)
        ctx, result = _complete_case(
            head_sha=_HEAD_B,
            prior_head_sha=OLD,
            priors=(pf1, pf2),
            current_comments=(),
            diff_text=_SHARED_DIFF,
            changed_paths=(_USERS_PATH,),
        )

        def complete(request):
            return ProviderResponse(
                text=json.dumps(
                    {
                        "head_sha": _HEAD_B,
                        "assessments": [
                            {
                                "fingerprint": pf1.instance,
                                "status": "fixed",
                                "evidence_path": _USERS_PATH,
                                "evidence_excerpt": f" def lookup_user(user_id):\n{_LOOKUP_ADDED}",
                                "rationale": "Added validate_lookup_user authorization check in lookup_user.",
                                "current_claims": {},
                            },
                            {
                                "fingerprint": pf2.instance,
                                "status": "fixed",
                                "evidence_path": _USERS_PATH,
                                "evidence_excerpt": f" def export_report(report_id):\n{_EXPORT_ADDED}",
                                "rationale": "Added validate_export_report authorization check in export_report.",
                                "current_claims": {},
                            },
                        ],
                    }
                ),
                provider="test",
                model="reviewer",
            )

        ctx.service.provider = mock.Mock(
            spec=["complete"], complete=mock.Mock(side_effect=complete)
        )
        assessments, calls = verify_context_carried_forward_fixes(
            ctx,
            merged_result=result,
            batch_results=(result,),
            remaining_provider_calls=2,
        )
        self.assertEqual(calls, 1)
        payloads, digests = finalize_v6_fresh_analysis_result(
            ctx, (result,), assessments, merged_result=result
        )
        envelope = payloads[0]
        self.assertEqual(envelope["resolved_finding_fingerprints"], [])
        self.assertEqual(
            list(exact_fixed_prior_threads(envelope, _HEAD_B)),
            ["THREAD-EAD1DD", "THREAD-7E84B7"],
        )
        self.assertNotIn("carried_forward_findings", envelope)

        run, gh, _, _ = _deliver_threads(
            payloads,
            digests,
            [(c1, "THREAD-EAD1DD", 41, OLD), (c2, "THREAD-7E84B7", 42, OLD)],
            head_sha=_HEAD_B,
        )
        outcome = run()
        self.assertEqual(
            outcome.resolved_thread_ids, ("THREAD-EAD1DD", "THREAD-7E84B7")
        )
        self.assertEqual([t["isResolved"] for t in gh.threads], [True, True])
        self.assertEqual(outcome.check_conclusion, "success")
        self.assertIsNotNone(outcome.approval_review_id)

    def test_multi_commit_carried_collision_resolves_both_on_commit_c(self):
        c1, c2 = _pr857_comments()
        pf1 = _as_prior(c1, "THREAD-EAD1DD", head=OLD)
        pf2 = _as_prior(c2, "THREAD-7E84B7", head=_HEAD_B)
        ctx, result = _complete_case(
            head_sha=_HEAD_C,
            prior_head_sha=_HEAD_B,
            priors=(pf1, pf2),
            current_comments=(),
            diff_text=_SHARED_DIFF,
            changed_paths=(_USERS_PATH,),
        )

        def complete(request):
            candidates = json.loads(
                request.prompt.split("<untrusted-candidate-findings>\n")[1].split(
                    "\n</untrusted-candidate-findings>"
                )[0]
            )["candidates"]
            self.assertEqual(
                [(row["fingerprint"], row["prior_head_sha"]) for row in candidates],
                [(pf1.instance, OLD), (pf2.instance, _HEAD_B)],
            )
            return ProviderResponse(
                text=json.dumps(
                    {
                        "head_sha": _HEAD_C,
                        "assessments": [
                            {
                                "fingerprint": pf1.instance,
                                "status": "fixed",
                                "evidence_path": _USERS_PATH,
                                "evidence_excerpt": f" def lookup_user(user_id):\n{_LOOKUP_ADDED}",
                                "rationale": "Added validate_lookup_user authorization check in lookup_user.",
                                "current_claims": {},
                            },
                            {
                                "fingerprint": pf2.instance,
                                "status": "fixed",
                                "evidence_path": _USERS_PATH,
                                "evidence_excerpt": f" def export_report(report_id):\n{_EXPORT_ADDED}",
                                "rationale": "Added validate_export_report authorization check in export_report.",
                                "current_claims": {},
                            },
                        ],
                    }
                ),
                provider="test",
                model="reviewer",
            )

        ctx.service.provider = mock.Mock(
            spec=["complete"], complete=mock.Mock(side_effect=complete)
        )
        assessments, calls = verify_context_carried_forward_fixes(
            ctx,
            merged_result=result,
            batch_results=(result,),
            remaining_provider_calls=2,
        )
        self.assertEqual(calls, 1)
        payloads, digests = finalize_v6_fresh_analysis_result(
            ctx, (result,), assessments, merged_result=result
        )
        envelope = payloads[0]
        self.assertEqual(
            list(exact_fixed_prior_threads(envelope, _HEAD_C)),
            ["THREAD-EAD1DD", "THREAD-7E84B7"],
        )
        self.assertNotIn("carried_forward_findings", envelope)

        run, gh, _, _ = _deliver_threads(
            payloads,
            digests,
            [(c1, "THREAD-EAD1DD", 41, OLD), (c2, "THREAD-7E84B7", 42, _HEAD_B)],
            head_sha=_HEAD_C,
        )
        outcome = run()
        self.assertEqual(
            outcome.resolved_thread_ids, ("THREAD-EAD1DD", "THREAD-7E84B7")
        )
        self.assertEqual([t["isResolved"] for t in gh.threads], [True, True])
        self.assertEqual(outcome.check_conclusion, "success")
        self.assertIsNotNone(outcome.approval_review_id)

    def test_mixed_unique_and_exact_thread_fixes_resolve_together(self):
        c1, c2 = _pr857_comments()
        unique = ReviewComment(
            path=_UNIQUE_PATH,
            line=2,
            body="run_unique skips enforce_unique_timeout validation before send_request.",
            blocking=True,
            symbol="run_unique",
        )
        pf1 = _as_prior(c1, "THREAD-EAD1DD", head=OLD)
        pf2 = _as_prior(c2, "THREAD-7E84B7", head=OLD)
        pf_unique = _as_prior(unique, "THREAD-UNIQUE", head=OLD)
        c2_id = finding_instance_fingerprint(c2)
        ctx, result = _complete_case(
            head_sha=_HEAD_B,
            prior_head_sha=OLD,
            priors=(pf_unique, pf1, pf2),
            current_comments=(c2,),
            diff_text=_MIXED_DIFF,
            changed_paths=(_USERS_PATH, _UNIQUE_PATH),
            max_calls=3,
        )

        def complete(request):
            candidates = json.loads(
                request.prompt.split("<untrusted-candidate-findings>\n")[1].split(
                    "\n</untrusted-candidate-findings>"
                )[0]
            )["candidates"]
            if candidates[0]["fingerprint"] == pf_unique.fingerprint:
                return ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": _HEAD_B,
                            "assessments": [
                                {
                                    "fingerprint": pf_unique.fingerprint,
                                    "status": "fixed",
                                    "evidence_path": _UNIQUE_PATH,
                                    "evidence_excerpt": f" def run_unique(timeout_ms):\n{_UNIQUE_ADDED}",
                                    "rationale": "Added enforce_unique_timeout call before send_request.",
                                }
                            ],
                        }
                    ),
                    provider="test",
                    model="reviewer",
                )
            return ProviderResponse(
                text=json.dumps(
                    {
                        "head_sha": _HEAD_B,
                        "assessments": [
                            {
                                "fingerprint": pf1.instance,
                                "status": "fixed",
                                "evidence_path": _USERS_PATH,
                                "evidence_excerpt": f" def lookup_user(user_id):\n{_LOOKUP_ADDED}",
                                "rationale": "Added validate_lookup_user authorization check in lookup_user.",
                                "current_claims": {c2_id: "distinct_failure"},
                            }
                        ],
                    }
                ),
                provider="test",
                model="reviewer",
            )

        from review_sensei.decision_configuration import DecisionConfiguration
        from review_sensei.outcomes import ResourceBudget
        from review_sensei.review_decision_contract import (
            ReviewDecisionAnswer,
            ReviewDecisionResponse,
        )

        class _DistinctDecision:
            name = "ollama"
            model = "decision-model"

            def evaluate(self, request, execution):
                execution.calls += 1
                return ReviewDecisionResponse(
                    request_sha256=request.digest(),
                    provider=request.provider,
                    requested_model=request.model,
                    actual_model=request.model,
                    answers=tuple(
                        ReviewDecisionAnswer(q.name, "distinct_operations")
                        for q in request.questions
                    ),
                )

        ctx.service.decision_configuration = DecisionConfiguration(
            enabled=True,
            provider="ollama",
            model="decision-model",
            max_calls=4,
        )
        ctx.service.decision_provider = _DistinctDecision()
        ctx.service.budget = ResourceBudget(max_provider_calls=6, timeout_ms=30_000)
        ctx.service.provider = mock.Mock(
            spec=["complete"], complete=mock.Mock(side_effect=complete)
        )
        assessments, calls = verify_context_carried_forward_fixes(
            ctx,
            merged_result=result,
            batch_results=(result,),
            remaining_provider_calls=4,
        )
        self.assertEqual(calls, 3)
        payloads, digests = finalize_v6_fresh_analysis_result(
            ctx, (result,), assessments, merged_result=result
        )
        envelope = payloads[0]
        self.assertEqual(
            envelope["resolved_finding_fingerprints"], [pf_unique.fingerprint]
        )
        self.assertEqual(
            list(exact_fixed_prior_threads(envelope, _HEAD_B)), ["THREAD-EAD1DD"]
        )
        self.assertEqual(
            [row["thread_id"] for row in envelope["carried_forward_findings"]],
            ["THREAD-7E84B7"],
        )

        run, gh, _, _ = _deliver_threads(
            payloads,
            digests,
            [
                (unique, "THREAD-UNIQUE", 40, OLD),
                (c1, "THREAD-EAD1DD", 41, OLD),
                (c2, "THREAD-7E84B7", 42, OLD),
            ],
            head_sha=_HEAD_B,
        )
        outcome = run()
        self.assertEqual(
            set(outcome.resolved_thread_ids), {"THREAD-UNIQUE", "THREAD-EAD1DD"}
        )
        self.assertEqual([t["isResolved"] for t in gh.threads], [True, True, False])
        self.assertIsNone(outcome.approval_review_id)

    def test_complete_review_exact_thread_fail_closed_controls(self):
        c1, c2 = _pr857_comments()
        c2_id = finding_instance_fingerprint(c2)
        for mode in (
            "context-only",
            "duplicate-thread",
            "needs-human",
            "omit-competitor",
            "uncertain-competitor",
            "same-instance-current",
        ):
            with self.subTest(mode=mode):
                pf1 = _as_prior(c1, "THREAD-EAD1DD", head=OLD)
                pf2 = _as_prior(
                    c2,
                    "THREAD-EAD1DD" if mode == "duplicate-thread" else "THREAD-7E84B7",
                    head=OLD,
                )
                if mode == "needs-human":
                    pf1 = replace(pf1, needs_human=True)
                current = (c1,) if mode == "same-instance-current" else (c2,)
                ctx, result = _complete_case(
                    head_sha=_HEAD_B,
                    prior_head_sha=OLD,
                    priors=(pf1, pf2),
                    current_comments=current,
                    diff_text=_LOOKUP_ONLY_DIFF,
                    changed_paths=(_USERS_PATH,),
                )

                seen_candidate_fps: list[str] = []

                def complete(request):
                    candidates = json.loads(
                        request.prompt.split("<untrusted-candidate-findings>\n")[
                            1
                        ].split("\n</untrusted-candidate-findings>")[0]
                    )["candidates"]
                    seen_candidate_fps.extend(row["fingerprint"] for row in candidates)
                    claims = (
                        {}
                        if mode == "omit-competitor"
                        else {
                            c2_id: "uncertain"
                            if mode == "uncertain-competitor"
                            else "distinct_failure"
                        }
                    )
                    excerpt = (
                        " def lookup_user(user_id):\n     return load_user(user_id)"
                        if mode == "context-only"
                        else f" def lookup_user(user_id):\n{_LOOKUP_ADDED}"
                    )
                    return ProviderResponse(
                        text=json.dumps(
                            {
                                "head_sha": _HEAD_B,
                                "assessments": [
                                    {
                                        "fingerprint": pf1.instance,
                                        "status": "fixed",
                                        "evidence_path": _USERS_PATH,
                                        "evidence_excerpt": excerpt,
                                        "rationale": "Added validate_lookup_user before load_user in lookup_user.",
                                        "current_claims": claims,
                                    }
                                ],
                            }
                        ),
                        provider="test",
                        model="reviewer",
                    )

                ctx.service.provider = mock.Mock(
                    spec=["complete"], complete=mock.Mock(side_effect=complete)
                )
                assessments, calls = verify_context_carried_forward_fixes(
                    ctx,
                    merged_result=result,
                    batch_results=(result,),
                    remaining_provider_calls=2,
                )
                if mode in ("duplicate-thread", "needs-human"):
                    self.assertEqual(calls, 0)
                else:
                    self.assertNotIn(
                        pf1.instance,
                        seen_candidate_fps if mode == "same-instance-current" else [],
                    )
                payloads, _ = finalize_v6_fresh_analysis_result(
                    ctx, (result,), assessments, merged_result=result
                )
                envelope = payloads[0]
                self.assertNotIn("verified_prior_thread_fixes", envelope)
                self.assertEqual(len(envelope["carried_forward_findings"]), 2)
                self.assertEqual(exact_fixed_prior_threads(envelope, _HEAD_B), {})

    def test_exact_fixed_prior_threads_rejects_inconsistent_complete_envelopes(self):
        c1, c2 = _pr857_comments()
        pf1 = _as_prior(c1, "THREAD-EAD1DD", head=OLD)
        pf2 = _as_prior(c2, "THREAD-7E84B7", head=OLD)
        ctx, result = _complete_case(
            head_sha=_HEAD_B,
            prior_head_sha=OLD,
            priors=(pf1, pf2),
            current_comments=(),
            diff_text=_SHARED_DIFF,
            changed_paths=(_USERS_PATH,),
        )
        ctx.service.provider = mock.Mock(
            spec=["complete"],
            complete=mock.Mock(
                return_value=ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": _HEAD_B,
                            "assessments": [
                                {
                                    "fingerprint": pf1.instance,
                                    "status": "fixed",
                                    "evidence_path": _USERS_PATH,
                                    "evidence_excerpt": f" def lookup_user(user_id):\n{_LOOKUP_ADDED}",
                                    "rationale": "Added validate_lookup_user authorization check in lookup_user.",
                                    "current_claims": {},
                                }
                            ],
                        }
                    ),
                    provider="test",
                    model="reviewer",
                )
            ),
        )
        assessments, _ = verify_context_carried_forward_fixes(
            ctx,
            merged_result=result,
            batch_results=(result,),
            remaining_provider_calls=2,
        )
        payloads, _ = finalize_v6_fresh_analysis_result(
            ctx, (result,), assessments, merged_result=result
        )
        base_env = payloads[0]
        self.assertEqual(
            list(exact_fixed_prior_threads(base_env, _HEAD_B)), ["THREAD-EAD1DD"]
        )
        for label, bad_env in (
            ("coverage_only_partial", {**base_env, "coverage_only_partial": True}),
            (
                "not_fully_reviewed",
                {
                    **base_env,
                    "coverage": {
                        "fully_reviewed": False,
                        "enumeration_complete": True,
                    },
                },
            ),
            (
                "not_enumerated",
                {
                    **base_env,
                    "coverage": {
                        "fully_reviewed": True,
                        "enumeration_complete": False,
                    },
                },
            ),
            (
                "incomplete_decision_pass",
                {
                    **base_env,
                    "decision_pass": {
                        "schema_version": "1.0",
                        "status": "incomplete",
                    },
                },
            ),
            ("malformed_decision_pass", {**base_env, "decision_pass": "complete"}),
            (
                "unknown_decision_schema",
                {
                    **base_env,
                    "decision_pass": {
                        "schema_version": "9.9",
                        "status": "complete",
                    },
                },
            ),
        ):
            with self.subTest(case=label):
                self.assertEqual(exact_fixed_prior_threads(bad_env, _HEAD_B), {})
        valid_with_decision = {
            **base_env,
            "coverage": {"fully_reviewed": True, "enumeration_complete": True},
            "decision_pass": {"schema_version": "1.0", "status": "complete"},
        }
        self.assertEqual(
            list(exact_fixed_prior_threads(valid_with_decision, _HEAD_B)),
            ["THREAD-EAD1DD"],
        )

    def test_exact_fixed_prior_threads_accepts_bound_v12_and_rejects_unbound(
        self,
    ) -> None:
        from unittest.mock import patch

        from review_sensei_github.v6_fresh_analysis.batch_execution import (
            _has_exact_prior_thread_fix_scope,
        )

        from review_sensei.coverage import CoverageManifest, FileCoverage, HunkCoverage
        from review_sensei.models import ReviewResult

        c1, c2 = _pr857_comments()
        pf1 = _as_prior(c1, "THREAD-EAD1DD", head=OLD)
        pf2 = _as_prior(c2, "THREAD-7E84B7", head=OLD)
        ctx, result = _complete_case(
            head_sha=_HEAD_B,
            prior_head_sha=OLD,
            priors=(pf1, pf2),
            current_comments=(),
            diff_text=_SHARED_DIFF,
            changed_paths=(_USERS_PATH,),
        )
        ctx.service.provider = mock.Mock(
            spec=["complete"],
            complete=mock.Mock(
                return_value=ProviderResponse(
                    text=json.dumps(
                        {
                            "head_sha": _HEAD_B,
                            "assessments": [
                                {
                                    "fingerprint": pf1.instance,
                                    "status": "fixed",
                                    "evidence_path": _USERS_PATH,
                                    "evidence_excerpt": f" def lookup_user(user_id):\n{_LOOKUP_ADDED}",
                                    "rationale": "Added validate_lookup_user authorization check in lookup_user.",
                                    "current_claims": {},
                                }
                            ],
                        }
                    ),
                    provider="test",
                    model="reviewer",
                )
            ),
        )
        assessments, _ = verify_context_carried_forward_fixes(
            ctx,
            merged_result=result,
            batch_results=(result,),
            remaining_provider_calls=2,
        )
        payloads, _ = finalize_v6_fresh_analysis_result(
            ctx, (result,), assessments, merged_result=result
        )
        base_env = payloads[0]
        v12_complete = {
            **base_env,
            "coverage": {"fully_reviewed": True, "enumeration_complete": True},
            "decision_pass": {
                "schema_version": "1.2",
                "status": "complete",
                "primary_complete": True,
                "head_sha": _HEAD_B,
            },
        }
        self.assertEqual(
            list(exact_fixed_prior_threads(v12_complete, _HEAD_B)),
            ["THREAD-EAD1DD"],
        )
        v12_partial = {
            **base_env,
            "review_status": "partial",
            "coverage": {"fully_reviewed": True, "enumeration_complete": True},
            "decision_pass": {
                "schema_version": "1.2",
                "status": "incomplete",
                "primary_complete": True,
                "head_sha": _HEAD_B,
            },
        }
        self.assertEqual(
            list(exact_fixed_prior_threads(v12_partial, _HEAD_B)),
            ["THREAD-EAD1DD"],
        )
        for label, bad_dp in (
            (
                "primary_incomplete",
                {
                    "schema_version": "1.2",
                    "status": "incomplete",
                    "primary_complete": False,
                    "head_sha": _HEAD_B,
                },
            ),
            (
                "head_mismatch",
                {
                    "schema_version": "1.2",
                    "status": "incomplete",
                    "primary_complete": True,
                    "head_sha": OLD,
                },
            ),
            (
                "complete_primary_incomplete",
                {
                    "schema_version": "1.2",
                    "status": "complete",
                    "primary_complete": False,
                    "head_sha": _HEAD_B,
                },
            ),
        ):
            with self.subTest(case=label):
                env = {
                    **base_env,
                    "review_status": (
                        "complete" if bad_dp["status"] == "complete" else "partial"
                    ),
                    "coverage": {"fully_reviewed": True, "enumeration_complete": True},
                    "decision_pass": bad_dp,
                }
                self.assertEqual(exact_fixed_prior_threads(env, _HEAD_B), {})

        # Verify _has_exact_prior_thread_fix_scope accepts bound v1.2 partial.
        cov = CoverageManifest(
            files=(FileCoverage(path="app.py", outcome="reviewed"),),
            hunks=(HunkCoverage(index=1, path="app.py", outcome="reviewed"),),
            enumeration_complete=True,
            enumerated_paths=("app.py",),
        )
        batch_ok = ReviewResult(
            summary="ok",
            comments=(),
            model="m",
            provider="p",
            review_status="complete",
            coverage=cov,
        )
        batch_obj = SimpleNamespace(primary_hunk_ids=("app.py#h1",))
        scope_ctx = SimpleNamespace(
            has_unsupported=False,
            planned_batches=(batch_obj,),
            inventory=({"path": "app.py", "disposition": "text"},),
            all_expected_hunk_ids=("app.py#h1",),
            sub_hunks_by_parent={},
            head_sha=_HEAD_B,
        )
        for expect, dp in (
            (
                True,
                {
                    "schema_version": "1.2",
                    "status": "incomplete",
                    "primary_complete": True,
                    "head_sha": _HEAD_B,
                },
            ),
            (
                False,
                {
                    "schema_version": "1.2",
                    "status": "incomplete",
                    "primary_complete": False,
                    "head_sha": _HEAD_B,
                },
            ),
            (
                False,
                {
                    "schema_version": "1.2",
                    "status": "incomplete",
                    "primary_complete": True,
                    "head_sha": OLD,
                },
            ),
        ):
            res = SimpleNamespace(
                review_status="partial",
                persistence_status=None,
                coverage_only_partial=False,
                coverage=cov,
                decision_pass=dp,
            )
            with patch(
                "review_sensei_github.v6_fresh_analysis.batch_execution.verify_expected_hunks_reviewed",
                return_value=None,
            ):
                self.assertEqual(
                    _has_exact_prior_thread_fix_scope(scope_ctx, res, (batch_ok,)),
                    expect,
                )
