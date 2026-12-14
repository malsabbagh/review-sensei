"""Slice F acceptance: one check gate and evidence-bound default approval.

These regressions capture the real adapter HTTP events for the two acceptance
matrices of epic #181. Default approval: only eligible auto-approve cases emit
``APPROVE``, and every case reads its eligibility from persisted, exact-head
evidence (or from the finalizer's own live reads), never from a caller-supplied
approval boolean. blocking fails the check when required fixes remain. auto-approve keeps a
completed review's check successful and uses Changes requested or Approve.
No case reaches a merge endpoint or enables auto-merge.

The fixtures are local copies on purpose: a shared fixture mutated by another
suite must not silently change what these acceptance rows exercise.
"""

import json
import unittest
from urllib.error import URLError

from review_sensei_github.application import (
    GitHubApplication,
    GitHubWriteOptions,
)
from review_sensei_github.approval import (
    approval_eligibility_from_result,
    approval_facts_from_result,
    approval_withheld_diagnostic,
    evaluate_approval_facts,
    evaluate_auto_approval,
)
from review_sensei_github.checks import (
    CheckOutcome,
    ReviewCheckPublisher,
    check_outcome_for_result,
    required_check_identity,
    review_check_outcome,
)
from review_sensei_github.errors import (
    GitHubPublicationError,
    GitHubPublicationTransientError,
)
from review_sensei_github.publication import (
    ReviewApprovalFinalizer,
    ReviewPublisher,
    approval_eligibility_marker,
    approval_marker,
    outcome_from_publication,
    review_marker,
)

from review_sensei.convergence import derive_blocker_candidate
from review_sensei.coverage import CoverageManifest, FileCoverage
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.outcomes import PUBLIC_DIAGNOSTICS

try:
    from fake_github_http import json_response
    from fake_github_http import make_http as _make_http
except ModuleNotFoundError:
    from tests.support.fake_github_http import json_response
    from tests.support.fake_github_http import make_http as _make_http


def make_http(responses, routes=(), **kwargs):
    """Model persisted provenance of successful first publication."""
    kwargs.setdefault("review_readback", True)
    return _make_http(responses, routes=routes, **kwargs)


HEAD = "b" * 40
BASE = "a" * 40
APP = "reviewsensei[bot]"

DIFF = """diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1,2 @@
 keep
+change
"""


def clean_result():
    return ReviewResult(
        summary="Summary.",
        comments=(),
        provider="ollama",
        review_status="complete",
    )


def optional_only_result():
    return ReviewResult(
        summary="Summary.",
        comments=(
            ReviewComment(
                path="src/app.py", line=2, body="Optional follow-up.", blocking=False
            ),
        ),
        provider="ollama",
        review_status="complete",
    )


def admitted_blocking_result(*, body_comment=False):
    """One complete review whose required finding carries trusted admission.

    The adapter applies caller facts; it does not re-derive them, so a
    required finding is reproduced the way a trusted evaluator hands it over.
    Placement must not dilute enforcement, so the body variant keeps the same
    facts on an unanchored file-level finding.
    """

    comment = ReviewComment(
        path="src/app.py",
        line=None if body_comment else 2,
        body=(
            "This file needs a tighter contract."
            if body_comment
            else "The authorization check is missing."
        ),
        blocking=True,
        severity="high",
        defect_kind="authz-failure",
        fix_effort="small",
        side="FILE" if body_comment else "RIGHT",
    )
    facts = derive_blocker_candidate(
        comment,
        on_changed_path=True,
        evidence_locations_validated=True,
        has_failure_condition=True,
        has_actionable_remedy=True,
        has_specific_violation=True,
    )
    result = ReviewResult(
        summary="Summary.",
        comments=(comment,),
        provider="ollama",
        review_status="complete",
    )
    return result, facts


def partial_coverage_result():
    return ReviewResult(
        summary="Summary.",
        comments=(),
        provider="ollama",
        review_status="partial",
        coverage=CoverageManifest(
            files=(
                FileCoverage(
                    path="src/app.py",
                    outcome="partially-reviewed",
                    reason="too-large-hunk",
                ),
            ),
            enumeration_complete=True,
            enumerated_paths=("src/app.py",),
        ),
    )


def incomplete_result():
    return ReviewResult(
        summary="Summary.",
        comments=(),
        provider="ollama",
        review_status="incomplete",
        evidence_policy="confirmed",
    )


def pr_payload(*, head_sha, author="alice"):
    return {
        "state": "open",
        "draft": False,
        "user": {
            "login": author,
            "type": "Bot" if author.endswith("[bot]") else "User",
        },
        "head": {
            "sha": head_sha,
            "repo": {"full_name": "owner/repo", "fork": False},
        },
        "base": {
            "ref": "main",
            "sha": BASE,
            "repo": {"id": 1, "full_name": "owner/repo", "fork": False},
        },
    }


def graphql_review_threads_response(*, nodes=(), has_next_page=False, end_cursor=None):
    return json_response(
        {
            "data": {
                "repository": {
                    "pullRequest": {
                        "reviewThreads": {
                            "nodes": list(nodes),
                            "pageInfo": {
                                "hasNextPage": has_next_page,
                                "endCursor": end_cursor,
                            },
                        }
                    }
                }
            }
        }
    )


def blocking_thread_node():
    return {
        "isResolved": False,
        "comments": {
            "nodes": [{"body": "[🚫 Blocking] must fix", "author": {"login": APP}}]
        },
    }


def review_payloads(calls):
    """Return the parsed review writes a capture emitted, in order."""

    return [
        json.loads(payload.decode("utf-8"))
        for method, url, payload in calls
        if method == "POST" and url.endswith("/pulls/2/reviews") and payload
    ]


def posted_events(calls):
    """Return just the review events a capture emitted, in order."""

    return [payload["event"] for payload in review_payloads(calls)]


def non_check_calls(calls):
    """Return the calls a capture made outside the routed check-run gate."""

    return [call for call in calls if "/check-runs" not in call[1]]


def graphql_queries(calls):
    """Return the parsed GraphQL request bodies a capture emitted, in order."""

    return [
        json.loads(payload.decode("utf-8"))
        for method, url, payload in calls
        if method == "POST" and url.endswith("/graphql") and payload
    ]


class FakeCheckRuns:
    """Answer the check-run API the way GitHub does, one run per repository.

    The fake keeps the run it created so the concluding write of one
    publication updates that same run instead of creating a sibling, and it
    records every write so a test asserts the published gate instead of an
    internal flag.
    """

    def __init__(self, *, app_slug=APP, run_id=100, denied=False):
        self.app_slug = app_slug
        self.run_id = run_id
        self.denied = denied
        self.run: dict[str, object] | None = None
        self.writes: list[dict[str, object]] = []
        self.head_shas: list[str] = []

    def matches(self, request) -> bool:
        return "/check-runs" in request.full_url

    def respond(self, request):
        if self.denied:
            return json_response({"message": "Resource not accessible"}, 403)
        if request.method == "GET":
            return json_response({"check_runs": [] if self.run is None else [self.run]})
        body = json.loads(request.data.decode("utf-8"))
        if request.method == "POST":
            self.head_shas.append(body["head_sha"])
            self.run = {
                "id": self.run_id,
                "name": body["name"],
                "app": {"slug": self.app_slug},
            }
            code = 201
        else:
            code = 200
        self.writes.append(body)
        return json_response({"id": self.run_id}, code)

    @property
    def statuses(self) -> list[object]:
        return [write["status"] for write in self.writes]

    @property
    def conclusions(self) -> list[object]:
        return [write.get("conclusion") for write in self.writes]


class GateAcceptanceCase(unittest.TestCase):
    """Shared harness: one publication with the check capability attached."""

    def publish(self, responses, *, checks=None, **overrides):
        arguments = {
            "token": "token",
            "repository": "owner/repo",
            "repository_id": 1,
            "pull_request": 2,
            "head_sha": HEAD,
            "base_branch": "main",
            "base_sha": BASE,
            "result": clean_result(),
            "diff": DIFF,
            "app_slug": APP,
        }
        arguments.update(overrides)
        if checks is not None:
            arguments["check_token"] = "check-token"
        http, calls = make_http(
            responses,
            routes=() if checks is None else ((checks.matches, checks.respond),),
        )
        outcome = ReviewPublisher(http=http).publish(**arguments)
        self.assert_single_event_authority(calls)
        return outcome, calls

    def assert_single_event_authority(self, calls):
        """No row may post a second review-event authority or reach a merge API."""

        events = set(posted_events(calls))
        self.assertLessEqual(events, {"COMMENT", "APPROVE", "REQUEST_CHANGES"})
        self.assertFalse({"REQUEST_CHANGES", "APPROVE"} <= events)
        for _method, url, payload in calls:
            self.assertNotIn("/merge", url)
            if payload:
                self.assertNotIn(b"auto_merge", payload)


class DefaultApprovalAcceptanceTests(GateAcceptanceCase):
    def test_unpublished_check_is_not_an_approval_blocker(self):
        facts = approval_facts_from_result(
            clean_result(),
            enabled=True,
            app_authored=False,
            check_published=False,
            has_open_review_threads=False,
        )

        decision = evaluate_approval_facts(facts)

        self.assertTrue(decision.approved)
        self.assertEqual(decision.blockers, ())

    def test_complete_eligible_positive_emits_one_bound_comment_and_approve(self):
        checks = FakeCheckRuns()
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response({"id": 6}),
            ],
            checks=checks,
        )
        self.assertEqual(outcome.status, "published")
        self.assertIsNone(outcome.diagnostic)
        self.assertEqual(posted_events(calls), ["COMMENT", "APPROVE"])
        approval = review_payloads(calls)[1]
        self.assertEqual(approval["commit_id"], HEAD)
        self.assertEqual(
            approval["body"],
            approval_marker(
                repository_id=1, pull_request=2, head_sha=HEAD, base_sha=BASE
            ),
        )
        self.assertNotIn("comments", approval)
        self.assertEqual(checks.head_shas, [HEAD])
        self.assertEqual(checks.conclusions, [None, "success"])

    def test_optional_only_findings_remain_advisory_and_still_approve(self):
        checks = FakeCheckRuns()
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response({"id": 6}),
            ],
            checks=checks,
            result=optional_only_result(),
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["COMMENT", "APPROVE"])
        comment = review_payloads(calls)[0]
        self.assertEqual(comment["comments"], [])
        self.assertIn("## Findings explained in this review body", comment["body"])
        self.assertIn("Optional follow-up.", comment["body"])
        self.assertEqual(checks.conclusions, [None, "success"])

    def test_required_inline_finding_requests_changes_and_keeps_the_check_successful(
        self,
    ):
        checks = FakeCheckRuns()
        result, facts = admitted_blocking_result()
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response({"id": 5}),
            ],
            checks=checks,
            result=result,
            blocker_candidates=(facts,),
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["REQUEST_CHANGES"])
        self.assertEqual(outcome.diagnostic, "required_fixes_open")
        self.assertEqual(checks.conclusions, [None, "failure"])
        self.assertEqual(checks.writes[1]["output"]["title"], "Required fixes remain")
        self.assertEqual(review_payloads(calls)[0]["comments"][0]["path"], "src/app.py")
        # The withheld approval costs no reads: the required finding is decided
        # from the same result the review published.
        self.assertEqual(len(non_check_calls(calls)), 5)

    def test_required_body_finding_requests_changes_and_keeps_the_check_successful(
        self,
    ):
        checks = FakeCheckRuns()
        result, facts = admitted_blocking_result(body_comment=True)
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
            ],
            checks=checks,
            result=result,
            blocker_candidates=(facts,),
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["REQUEST_CHANGES"])
        self.assertEqual(outcome.diagnostic, "required_fixes_open")
        self.assertEqual(checks.conclusions, [None, "failure"])
        comment = review_payloads(calls)[0]
        self.assertEqual(comment["comments"], [])
        self.assertIn("This file needs a tighter contract.", comment["body"])
        # An unanchored required finding is carried by the body without any
        # thread read. auto-approve still withholds approval and fails the
        # check while required fixes remain open.
        self.assertEqual(len(non_check_calls(calls)), 4)

    def test_blocking_required_finding_fails_the_check_and_comments(self):
        checks = FakeCheckRuns()
        result, facts = admitted_blocking_result()
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response({"id": 5}),
            ],
            checks=checks,
            result=result,
            blocker_candidates=(facts,),
            reviews_policy="blocking",
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["COMMENT"])
        self.assertEqual(checks.conclusions, [None, "failure"])
        self.assertEqual(checks.writes[1]["output"]["title"], "Required fixes remain")

    def test_partial_coverage_never_approves(self):
        checks = FakeCheckRuns()
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
            ],
            checks=checks,
            result=partial_coverage_result(),
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["COMMENT"])
        self.assertEqual(outcome.diagnostic, "review_incomplete")
        self.assertEqual(checks.conclusions, [None, "action_required"])

    def test_incomplete_review_evidence_never_approves(self):
        checks = FakeCheckRuns()
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
            ],
            checks=checks,
            result=incomplete_result(),
        )
        # A review that never established complete evidence maps onto the
        # non-passing conclusion, never onto a passing or skipped one.
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["COMMENT"])
        self.assertEqual(outcome.diagnostic, "review_incomplete")
        self.assertEqual(checks.conclusions, [None, "action_required"])

    def test_stale_head_withholds_before_any_approval_write(self):
        eligibility = approval_eligibility_from_result(
            clean_result(), head_sha=HEAD, enabled=True, app_authored=False
        )
        http, calls = make_http([json_response(pr_payload(head_sha="c" * 40))])
        outcome = ReviewApprovalFinalizer(http=http).finalize(
            token="token",
            repository="owner/repo",
            pull_request=2,
            head_sha=HEAD,
            app_slug=APP,
            eligibility=eligibility,
        )
        self.assertEqual(outcome.status, "skipped_stale_head")
        self.assertEqual([method for method, _, _ in calls], ["GET"])

    def test_unqualified_configuration_never_approves(self):
        for qualification in ("unverified", "missing"):
            with self.subTest(qualification=qualification):
                checks = FakeCheckRuns()
                outcome, calls = self.publish(
                    [
                        json_response(pr_payload(head_sha=HEAD)),
                        json_response([]),
                        json_response(pr_payload(head_sha=HEAD)),
                        json_response({"id": 5}),
                    ],
                    checks=checks,
                    qualification=qualification,
                )
                self.assertEqual(outcome.status, "published")
                self.assertEqual(posted_events(calls), ["COMMENT"])
                self.assertEqual(outcome.diagnostic, "qualification_unverified")
                self.assertEqual(checks.conclusions, [None, "success"])

    def test_app_authored_pull_request_receives_no_gate_and_no_approval(self):
        checks = FakeCheckRuns()
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD, author=APP)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD, author=APP)),
                json_response({"id": 5}),
            ],
            checks=checks,
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["COMMENT"])
        self.assertEqual(outcome.diagnostic, "app_authored")
        self.assertEqual(checks.writes, [])

    def test_missing_gate_capability_is_unavailable_but_still_approves(self):
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response({"id": 6}),
            ],
            checks=None,
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["COMMENT", "APPROVE"])
        self.assertEqual(outcome.diagnostic, "check_capability_unavailable")
        self.assertIn(outcome.diagnostic, PUBLIC_DIAGNOSTICS)
        self.assertFalse(any("/check-runs" in url for _, url, _ in calls))

    def test_missing_gate_still_withholds_for_a_blocking_finding(self):
        result, facts = admitted_blocking_result(body_comment=True)
        eligibility = approval_eligibility_from_result(
            result,
            head_sha=HEAD,
            enabled=True,
            app_authored=False,
            check_published=False,
        )
        decision = eligibility.evaluate(
            app_authored=False,
            has_open_review_threads=False,
        )

        self.assertEqual(decision.blockers, ("blocking-findings-open",))
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
            ],
            checks=None,
            result=result,
            blocker_candidates=(facts,),
        )

        self.assertEqual(outcome.status, "published")
        self.assertEqual(outcome.diagnostic, "check_capability_unavailable")
        self.assertEqual(posted_events(calls), ["REQUEST_CHANGES"])
        self.assertIn(
            "This file needs a tighter contract.", review_payloads(calls)[0]["body"]
        )

    def test_writes_disabled_never_reaches_the_api(self):
        class ExplodingBroker:
            def request_oidc_token(self):
                raise AssertionError("disabled writes must not request a capability")

            def exchange(self, token, *, capability=None):
                raise AssertionError("disabled writes must not exchange a capability")

        class EnabledBroker:
            def request_oidc_token(self):
                return "oidc-token"

            def exchange(self, token, *, capability=None):
                return f"capability-{capability}"

        class UnusedPublisher:
            def __getattr__(self, _name):
                raise AssertionError("disabled writes must not publish")

        def application(http, broker):
            return GitHubApplication(
                broker=broker,
                http=http,
                reviewer=ReviewPublisher(http=http),
                learner=UnusedPublisher(),
                replier=UnusedPublisher(),
            )

        def publish(target, options):
            return target.publish_review(
                options=options,
                oidc_token=None,
                repository="owner/repo",
                repository_id=1,
                pull_request=2,
                head_sha=HEAD,
                base_branch="main",
                base_sha=BASE,
                result=clean_result(),
                diff=DIFF,
                app_slug=APP,
            )

        disabled_http, disabled_calls = make_http([])
        outcome = publish(
            application(disabled_http, ExplodingBroker()),
            GitHubWriteOptions(auto_review=True, github_writes=False),
        )
        self.assertEqual(outcome.status, "disabled")
        # No write-capability exchange, no gate, no review event, no approval.
        self.assertEqual(disabled_calls, [])
        projected = outcome_from_publication(outcome)
        self.assertEqual(projected.status, "skipped_policy")
        self.assertEqual(projected.diagnostic, "writes_disabled")

        # The same call with writes enabled reaches the API, so the empty
        # capture above is the disabled option and not a broken harness.
        checks = FakeCheckRuns()
        enabled_http, enabled_calls = make_http(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response({"id": 6}),
            ],
            routes=((checks.matches, checks.respond),),
        )
        enabled_outcome = publish(
            application(enabled_http, EnabledBroker()),
            GitHubWriteOptions(auto_review=True, github_writes=True),
        )
        self.assertEqual(enabled_outcome.status, "published")
        self.assertEqual(posted_events(enabled_calls), ["COMMENT", "APPROVE"])

    def test_delayed_finalization_approves_only_from_the_persisted_document(self):
        eligibility = approval_eligibility_from_result(
            clean_result(), head_sha=HEAD, enabled=True, app_authored=False
        )
        carried = [
            {
                "id": 13,
                "commit_id": HEAD,
                "state": "COMMENTED",
                "body": f"Review summary.\n\n{approval_eligibility_marker(eligibility)}",
                "user": {"login": APP, "type": "Bot"},
            }
        ]
        read_http, read_calls = make_http([json_response(carried)])
        loaded = ReviewApprovalFinalizer(http=read_http).load_eligibility(
            token="token",
            repository="owner/repo",
            pull_request=2,
            head_sha=HEAD,
            app_slug=APP,
        )
        self.assertEqual(loaded, eligibility)
        self.assertEqual([method for method, _, _ in read_calls], ["GET"])

        http, calls = make_http(
            [
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response(pr_payload(head_sha=HEAD)),
                json_response(carried),
                json_response({"id": 9}),
            ]
        )
        outcome = ReviewApprovalFinalizer(http=http).finalize(
            token="token",
            repository="owner/repo",
            pull_request=2,
            head_sha=HEAD,
            app_slug=APP,
            eligibility=loaded,
        )
        self.assertEqual(outcome.status, "approved")
        self.assertEqual(posted_events(calls), ["APPROVE"])
        self.assertEqual(review_payloads(calls)[0]["commit_id"], HEAD)

    def test_delayed_finalization_without_a_document_never_infers_eligibility(self):
        http, calls = make_http(
            [
                json_response([]),
                json_response(
                    [
                        {
                            "id": 13,
                            "commit_id": HEAD,
                            "state": "COMMENTED",
                            "body": "Review summary without a marker.",
                            "user": {"login": APP, "type": "Bot"},
                        },
                        {
                            "id": 14,
                            "commit_id": HEAD,
                            "state": "COMMENTED",
                            "body": "Human review.",
                            "user": {"login": "alice", "type": "User"},
                        },
                    ]
                ),
            ]
        )
        loaded = ReviewApprovalFinalizer(http=http).load_eligibility(
            token="token",
            repository="owner/repo",
            pull_request=2,
            head_sha=HEAD,
            app_slug=APP,
        )
        self.assertIsNone(loaded)
        self.assertEqual({method for method, _, _ in calls}, {"GET"})

    def test_unknown_thread_state_withholds_with_the_incomplete_diagnostic(self):
        """An unknown conversation resolution can never approve, at any layer.

        The adapter fails closed before writing, so the unknown state reaches
        the public vocabulary through the pure policy a caller without a
        completed sweep actually evaluates.
        """

        decision = evaluate_auto_approval(
            enabled=True,
            app_authored=False,
            result=clean_result(),
        )
        self.assertFalse(decision.approved)
        self.assertEqual(decision.blockers, ("review-threads-incomplete",))
        self.assertEqual(
            approval_withheld_diagnostic(decision), "review_threads_incomplete"
        )


class OneGateAcceptanceTests(GateAcceptanceCase):
    def test_gate_identity_never_adopts_another_apps_run(self):
        checks = FakeCheckRuns()
        checks.run = {
            "id": 7,
            "name": "ReviewSensei",
            "app": {"slug": "another-app[bot]"},
        }
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response({"id": 6}),
            ],
            checks=checks,
        )
        self.assertEqual(outcome.status, "published")
        # The pending write states its identity and producer, and the foreign
        # run 7 is never updated: the App creates and then owns run 100 for
        # this head.
        self.assertEqual(checks.head_shas, [HEAD])
        self.assertEqual(checks.writes[0]["name"], "ReviewSensei")
        self.assertEqual(checks.writes[0]["external_id"], "reviewsensei-review-v1")
        patched = [url for method, url, _ in calls if method == "PATCH"]
        self.assertEqual([url.split("/check-runs/")[-1] for url in patched], ["100"])

    def test_gate_permission_failure_still_approves_when_otherwise_eligible(self):
        checks = FakeCheckRuns(denied=True)
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response({"id": 6}),
            ],
            checks=checks,
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["COMMENT", "APPROVE"])
        self.assertEqual(outcome.diagnostic, "check_access_denied")
        self.assertIn(
            "ReviewSensei merge gate unconfirmed",
            review_payloads(calls)[0]["body"],
        )
        self.assertEqual(checks.writes, [])

    def test_pending_gate_state_precedes_its_conclusion_on_the_same_head(self):
        checks = FakeCheckRuns()
        outcome, _calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(),
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response({"id": 6}),
            ],
            checks=checks,
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(checks.statuses, ["in_progress", "completed"])
        self.assertEqual(checks.conclusions, [None, "success"])

    def test_cancellation_publishes_a_non_passing_conclusion(self):
        http, calls = make_http(
            [json_response({"check_runs": []}), json_response({"id": 4}, 201)]
        )
        result = ReviewCheckPublisher(http=http).cancel(
            token="token", repository="owner/repo", head_sha=HEAD, app_slug=APP
        )
        self.assertEqual(result.status, "created")
        body = json.loads(calls[1][2].decode("utf-8"))
        self.assertEqual(body["status"], "completed")
        self.assertEqual(body["conclusion"], "cancelled")
        self.assertEqual(body["head_sha"], HEAD)

    def test_same_head_race_withholds_a_racy_approval(self):
        """A blocking root only the later thread page reveals still withholds."""

        checks = FakeCheckRuns()
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
                json_response(pr_payload(head_sha=HEAD)),
                graphql_review_threads_response(
                    has_next_page=True, end_cursor="cursor-1"
                ),
                graphql_review_threads_response(nodes=(blocking_thread_node(),)),
                json_response(pr_payload(head_sha=HEAD)),
            ],
            checks=checks,
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["COMMENT"])
        self.assertEqual(outcome.diagnostic, "required_fixes_open")
        # The review still publishes its passing gate: the live scan of the
        # exact head is what withheld the approval, not the review result.
        self.assertEqual(checks.conclusions, [None, "success"])
        queries = graphql_queries(calls)
        self.assertEqual(
            [query["operationName"] for query in queries], ["ReviewThreads"] * 2
        )
        self.assertEqual(
            [query["variables"]["after"] for query in queries], [None, "cursor-1"]
        )

    def test_advisory_transition_imposes_no_gate_and_no_approval(self):
        checks = FakeCheckRuns()
        outcome, calls = self.publish(
            [
                json_response(pr_payload(head_sha=HEAD)),
                json_response([]),
                json_response(pr_payload(head_sha=HEAD)),
                json_response({"id": 5}),
            ],
            checks=checks,
            reviews_policy="advisory",
        )
        self.assertEqual(outcome.status, "published")
        self.assertEqual(posted_events(calls), ["COMMENT"])
        self.assertIsNone(outcome.diagnostic)
        self.assertEqual(checks.conclusions, [None, "neutral"])

    def test_advisory_transition_after_an_approval_neither_repeats_nor_revokes_it(
        self,
    ):
        existing = [
            {
                "body": review_marker(
                    repository_id=1,
                    pull_request=2,
                    head_sha=HEAD,
                    result=clean_result(),
                ),
                "commit_id": HEAD,
                "state": "COMMENTED",
                "user": {"login": APP, "type": "Bot"},
            },
            {
                "body": approval_marker(
                    repository_id=1, pull_request=2, head_sha=HEAD, base_sha=BASE
                ),
                "commit_id": HEAD,
                "state": "APPROVED",
                "user": {"login": APP, "type": "Bot"},
            },
        ]
        checks = FakeCheckRuns()
        outcome, calls = self.publish(
            [json_response(pr_payload(head_sha=HEAD)), json_response(existing)],
            checks=checks,
            reviews_policy="advisory",
        )
        # The prior approval is neither repeated nor replaced by any event:
        # advisory imposes no gate and holds no approval authority.
        self.assertEqual(outcome.status, "already_published")
        self.assertEqual(posted_events(calls), [])
        self.assertIsNone(outcome.diagnostic)
        self.assertEqual(checks.conclusions, ["neutral"])


class CheckPublisherContractTests(unittest.TestCase):
    """The gate publisher's own contract: vocabulary, identity, and failure."""

    def check_publisher(self, responses):
        http, calls = make_http(list(responses))
        return ReviewCheckPublisher(http=http), calls

    def test_native_app_slug_reuses_one_exact_head_check_across_replay(self):
        native = {
            "id": 42,
            "name": "ReviewSensei",
            "head_sha": HEAD,
            "app": {"slug": "reviewsensei", "id": 123},
        }
        publisher, calls = self.check_publisher(
            [
                json_response({"check_runs": [native]}),
                json_response({"id": 42}),
                json_response({"check_runs": [native]}),
                json_response({"id": 42}),
            ]
        )
        outcome = review_check_outcome(
            policy="auto-approve", review_status="partial", required_fixes=False
        )
        for _ in range(2):
            result = publisher.complete(
                token="token",
                repository="owner/repo",
                head_sha=HEAD,
                app_slug=APP,
                outcome=outcome,
            )
            self.assertEqual((result.status, result.check_run_id), ("updated", 42))
        self.assertEqual([method for method, _, _ in calls], ["GET", "PATCH"] * 2)
        self.assertTrue(
            all(
                url.endswith("/check-runs/42")
                for method, url, _ in calls
                if method == "PATCH"
            )
        )

    def test_native_check_alias_never_adopts_a_sibling_app_name_or_head(self):
        native = {
            "id": 42,
            "name": "ReviewSensei",
            "head_sha": HEAD,
            "app": {"slug": "reviewsensei", "id": 123},
        }
        for change in (
            {"app": {"slug": "reviewsensei-other", "id": 456}},
            {"name": "Another check"},
            {"head_sha": "a" * 40},
        ):
            with self.subTest(change=change):
                publisher, calls = self.check_publisher(
                    [
                        json_response({"check_runs": [{**native, **change}]}),
                        json_response({"id": 99}, 201),
                    ]
                )
                result = publisher.start(
                    token="token", repository="owner/repo", head_sha=HEAD, app_slug=APP
                )
                self.assertEqual((result.status, result.check_run_id), ("created", 99))
                self.assertEqual([method for method, _, _ in calls], ["GET", "POST"])

    def test_completed_review_conclusion_follows_the_policy(self):
        requested = review_check_outcome(
            policy="auto-approve", review_status="complete", required_fixes=True
        )
        clean = review_check_outcome(
            policy="auto-approve", review_status="complete", required_fixes=False
        )
        blocked = review_check_outcome(
            policy="blocking", review_status="complete", required_fixes=True
        )
        blocking_clean = review_check_outcome(
            policy="blocking", review_status="complete", required_fixes=False
        )
        advised = review_check_outcome(
            policy="advisory", review_status="complete", required_fixes=True
        )
        unfinished = review_check_outcome(
            policy="auto-approve", review_status="incomplete", required_fixes=True
        )
        self.assertEqual(requested.conclusion, "failure")
        self.assertEqual(requested.title, "Required fixes remain")
        self.assertEqual(clean.conclusion, "success")
        self.assertEqual(clean.title, "No required fixes")
        self.assertEqual(blocked.conclusion, "failure")
        self.assertEqual(blocking_clean.conclusion, "success")
        self.assertEqual(blocking_clean.title, "No required fixes")
        self.assertEqual(advised.conclusion, "neutral")
        self.assertEqual(unfinished.conclusion, "action_required")

    def test_policy_and_status_vocabulary_fails_closed(self):
        with self.assertRaisesRegex(ReviewInputError, "policy mode"):
            review_check_outcome(
                policy="merge-focused", review_status="complete", required_fixes=False
            )
        with self.assertRaisesRegex(ReviewInputError, "review status"):
            review_check_outcome(
                policy="auto-approve", review_status="unknown", required_fixes=False
            )
        with self.assertRaisesRegex(ReviewInputError, "validated review result"):
            check_outcome_for_result("not-a-result", policy="auto-approve")
        with self.assertRaisesRegex(ReviewInputError, "producer slug"):
            required_check_identity(app_slug=" ")

    def test_complete_rejects_an_invalid_conclusion_and_empty_output(self):
        publisher, calls = self.check_publisher([])
        with self.assertRaisesRegex(GitHubPublicationError, "conclusion is invalid"):
            publisher.complete(
                token="token",
                repository="owner/repo",
                head_sha=HEAD,
                app_slug=APP,
                outcome=CheckOutcome(conclusion="passed", title="T", summary="S"),
            )
        with self.assertRaisesRegex(ReviewInputError, "must be non-empty"):
            publisher.complete(
                token="token",
                repository="owner/repo",
                head_sha=HEAD,
                app_slug=APP,
                outcome=CheckOutcome(conclusion="success", title="", summary="S"),
            )
        # Both rejections happen before any API traffic.
        self.assertEqual(calls, [])

    def test_lookup_and_write_failures_are_bounded(self):
        publisher, _calls = self.check_publisher(
            [json_response({"message": "nope"}, 404)]
        )
        with self.assertRaisesRegex(GitHubPublicationError, "check lookup failed"):
            publisher.start(
                token="token", repository="owner/repo", head_sha=HEAD, app_slug=APP
            )

        publisher, _calls = self.check_publisher([json_response({"check_runs": {}})])
        with self.assertRaisesRegex(GitHubPublicationError, "check_publication_failed"):
            publisher.start(
                token="token", repository="owner/repo", head_sha=HEAD, app_slug=APP
            )

        publisher, _calls = self.check_publisher(
            [json_response({"check_runs": []}), json_response({"message": "nope"}, 422)]
        )
        with self.assertRaisesRegex(GitHubPublicationError, "check_publication_failed"):
            publisher.start(
                token="token", repository="owner/repo", head_sha=HEAD, app_slug=APP
            )

        publisher, _calls = self.check_publisher(
            [json_response({"check_runs": []}), json_response({"message": "nope"}, 404)]
        )
        with self.assertRaisesRegex(GitHubPublicationError, "check_publication_failed"):
            publisher.start(
                token="token", repository="owner/repo", head_sha=HEAD, app_slug=APP
            )

    def test_transport_failure_is_transient(self):
        publisher, _calls = self.check_publisher([URLError("unreachable")])
        with self.assertRaisesRegex(
            GitHubPublicationTransientError, "check_temporarily_unavailable"
        ):
            publisher.start(
                token="token", repository="owner/repo", head_sha=HEAD, app_slug=APP
            )


if __name__ == "__main__":
    unittest.main()
