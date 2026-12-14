"""G33 hosted replies bind prepared and accepted context to base SHA/ref."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

try:
    from fake_github_http import json_response
    from test_action_reply_entry import ReplyEntryFixture
    from test_api_work_persistence import BASE, HEAD, IDENTITY
    from test_review_run import EntryFixture
    from test_review_run_rescan import partial_fixture
except ModuleNotFoundError:
    from tests.github.test_action_reply_entry import ReplyEntryFixture
    from tests.github.test_api_work_persistence import BASE, HEAD, IDENTITY
    from tests.github.test_review_run import EntryFixture
    from tests.github.test_review_run_rescan import partial_fixture
    from tests.support.fake_github_http import json_response

from review_sensei_github.application import GitHubApplication
from review_sensei_github.conversation import (
    ConversationPublisher,
    PreparedConversation,
    ReplyResult,
)
from review_sensei_github.errors import GitHubConversationError
from review_sensei_github.session_ledger import parse_session_comment

CHANGED_BASE = "c" * 40
CHANGED_HEAD = "d" * 40
OLD_LEARNING = "Use the original base contract."
NEW_LEARNING = "Use the advanced base contract."
LEARNING_DIRECTORY = "/contents/.github/review-sensei/learnings"


class _FreshnessResponses:
    live_base_ref = "main"
    include_learning = False

    def external(self, request, timeout):
        target = urlsplit(request.full_url)
        if self.include_learning and LEARNING_DIRECTORY in target.path:
            assert (
                len(self.accounted.observations)
                == sum(attempt == self.attempt for attempt, _, _ in self.trace) + 1
            )
            self.trace.append((self.attempt, request.get_method(), target.path))
            reference = parse_qs(target.query).get("ref", [None])[0]
            self.learning_refs.append(reference)
            learning = {
                "id": "g33.base-contract",
                "title": "Base contract",
                "rule": OLD_LEARNING if reference == BASE else NEW_LEARNING,
                "scope": ["src/**"],
                "status": "active",
            }
            raw = json.dumps(learning).encode()
            if target.path.endswith(LEARNING_DIRECTORY):
                return json_response(
                    [
                        {
                            "type": "file",
                            "path": ".github/review-sensei/learnings/rule.json",
                            "size": len(raw),
                        }
                    ]
                )
            encoded = base64.b64encode(raw).decode()
            return json_response({"content": encoded, "encoding": "base64"})
        response = super().external(request, timeout)
        if request.get_method() == "GET" and target.path.endswith("/pulls/7"):
            pull = json.loads(response.read(524288))
            pull["base"]["ref"] = self.live_base_ref
            return json_response(pull)
        return response


class FreshnessReplyFixture(_FreshnessResponses, ReplyEntryFixture):
    def initialize_freshness(self):
        self.live_base_ref = "main"
        self.include_learning = True
        self.learning_refs = []


class FreshnessReviewFixture(_FreshnessResponses, EntryFixture):
    pass


def mutate_after_context(fixture, change):
    if change == "base-sha":
        fixture.live_base = CHANGED_BASE
    elif change == "base-ref":
        fixture.live_base_ref = "release"
    elif change == "source-edit":
        fixture.source["body"] = "@reviewsensei A changed source question."
        fixture.source["updated_at"] = "2026-11-09T00:00:00Z"
    elif change == "head":
        fixture.live_head = CHANGED_HEAD
    elif change != "unchanged":
        raise AssertionError("unknown synthetic change")


def arm_reply(fixture, change):
    def response(_request):
        mutate_after_context(fixture, change)
        return fixture.reply_document

    fixture.provider_callback = response


def reply_observation(fixture, code, *, initial_provider_calls=0):
    prompt = fixture.provider_requests[-1].prompt if fixture.provider_requests else ""
    return {
        "exit": code,
        "provider_calls": fixture.provider_calls - initial_provider_calls,
        "reply_posts": fixture.reply_posts,
        "review_states": [review.get("state") for review in fixture.reviews],
        "resolved_threads": list(fixture.resolved_threads),
        "live_head": fixture.live_head,
        "live_base": fixture.live_base,
        "live_base_ref": fixture.live_base_ref,
        "prompt_original_base": "base_sha=" + BASE in prompt,
        "prompt_original_ref": "base_ref=main" in prompt,
        "prompt_original_learning": OLD_LEARNING in prompt,
        "prompt_diff": "@@ -1 +1,2 @@" in prompt,
        "learning_refs": list(fixture.learning_refs),
        "last_status": getattr(fixture.last_result, "status", None),
        "last_diagnostic": getattr(fixture.last_result, "diagnostic", None),
    }


def human_fixture(directory):
    """Reuse the retained20-decision hosted positive control without loosening it."""
    prior, _transaction = partial_fixture(directory)
    original = parse_session_comment(prior.comment["body"], identity=IDENTITY)
    fixture = FreshnessReplyFixture.__new__(FreshnessReplyFixture)
    fixture.__dict__.update(prior.__dict__)
    fixture.next_run()
    fixture.live_head = fixture.requested_head = HEAD
    fixture.prepare_reply()
    fixture.initialize_freshness()
    fixture.include_learning = False
    # Preserve the producer's exact opaque targets, criterion bodies and owner.
    # This fixture observes externally resolved threads, not invented bindings.
    fixture.thread_rows = copy.deepcopy(fixture.threads)
    for node in fixture.thread_rows:
        node["isResolved"] = True
        for comment in node["comments"]["nodes"]:
            comment["author"].pop("databaseId", None)  # Actual GraphQL query shape.
    fixture.source["body"] = (
        "@reviewsensei The caller contract is intentional; the added change is checked."
    )
    fixture.reply_document = {
        "body": "The explanation is supported by the current diff.",
        "assessments": [
            {
                "fingerprint": decision["fingerprint"],
                "decision": "dismissed",
                "rationale": "The current diff contains the intended added change.",
                "human_evidence": "The caller contract is intentional",
                "diff_evidence": "@@ -1 +1,2 @@\n keep\n+change",
            }
            for decision in original.dispositions
        ],
    }
    return fixture, original


def invoke_human_with_late_change(fixture, change):
    """Change native state at the final capability response, before publish.

    No authorization/source read or business write occurs between this response
    and entering the real publisher. Do not replace its source-owned method.
    """
    external = fixture.external
    injected = []
    fenced = []
    before = (fixture.reply_posts, len(fixture.reviews))
    source_path = f"/repos/owner/repo/issues/comments/{fixture.source['id']}"

    def service_response(request, timeout):
        target = urlsplit(request.full_url)
        body = json.loads(request.data) if request.data else {}
        if injected and request.get_method() == "GET" and target.path == source_path:
            if not fenced:
                # The changed source is seen by the real publication fence,
                # before either the visible reply or assessment authority POST.
                assert (fixture.reply_posts, len(fixture.reviews)) == before
                fenced.append(len(fixture.trace))
        response = external(request, timeout)
        if (
            target.hostname == "broker.github.test"
            and body.get("capability") == "check_publish"
        ):
            assert not injected
            assert (fixture.reply_posts, len(fixture.reviews)) == before
            assert fixture.provider_requests  # Inference/context already completed.
            mutate_after_context(fixture, change)
            injected.append(len(fixture.trace))
        return response

    fixture.external = service_response
    try:
        result = fixture.invoke_reply()
    finally:
        fixture.external = external
    assert len(injected) == 1
    # Head/base failures may stop at their earlier fresh PR fence; source and
    # positive cases must reach the subsequent source fence before publication.
    if change in {"unchanged", "base-ref", "source-edit"}:
        assert fenced and fenced[0] >= injected[0]
    return result


class HostedReplyFreshnessCharacterizationTests(unittest.TestCase):
    def test_ordinary_reply_current_boundary_after_context_changes(self):
        for change, code, posts, status in (
            ("unchanged", 0, 1, "replied"),
            ("base-sha", 1, 0, "skipped_stale_base"),
            ("base-ref", 1, 0, "skipped_stale_base"),
            ("source-edit", 1, 0, "skipped_edited_source"),
            ("head", 1, 0, "skipped_stale_head"),
        ):
            with (
                self.subTest(change=change),
                tempfile.TemporaryDirectory() as directory,
            ):
                fixture = FreshnessReplyFixture(directory)
                fixture.initialize_freshness()
                arm_reply(fixture, change)
                self.assertEqual(fixture.invoke_reply(), code, fixture.error)
                observed = reply_observation(fixture, code)
                self.assertIs(fixture.reply_document["resolve"], False)
                self.assertEqual(observed["provider_calls"], 1)
                self.assertEqual(observed["reply_posts"], posts)
                self.assertEqual(observed["last_status"], status)
                self.assertTrue(observed["prompt_original_base"])
                self.assertTrue(observed["prompt_original_ref"])
                self.assertTrue(observed["prompt_original_learning"])
                self.assertTrue(observed["prompt_diff"])
                self.assertEqual(observed["learning_refs"], [BASE, BASE])
                self.assertFalse(observed["review_states"])
                self.assertFalse(observed["resolved_threads"])
                self.assertEqual(
                    len(fixture.accounted.observations), len(fixture.trace)
                )
                self.assertGreaterEqual(fixture.accounted.accounting.remaining, 0)
                self.assertEqual(
                    fixture.action()["phase"], "terminal" if posts else "pending"
                )

    def test_base_drift_during_preparation_refuses_before_inference(self):
        original = ConversationPublisher.prepare_context
        for change in ("base-sha", "base-ref"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as d:
                fixture = FreshnessReplyFixture(d)
                fixture.initialize_freshness()
                prepared_once = False

                def prepare(publisher, **arguments):
                    nonlocal prepared_once
                    result = original(publisher, **arguments)
                    if isinstance(result, PreparedConversation) and not prepared_once:
                        prepared_once = True
                        mutate_after_context(fixture, change)
                    return result

                with patch.object(ConversationPublisher, "prepare_context", prepare):
                    self.assertEqual(fixture.invoke_reply(), 1, fixture.error)
                self.assertEqual(fixture.last_result.status, "skipped_stale_base")
                self.assertEqual(fixture.provider_calls, 0)
                self.assertEqual(fixture.reply_posts, 0)
                self.assertEqual(fixture.action()["phase"], "pending")

    def test_accepted_reply_reentry_binds_original_base_without_reinference(self):
        # Seed a real accepted result before publication, then re-enter the
        # public application inside the same authenticated hosted action. The
        # CLI does not automatically retry/re-enter. A different run already
        # refuses earlier on its execution binding and is a separate control.
        original = GitHubApplication.generate_and_publish_reply
        for change in ("unchanged", "base-sha", "base-ref", "source-edit", "head"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as d:
                fixture = FreshnessReplyFixture(d)
                fixture.initialize_freshness()

                def reenter(application, **arguments):
                    with patch.object(
                        ConversationPublisher,
                        "publish_current",
                        return_value=ReplyResult(status="skipped_pr_state"),
                    ):
                        original(application, **arguments)
                    self.assertEqual(fixture.provider_calls, 1)
                    self.assertEqual(fixture.reply_posts, 0)
                    mutate_after_context(fixture, change)
                    return original(application, **arguments)

                with patch.object(
                    GitHubApplication, "generate_and_publish_reply", reenter
                ):
                    self.assertEqual(
                        fixture.invoke_reply(),
                        0 if change == "unchanged" else 1,
                        fixture.error,
                    )
                self.assertEqual(fixture.provider_calls, 1)
                self.assertEqual(fixture.reply_posts, int(change == "unchanged"))
                if change in {"base-sha", "base-ref"}:
                    self.assertIn(
                        "operation entry refused: binding_conflict", fixture.error
                    )
                self.assertEqual(
                    fixture.action()["phase"],
                    "terminal" if change == "unchanged" else "pending",
                )
                self.assertEqual(fixture.accounted.accounting.configuration.limit, 512)
                self.assertEqual(
                    len(fixture.accounted.observations), len(fixture.trace)
                )
                self.assertFalse(fixture.resolved_threads)
                self.assertFalse(fixture.reviews)

    def test_legacy_head_only_accepted_reply_is_not_reused_or_reinferred(self):
        original = GitHubApplication.generate_and_publish_reply
        through = GitHubApplication._through_operation
        with tempfile.TemporaryDirectory() as directory:
            fixture = FreshnessReplyFixture(directory)
            fixture.initialize_freshness()

            def legacy(application, **arguments):
                arguments["attestation_digest"] = hashlib.sha256(
                    f"123:7:{fixture.live_head}".encode()
                ).hexdigest()
                return through(application, **arguments)

            def reenter(application, **arguments):
                with (
                    patch.object(GitHubApplication, "_through_operation", legacy),
                    patch.object(
                        ConversationPublisher,
                        "publish_current",
                        return_value=ReplyResult(status="skipped_pr_state"),
                    ),
                ):
                    original(application, **arguments)
                return original(application, **arguments)

            with patch.object(GitHubApplication, "generate_and_publish_reply", reenter):
                self.assertEqual(fixture.invoke_reply(), 1, fixture.error)
            self.assertIn("operation entry refused: binding_conflict", fixture.error)
            self.assertEqual(fixture.provider_calls, 1)
            self.assertEqual(fixture.reply_posts, 0)
            self.assertEqual(fixture.action()["phase"], "pending")

    def test_distinct_run_already_refuses_before_accepted_reply_reentry(self):
        for change in ("unchanged", "base-sha", "base-ref"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as d:
                fixture = FreshnessReplyFixture(d)
                fixture.initialize_freshness()
                self.assertEqual(fixture.invoke_reply(), 0, fixture.error)
                fixture.next_run()
                fixture.live_head = fixture.requested_head = HEAD
                mutate_after_context(fixture, change)
                self.assertEqual(fixture.invoke_reply(), 1, fixture.error)
                self.assertIn(
                    "operation entry refused: binding_conflict", fixture.error
                )
                self.assertEqual(fixture.provider_calls, 1)
                self.assertEqual(fixture.reply_posts, 1)

    def test_malformed_late_base_ref_is_bounded_before_reply_publication(self):
        for invalid in (None, False, "", "private-value-" * 50):
            with (
                self.subTest(type=type(invalid).__name__),
                tempfile.TemporaryDirectory() as d,
            ):
                fixture = FreshnessReplyFixture(d)
                fixture.initialize_freshness()

                def complete(_request):
                    fixture.live_base_ref = invalid
                    return fixture.reply_document

                fixture.provider_callback = complete
                self.assertEqual(fixture.invoke_reply(), 1, fixture.error)
                self.assertIn("reply context base was invalid", fixture.error)
                self.assertNotIn("private-value-", fixture.error)
                self.assertEqual(fixture.provider_calls, 1)
                self.assertEqual(fixture.reply_posts, 0)
                self.assertEqual(fixture.action()["phase"], "pending")

    def test_base_drift_after_confirmed_reply_preserves_effect_and_pending_action(self):
        class LateChange(FreshnessReplyFixture):
            def external(self, request, timeout):
                response = super().external(request, timeout)
                if request.get_method() == "POST" and self.reply_posts:
                    self.live_base_ref = "release"
                return response

        with tempfile.TemporaryDirectory() as directory:
            fixture = LateChange(directory)
            fixture.initialize_freshness()
            self.assertEqual(fixture.invoke_reply(), 1, fixture.error)
            self.assertEqual(fixture.provider_calls, 1)
            self.assertEqual(fixture.reply_posts, 1)
            self.assertIsNone(fixture.last_result.finalization_completion)
            self.assertEqual(fixture.action()["phase"], "pending")
            self.assertFalse(fixture.resolved_threads)
            self.assertFalse(fixture.reviews)

    def test_drift_after_outer_fence_is_rejected_at_final_reply_gate(self):
        original = ConversationPublisher._publish
        for change in ("base-sha", "base-ref"):
            with (
                self.subTest(change=change),
                tempfile.TemporaryDirectory() as directory,
            ):
                fixture = FreshnessReplyFixture(directory)
                fixture.initialize_freshness()

                def publish(publisher, **arguments):
                    mutate_after_context(fixture, change)
                    return original(publisher, **arguments)

                with patch.object(ConversationPublisher, "_publish", publish):
                    self.assertEqual(fixture.invoke_reply(), 1, fixture.error)
                self.assertEqual(fixture.last_result.status, "skipped_stale_base")
                self.assertEqual(fixture.provider_calls, 1)
                self.assertEqual(fixture.reply_posts, 0)
                self.assertEqual(fixture.action()["phase"], "pending")

    def test_native_receipt_reuse_is_bound_at_final_reply_gate(self):
        original = ConversationPublisher._publish
        for change in ("unchanged", "base-sha", "base-ref", "invalid-ref"):
            with (
                self.subTest(change=change),
                tempfile.TemporaryDirectory() as directory,
            ):
                fixture = FreshnessReplyFixture(directory)
                fixture.initialize_freshness()

                def publish(publisher, **arguments):
                    # Create a real owned receipt after the outer report scan,
                    # then enter the existing-receipt branch with identical
                    # arguments. No receipt author/body validation is mocked.
                    first = original(publisher, **arguments)
                    self.assertEqual(first.status, "replied")
                    self.assertEqual(fixture.reply_posts, 1)
                    if change == "invalid-ref":
                        fixture.live_base_ref = None
                    else:
                        mutate_after_context(fixture, change)
                    try:
                        reused = original(publisher, **arguments)
                    except GitHubConversationError as error:
                        self.assertEqual(change, "invalid-ref")
                        self.assertEqual(str(error), "reply context base was invalid")
                        raise
                    self.assertNotEqual(change, "invalid-ref")
                    self.assertEqual(
                        reused.status,
                        "already_replied"
                        if change == "unchanged"
                        else "skipped_stale_base",
                    )
                    return reused

                with patch.object(ConversationPublisher, "_publish", publish):
                    self.assertEqual(
                        fixture.invoke_reply(),
                        0 if change == "unchanged" else 1,
                        fixture.error,
                    )
                self.assertEqual(fixture.reply_posts, 1)  # No duplicate POST.
                self.assertEqual(fixture.provider_calls, 1)
                self.assertEqual(
                    fixture.action()["phase"],
                    "terminal" if change == "unchanged" else "pending",
                )
                if change in {"base-sha", "base-ref"}:
                    self.assertEqual(fixture.last_result.status, "skipped_stale_base")
                elif change == "invalid-ref":
                    self.assertIn("reply context base was invalid", fixture.error)
                self.assertFalse(fixture.resolved_threads)
                self.assertFalse(fixture.reviews)

    def test_normal_review_blocks_base_sha_ref_and_head_changes(self):
        for change in ("unchanged", "base-sha", "base-ref", "head"):
            with (
                self.subTest(change=change),
                tempfile.TemporaryDirectory() as directory,
            ):
                fixture = FreshnessReviewFixture(directory)
                fixture.before_publication = lambda: mutate_after_context(
                    fixture, change
                )
                self.assertEqual(
                    fixture.invoke(), 0 if change == "unchanged" else 1, fixture.error
                )
                self.assertEqual(fixture.provider_calls, 1)
                if change == "unchanged":
                    self.assertEqual(
                        [r["state"] for r in fixture.reviews], ["COMMENTED", "APPROVED"]
                    )
                else:
                    self.assertFalse(fixture.reviews)

    def test_human_reassessment_retains_its_stricter_base_head_source_guards(self):
        for change in ("unchanged", "base-sha", "base-ref", "source-edit", "head"):
            with (
                self.subTest(change=change),
                tempfile.TemporaryDirectory() as directory,
            ):
                fixture, original = human_fixture(directory)
                before_calls, before_reviews = (
                    fixture.provider_calls,
                    len(fixture.reviews),
                )
                allowed = change in {"unchanged", "base-ref"}
                self.assertEqual(
                    invoke_human_with_late_change(fixture, change),
                    0 if allowed else 1,
                    fixture.error,
                )
                self.assertEqual(fixture.provider_calls - before_calls, 1)
                self.assertEqual(fixture.reply_posts, 1 if allowed else 0)
                self.assertEqual(
                    len(fixture.reviews) - before_reviews, 1 if allowed else 0
                )
                self.assertTrue(
                    fixture.provider_requests[0].prompt.startswith(
                        "Reassess the pending ReviewSensei"
                    )
                )
                self.assertFalse(fixture.resolved_threads)
                self.assertFalse(any(r["state"] == "APPROVED" for r in fixture.reviews))
                current = parse_session_comment(
                    fixture.comment["body"], identity=IDENTITY
                )
                self.assertEqual(current.dispositions, original.dispositions)
                self.assertEqual(len(current.dispositions), 20)
