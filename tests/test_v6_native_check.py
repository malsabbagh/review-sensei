"""The check signal is fenced, PR/head-bound, and replayed by native ID."""

from __future__ import annotations

import unittest
from copy import deepcopy
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_post_delivery import V6ApprovalWriter, run_v6_post_delivery
from review_sensei_github.v6_recovery_engine import (
    RecoveryCompleted,
    RecoveryHold,
    _check_create_projection,
    _effect_tag,
    _match_check_run_payload,
)
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
)
from test_v6_one_writer_runner import _make_owner_record
from test_v6_post_delivery import (
    APP_ID,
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
    _review_envelope,
)


class NativeCheckReplay(unittest.TestCase):
    def setUp(self):
        self.gh = _FakeGitHub()
        self.slot = f"v6-pr:github.com:{APP_ID}:1:{REPO_ID}:{PR_NUMBER}"

    def run_delivery(self, epoch=1, *, held=False):
        client, reads, writes = self.gh.client()
        writer = V6ApprovalWriter(epoch, epoch, lambda *_: None, slot_key=self.slot)
        terminal = (
            RecoveryHold(
                operation_id="main", blocker="partial", missing_evidence=("missing",)
            )
            if held
            else RecoveryCompleted(
                operation_id="main",
                pr_head_sha=HEAD_A,
                receipt=_receipt("main"),
                github_effect_id=7001,
                reconciled_from_existing_effect=epoch > 1,
                used_pr_resident_result=False,
                published_payloads=(_review_envelope(),),
            )
        )
        out = run_v6_post_delivery(
            approval_writer=writer,
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish"),
            outcome_status="hold" if held else "completed",
            recovery_outcome=terminal,
            configuration=_config_with_reviews("auto-approve"),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        return out, reads.calls, writes.calls, writer

    def test_same_head_replay_no_mutations_and_changed_projection_patches_same_id(self):
        first, _, _, _ = self.run_delivery(held=True)
        self.assertEqual(first.check_conclusion, "action_required")
        seen = first.check_run_id
        self.assertIsNotNone(seen)
        no_change, _, writes, _ = self.run_delivery(2, held=True)
        self.assertEqual(no_change.check_run_id, seen)
        self.assertEqual(writes, [])
        changed, _, writes, _ = self.run_delivery(3)
        self.assertEqual(
            (changed.check_run_id, changed.check_conclusion), (seen, "success")
        )
        self.assertEqual(
            [(c["method"], c["path"]) for c in writes if "/check-runs" in c["path"]],
            [("PATCH", f"/repos/{OWNER}/{REPO}/check-runs/{seen}")],
        )
        self.assertIsNotNone(changed.approval_review_id)
        duplicate, _, writes, _ = self.run_delivery(4)
        self.assertEqual(duplicate.approval_review_id, changed.approval_review_id)
        self.assertEqual(writes, [])
        self.assertEqual(len(self.gh.check_runs), 1)

    def test_lost_native_post_read_back_without_reissuing_and_no_additional_review(
        self,
    ):
        dispatch = self.gh.handle_app

        def commit_and_disconnect(call):
            result = dispatch(call)
            if call["method"] == "POST" and call["path"].endswith("/check-runs"):
                raise ConnectionResetError("response lost after commit")
            return result

        with patch.object(self.gh, "handle_app", side_effect=commit_and_disconnect):
            first, reads, writes, owner = self.run_delivery()
        self.assertEqual(first.check_conclusion, "success")
        self.assertIsNotNone(first.approval_review_id)
        self.assertEqual(sum(c["path"].endswith("/check-runs") for c in writes), 1)
        self.assertGreaterEqual(sum("/check-runs?" in c["path"] for c in reads), 2)
        self.assertEqual(owner.check_resolution["resolution"], "receipt_present")
        check_records = [
            r
            for c in self.gh.comments
            for r in extract_v6_record_markers(c["body"])
            if r.operation_id.endswith(":check")
        ]
        self.assertEqual(
            [type(r) for r in check_records],
            [WriteIntentRecord, CompletionReceiptRecord],
        )
        self.assertEqual(check_records[1].github_effect_id, first.check_run_id)
        replay, _, writes, _ = self.run_delivery(2)
        self.assertEqual(
            (replay.check_run_id, replay.approval_review_id),
            (first.check_run_id, first.approval_review_id),
        )
        self.assertEqual(writes, [])

    def test_invisible_uncertain_post_holds_across_new_jobs_until_native_evidence(self):
        self.gh.comments.append(
            {
                "id": 100,
                **_app_meta(),
                "body": format_v6_record_marker(
                    _make_owner_record(slot_key=self.slot, pr_head_sha=HEAD_A)
                ),
            }
        )
        dispatch = self.gh.handle_app

        def commit_and_disconnect(call):
            result = dispatch(call)
            if call["method"] == "POST" and call["path"].endswith("/check-runs"):
                raise TimeoutError("response lost")
            return result

        reads = self.gh.handle_wf

        def invisible(call):
            if "/check-runs?" in call["path"]:
                return 200, {}, {"check_runs": [], "total_count": 0}
            return reads(call)

        with patch.object(self.gh, "handle_wf", side_effect=invisible):
            with patch.object(self.gh, "handle_app", side_effect=commit_and_disconnect):
                first, _, _, owner = self.run_delivery()
            self.assertIsNone(first.check_run_id)
            self.assertIsNone(first.approval_review_id)
            self.assertTrue(owner.check_unresolved)
            second, _, writes, _ = self.run_delivery(2)
            self.assertIsNone(second.check_run_id)
            self.assertEqual(writes, [])
        third, _, writes, owner = self.run_delivery(3)
        self.assertEqual(third.check_run_id, self.gh.check_runs[0]["id"])
        self.assertFalse(any("/check-runs" in c["path"] for c in writes))
        self.assertIsNone(
            owner.check_resolution
        )  # predecessor intent, not the current lease
        self.assertIsNotNone(third.approval_review_id)
        self.assertEqual(len(self.gh.check_runs), 1)
        self.assertEqual(len(self.gh.reviews), 1)

    def test_takeover_requires_the_initial_native_projection_not_just_its_tag(self):
        initial, *_ = self.run_delivery(held=True)
        (run,) = self.gh.check_runs
        (intent,) = [
            r
            for c in self.gh.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, WriteIntentRecord) and r.effect_kind == "check_run"
        ]
        self.assertEqual(run["id"], initial.check_run_id)
        self.assertEqual(
            _match_check_run_payload(run, intent=intent, expected_app_id=APP_ID),
            (True, False),
        )
        self.assertEqual(
            _match_check_run_payload(
                {**run, "conclusion": "success"}, intent=intent, expected_app_id=APP_ID
            ),
            (False, True),
        )

    def test_definitive_rejection_is_retryable_only_under_a_new_writer(self):
        self.gh.fail_check_status = 422
        rejected, _, _, writer = self.run_delivery()
        self.assertIsNone(rejected.approval_review_id)
        self.assertIn("definitive_github_rejection_422", rejected.diagnostics)
        self.assertEqual(writer.check_resolution["resolution"], "proved_not_submitted")
        self.assertFalse(writer.check_unresolved)
        self.gh.fail_check_status = None
        same_generation, _, writes, _ = self.run_delivery()
        self.assertIsNone(same_generation.check_run_id)
        self.assertEqual(writes, [])
        recovered, _, _, _ = self.run_delivery(2)
        self.assertEqual(recovered.check_conclusion, "success")
        self.assertEqual(len(self.gh.check_runs), 1)
        self.assertIsNotNone(recovered.approval_review_id)
        replay, _, writes, _ = self.run_delivery(3)
        self.assertEqual(replay.check_run_id, recovered.check_run_id)
        self.assertEqual(writes, [])

    def test_multiple_candidates_unbound_legacy_and_wrong_app_never_reused(self):
        first, _, _, _ = self.run_delivery(held=True)
        initial = deepcopy(self.gh.check_runs)
        for kind in [
            "duplicate",
            "unknown app",
            "wrong app",
            "legacy",
            "missing",
            "wrong head",
            "wrong digest",
        ]:
            with self.subTest(kind=kind):
                self.gh.check_runs = deepcopy(initial)
                item = self.gh.check_runs[0]
                if kind == "duplicate":
                    self.gh.check_runs.append({**item, "id": first.check_run_id + 100})
                elif kind == "unknown app":
                    item["app"] = None
                elif kind == "wrong app":
                    item["app"] = {"id": APP_ID + 3}
                elif kind == "legacy":
                    item["output"].pop("text")
                elif kind == "missing":
                    self.gh.check_runs = []
                elif kind == "wrong head":
                    item["head_sha"] = "f" * 40
                else:
                    item["output"]["text"] += "?"
                subsequent, _, writes, _ = self.run_delivery(2)
                self.assertIsNone(subsequent.check_run_id)
                self.assertIsNone(subsequent.approval_review_id)
                self.assertFalse(writes)
        self.gh.comments = []  # pre-upgrade check: not evidence for any specific PR
        self.gh.check_runs = deepcopy(initial)
        self.gh.check_runs[0]["output"].pop("text")
        blocked, _, writes, _ = self.run_delivery(2)
        self.assertIsNone(blocked.check_run_id)
        self.assertFalse(writes)

    def test_complete_github_pagination_then_retry_with_incomplete_page(self):
        first, _, _, _ = self.run_delivery(held=True)
        valid = self.gh.check_runs[0]
        reads = self.gh.handle_wf

        def page(call):
            if "/check-runs?" not in call["path"]:
                return reads(call)
            url = urlsplit(call["path"])
            query = parse_qs(url.query)
            self.assertEqual(query["filter"], ["all"])
            self.assertEqual(query["app_id"], [str(APP_ID)])
            if query.get("page", ["1"]) == ["2"]:
                return 200, {}, {"total_count": 2, "check_runs": [valid]}
            query["page"] = ["2"]
            # Two PRs can point to the same commit and use the same check name.
            operation = f"v6:{REPO_ID}:{PR_NUMBER + 1}:{HEAD_A}:check"
            identity = {k: valid[k] for k in ("head_sha", "name", "external_id")}
            other = {
                **valid,
                "id": valid["id"] + 99,
                "output": {
                    **valid["output"],
                    "text": _effect_tag(
                        operation,
                        canonical_sha256(
                            {"resource": identity, "operation_id": operation}
                        ),
                    ),
                },
            }
            return (
                200,
                {
                    "Link": f'<https://api.github.com{url.path}?{urlencode(query, doseq=True)}>; rel="next"'
                },
                {"total_count": 2, "check_runs": [other]},
            )

        with patch.object(self.gh, "handle_wf", side_effect=page):
            replay, _, writes, _ = self.run_delivery(2, held=True)
        self.assertEqual(replay.check_run_id, first.check_run_id)
        self.assertEqual(writes, [])

        def truncated(call):
            if "/check-runs?" in call["path"]:
                return 200, {}, {"total_count": 2, "check_runs": [valid]}
            return reads(call)

        with patch.object(self.gh, "handle_wf", side_effect=truncated):
            replay, _, writes, _ = self.run_delivery(3)
        self.assertIsNone(replay.check_run_id)
        self.assertIsNone(replay.approval_review_id)
        self.assertEqual(writes, [])

    def test_create_payload_round_trips_through_check_projection_and_match_with_github_decoration(
        self,
    ):
        first, _, writes, _ = self.run_delivery(held=True)
        (create_write,) = [
            call
            for call in writes
            if call["method"] == "POST"
            and call["path"] == f"/repos/{OWNER}/{REPO}/check-runs"
        ]
        sent_body = deepcopy(create_write["body"])
        self.assertEqual(
            set(sent_body),
            {"head_sha", "name", "external_id", "status", "conclusion", "output"},
        )
        self.assertEqual(set(sent_body["output"]), {"title", "summary", "text"})

        (intent,) = [
            r
            for c in self.gh.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, WriteIntentRecord) and r.effect_kind == "check_run"
        ]
        decorated = {
            **deepcopy(sent_body),
            "id": first.check_run_id,
            "node_id": "CR_kwDOExample123",
            "url": f"https://api.github.com/repos/{OWNER}/{REPO}/check-runs/{first.check_run_id}",
            "html_url": f"https://github.com/{OWNER}/{REPO}/runs/{first.check_run_id}",
            "details_url": f"https://github.com/{OWNER}/{REPO}/runs/{first.check_run_id}",
            "started_at": "2026-01-01T00:00:00Z",
            "completed_at": "2026-01-01T00:00:05Z",
            "app": {
                "id": APP_ID,
                "slug": "review-sensei",
                "name": "ReviewSensei",
            },
            "check_suite": {"id": 99001},
            "pull_requests": [{"number": PR_NUMBER}],
            "output": {
                **deepcopy(sent_body["output"]),
                "annotations_count": 0,
                "annotations_url": f"https://api.github.com/repos/{OWNER}/{REPO}/check-runs/{first.check_run_id}/annotations",
            },
        }

        self.assertEqual(_check_create_projection(sent_body), sent_body)
        self.assertEqual(_check_create_projection(decorated), sent_body)
        self.assertEqual(
            canonical_sha256(_check_create_projection(decorated)),
            canonical_sha256(sent_body),
        )
        self.assertEqual(
            canonical_sha256(_check_create_projection(decorated)),
            intent.target_digest,
        )
        self.assertEqual(
            _match_check_run_payload(decorated, intent=intent, expected_app_id=APP_ID),
            (True, False),
        )

        # Replay against GitHub-decorated readback must reuse the same check run without writes.
        self.gh.check_runs = [decorated]
        replay, _, replay_writes, _ = self.run_delivery(2, held=True)
        self.assertEqual(replay.check_run_id, first.check_run_id)
        self.assertEqual(replay_writes, [])

        # Any drift in projected fields must fail verification as contradictory.
        for field, mutated in (
            ("name", "Other Check"),
            ("external_id", "other-ext-id"),
            ("status", "in_progress"),
            ("conclusion", "success"),
            ("title", "Drifted title"),
            ("summary", "Drifted summary"),
        ):
            with self.subTest(field=field):
                drifted = deepcopy(decorated)
                if field in {"title", "summary"}:
                    drifted["output"][field] = mutated
                else:
                    drifted[field] = mutated
                self.assertNotEqual(_check_create_projection(drifted), sent_body)
                self.assertEqual(
                    _match_check_run_payload(
                        drifted, intent=intent, expected_app_id=APP_ID
                    ),
                    (False, True),
                )
