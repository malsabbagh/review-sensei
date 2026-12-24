from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.support.stable_canary import approval

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import qualify_v6_stable_canary as canary
finally:
    sys.path.pop(0)

SOURCE = "a" * 40
HEAD = "b" * 40
TAG_OBJECT = "c" * 40
STABLE_OBJECT = "d" * 40
TAG = "v1.2.3"
REPO = {"id": canary.REPOSITORY_ID}
RECEIPT = {
    "source": SOURCE,
    "exact_python_pair": True,
    "projects": {"review-sensei": {"tag": TAG, "tag_object": TAG_OBJECT}},
}


def run():
    return {
        "id": 41,
        "run_attempt": 2,
        "repository": REPO,
        "head_repository": REPO,
        "event": "pull_request",
        "path": canary.WORKFLOW,
        "status": "completed",
        "conclusion": "success",
        "pull_requests": [{"number": 10, "head": {"sha": HEAD}}],
        "referenced_workflows": [
            {"path": f"{canary.CALLEE}@{TAG}", "sha": SOURCE, "ref": "refs/tags/" + TAG}
        ],
        "run_started_at": "2026-12-11T10:00:00Z",
        "updated_at": "2026-12-11T10:05:00Z",
    }


def review():
    return approval(57, HEAD, pr=10, submitted="2026-12-11T10:01:00Z")


def documents():
    return {
        "pulls/10": {
            "head": {"sha": HEAD, "repo": REPO},
            "base": {"repo": REPO, "ref": "main"},
            "draft": False,
            "state": "open",
        },
        "pulls/10/files?per_page=2": [
            {
                "filename": "duration.py",
                "deletions": 0,
                "patch": '@@ -1 +1,4 @@\n+def hours_to_seconds(hours: int) -> int:\n+    """Convert whole hours to seconds."""\n+    return hours * 3600',
            }
        ],
        "actions/runs/41": run(),
        "pulls/10/reviews?per_page=100": [review()],
    }


def stable_tag(tag_object=STABLE_OBJECT, source=SOURCE, *, verified=True):
    return {
        "git/ref/tags/v6-stable": {
            "ref": "refs/tags/v6-stable",
            "object": {"sha": tag_object, "type": "tag"},
        },
        f"git/tags/{tag_object}": {
            "tag": "v6-stable",
            "sha": tag_object,
            "object": {"type": "commit", "sha": source},
            "verification": {"verified": verified},
        },
    }


class StableCanaryTests(unittest.TestCase):
    def check(self, data, published=RECEIPT):
        with (
            patch.object(canary, "api", side_effect=data.__getitem__),
            patch.object(canary, "read_run_receipt", return_value=published),
        ):
            return canary.verify_case(
                10, 41, "APPROVED", RECEIPT, TAG, TAG_OBJECT, 3600
            )

    def test_exact_case(self):
        self.assertEqual(self.check(documents())["review_id"], 57)

    def test_published_approval_payload_and_wrong_event_digest(self):
        # Fixed v6_post_delivery._approval_payload output. The standalone
        # channel workflow runs without the hosted package installed.
        digest = "91dc92ceeb6707b18459c1bafc34b894250d73ffa1a6dc6fa3cd7d71b2efd281"
        body = (
            "✅ **ReviewSensei approved** commit `bbbbbbbbbbbb`.\n\n"
            "<!-- reviewsensei:v6:effect op=v6:1492927857:10:"
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:approval "
            f"sha256={digest} -->"
        )
        data = documents()
        row = data["pulls/10/reviews?per_page=100"][0]
        row["body"] = body
        self.assertEqual(self.check(data)["review_id"], 57)
        # Same untagged payload with only event changed to REQUEST_CHANGES.
        wrong = "233e791e99ea6347daec74d25951417178e851e9950556583b9193cf6ca7c622"
        row["body"] = body.replace(digest, wrong)
        with self.assertRaisesRegex(ValueError, "invalid canary approval marker"):
            self.check(data)

    def test_exact_required_fix_case_keeps_the_same_app_verdict(self):
        data = documents()
        file = data["pulls/10/files?per_page=2"][0]
        file["patch"] = file["patch"].replace("3600", "60")
        data["pulls/10/reviews?per_page=100"][0]["state"] = "CHANGES_REQUESTED"
        with (
            patch.object(canary, "api", side_effect=data.__getitem__),
            patch.object(canary, "read_run_receipt", return_value=RECEIPT),
        ):
            result = canary.verify_case(
                10, 41, "CHANGES_REQUESTED", RECEIPT, TAG, TAG_OBJECT, 60
            )
        self.assertEqual(
            (result["state"], result["review_id"]), ("CHANGES_REQUESTED", 57)
        )

    def test_annotated_workflow_tag_is_not_the_peeled_commit(self):
        data = documents()
        data["actions/runs/41"]["referenced_workflows"][0]["sha"] = TAG_OBJECT
        self.assertEqual(self.check(data)["workflow_sha"], TAG_OBJECT)

    def test_release_and_head_mismatch_are_not_accepted(self):
        for key, value in (
            ("sha", HEAD),
            ("ref", "refs/tags/v6"),
            ("path", canary.CALLEE),
        ):
            with self.subTest(key=key):
                bad = documents()
                bad["actions/runs/41"]["referenced_workflows"][0][key] = value
                with self.assertRaisesRegex(ValueError, "immutable release"):
                    self.check(bad)
        bad = documents()
        bad["pulls/10"]["head"]["sha"] = SOURCE
        with self.assertRaisesRegex(ValueError, "current PR head"):
            self.check(bad)

    def test_stale_maintainer_or_wrong_verdict_rejected(self):
        for change, error in (
            ({"submitted_at": "2026-12-11T09:59:00Z"}, "another run"),
            ({"user": {"login": "maintainer", "type": "User"}}, "App review"),
            ({"state": "COMMENTED"}, "verdict"),
        ):
            with self.subTest(change=change):
                bad = documents()
                bad["pulls/10/reviews?per_page=100"][0].update(change)
                with self.assertRaisesRegex(ValueError, error):
                    self.check(bad)

    def test_retargeted_review_is_not_fresh_even_with_matching_rest_head_and_time(self):
        current = review()
        for body in (
            approval(57, SOURCE, pr=10)["body"],
            approval(57, HEAD[:12] + "c" * 28, pr=10)["body"],
            approval(57, HEAD, pr=11)["body"],
            current["body"].replace("1492927857", "1492927858"),
            current["body"].replace("sha256=", "sha256=0"),
            current["body"].split("sha256=")[0] + "sha256=" + "0" * 64 + " -->",
            current["body"] + current["body"],
            "",
        ):
            with self.subTest(body=body):
                data = documents()
                data["pulls/10/reviews?per_page=100"][0]["body"] = body
                with self.assertRaises(ValueError):
                    self.check(data)

    def test_native_approval_requires_the_exact_app_user_and_positive_review_id(self):
        for change in (
            {"user": {**review()["user"], "id": 42}},
            {"id": True},
            {"id": 0},
        ):
            with self.subTest(change=change):
                data = documents()
                data["pulls/10/reviews?per_page=100"][0].update(change)
                with self.assertRaises(ValueError):
                    self.check(data)

    def test_changed_receipt_or_wrong_case_rejected(self):
        changed = copy.deepcopy(RECEIPT)
        changed["source"] = HEAD
        with self.assertRaisesRegex(ValueError, "provenance differs"):
            self.check(documents(), changed)
        bad = documents()
        bad["pulls/10/files?per_page=2"][0]["patch"] += "\n+unexpected = True"
        with self.assertRaisesRegex(ValueError, "declared case"):
            self.check(bad)

    def test_run_conclusion_changed_during_qualification_is_rejected(self):
        data = documents()
        original = data["actions/runs/41"]
        snapshots = iter((original, {**original, "conclusion": "failure"}))

        def api(endpoint):
            return next(snapshots) if endpoint == "actions/runs/41" else data[endpoint]

        with (
            patch.object(canary, "api", side_effect=api),
            patch.object(canary, "read_run_receipt", return_value=RECEIPT),
            self.assertRaisesRegex(ValueError, "run changed"),
        ):
            canary.verify_case(10, 41, "APPROVED", RECEIPT, TAG, TAG_OBJECT, 3600)

    def test_native_verdict_changed_with_same_head_and_run_is_rejected(self):
        endpoint = "pulls/10/reviews?per_page=100"
        for updated, error in (
            ({"state": "DISMISSED"}, "verdict"),
            ({"id": 58}, "App review changed"),
            ({"submitted_at": "2026-12-11T10:02:00Z"}, "App review changed"),
        ):
            with self.subTest(updated=updated):
                data = documents()
                snapshots = iter(([review()], [{**review(), **updated}]))

                def api(path):
                    return next(snapshots) if path == endpoint else data[path]

                with (
                    patch.object(canary, "api", side_effect=api),
                    patch.object(canary, "read_run_receipt", return_value=RECEIPT),
                    self.assertRaisesRegex(ValueError, error),
                ):
                    canary.verify_case(
                        10, 41, "APPROVED", RECEIPT, TAG, TAG_OBJECT, 3600
                    )

    def test_pr_becoming_unready_with_same_head_and_run_is_rejected(self):
        for updated in ({"draft": True}, {"state": "closed"}):
            with self.subTest(updated=updated):
                data = documents()
                original = data["pulls/10"]
                snapshots = iter((original, {**original, **updated}))

                def api(path):
                    return next(snapshots) if path == "pulls/10" else data[path]

                with (
                    patch.object(canary, "api", side_effect=api),
                    patch.object(canary, "read_run_receipt", return_value=RECEIPT),
                    self.assertRaisesRegex(ValueError, "ready same-repository"),
                ):
                    canary.verify_case(
                        10, 41, "APPROVED", RECEIPT, TAG, TAG_OBJECT, 3600
                    )

    def test_duplicate_prs_or_runs_are_ineligible(self):
        for args in [(10, 41, 11, 41), (10, 41, 10, 42)]:
            with (
                self.subTest(args=args),
                self.assertRaisesRegex(ValueError, "independent"),
            ):
                canary.qualify(RECEIPT, *args)

    def test_qualification_binds_both_runs_to_the_selected_signed_object(self):
        for promoted, tag, obj in (
            (False, TAG, TAG_OBJECT),
            (True, "v6-stable", STABLE_OBJECT),
        ):
            with (
                self.subTest(tag=tag),
                patch.object(canary.publication, "assert_current") as recheck,
                patch.object(
                    canary.release_docs, "api", side_effect=stable_tag().__getitem__
                ) as lookup,
                patch.object(
                    canary, "verify_case", return_value={"state": "confirmed"}
                ) as case,
            ):
                result = canary.qualify(RECEIPT, 10, 41, 11, 42, promoted=promoted)
                self.assertEqual(result["tag"], tag)
                self.assertEqual(result["tag_object"], obj)
                self.assertEqual(result["source"], SOURCE)
                self.assertEqual(recheck.call_count, 2)
                self.assertEqual(lookup.call_count, 4 if promoted else 0)
                self.assertEqual(
                    [call.args[4:6] for call in case.call_args_list], [(tag, obj)] * 2
                )

    def test_promoted_proof_rejects_wrong_source_unsigned_or_lightweight_tag(self):
        lightweight = stable_tag()
        lightweight["git/ref/tags/v6-stable"]["object"] = {
            "type": "commit",
            "sha": SOURCE,
        }
        for data, error in (
            (stable_tag(source=HEAD), "qualified release"),
            (stable_tag(verified=False), "signature"),
            (lightweight, "annotated"),
        ):
            with (
                self.subTest(error=error),
                patch.object(canary.publication, "assert_current"),
                patch.object(canary.release_docs, "api", side_effect=data.__getitem__),
                patch.object(canary, "verify_case") as case,
            ):
                with self.assertRaisesRegex(ValueError, error):
                    canary.qualify(RECEIPT, 10, 41, 11, 42, promoted=True)
                case.assert_not_called()

    def test_stable_object_replaced_even_at_same_commit_is_rejected(self):
        with (
            patch.object(canary.publication, "assert_current"),
            patch.object(canary, "verify_case", return_value={}),
            patch.object(
                canary,
                "signed_identity",
                side_effect=[(STABLE_OBJECT, SOURCE), ("e" * 40, SOURCE)],
            ),
            self.assertRaisesRegex(ValueError, "stable tag changed"),
        ):
            canary.qualify(RECEIPT, 10, 41, 11, 42, promoted=True)

    def test_promoted_caller_rejects_immutable_tag_and_stale_stable_object(self):
        workflow = run()
        with self.assertRaisesRegex(ValueError, "immutable release"):
            canary.validate_caller(workflow, SOURCE, "v6-stable", STABLE_OBJECT)
        lane = workflow["referenced_workflows"][0]
        lane.update(path=canary.CALLEE + "@v6-stable", ref="refs/tags/v6-stable")
        for sha in (SOURCE, STABLE_OBJECT):
            lane["sha"] = sha
            self.assertEqual(
                canary.validate_caller(workflow, SOURCE, "v6-stable", STABLE_OBJECT),
                sha,
            )
        for sha in (HEAD, TAG_OBJECT, "e" * 40):
            lane["sha"] = sha
            with self.assertRaisesRegex(ValueError, "immutable release"):
                canary.validate_caller(workflow, SOURCE, "v6-stable", STABLE_OBJECT)

    def test_native_review_rejects_non_integer_pr_number_before_api_lookup(self):
        with patch.object(canary, "api") as api:
            with self.assertRaisesRegex(ValueError, "positive canary PR number"):
                canary.validate_native_review([review()], HEAD, "APPROVED", "", "")
            api.assert_not_called()

    def test_native_review_requires_complete_pagination(self):
        candidate = review()
        # Even a matching first-page approval cannot decide an incomplete listing.
        with (
            patch.object(canary, "api", side_effect=[[candidate] * 100, {}]) as api,
            self.assertRaisesRegex(ValueError, "evidence is incomplete"),
        ):
            canary.validate_native_review(10, HEAD, "APPROVED", "", "")
        self.assertEqual(api.call_count, 2)

    def test_list_pr_reviews_paginates_and_verify_case_reads_page_two(self):
        data = documents()
        filler = [
            {
                "id": i,
                "user": {"login": "other", "type": "User"},
                "commit_id": SOURCE,
                "submitted_at": "2026-12-01T00:00:00Z",
                "state": "COMMENTED",
            }
            for i in range(1, 101)
        ]
        data["pulls/10/reviews?per_page=100"] = filler
        data["pulls/10/reviews?per_page=100&page=2"] = [review()]
        seen_review_paths: list[str] = []

        def spy_api(path):
            if path.startswith("pulls/10/reviews"):
                seen_review_paths.append(path)
            return data[path]

        with (
            patch.object(canary, "api", side_effect=spy_api),
            patch.object(canary, "read_run_receipt", return_value=RECEIPT),
        ):
            result = canary.verify_case(
                10, 41, "APPROVED", RECEIPT, TAG, TAG_OBJECT, 3600
            )
        self.assertEqual(result["review_id"], 57)
        expected_pages = [
            "pulls/10/reviews?per_page=100",
            "pulls/10/reviews?per_page=100&page=2",
        ]
        # verify_case reads reviews twice (initial + post-run recheck), stopping at page 2 each time.
        self.assertEqual(seen_review_paths, expected_pages * 2)

    def test_list_pr_reviews_rejects_exhausted_non_list_or_oversized_pages(self):
        full_page = [{"id": i} for i in range(100)]
        with (
            patch.object(canary, "api", return_value=full_page),
            self.assertRaisesRegex(ValueError, "evidence is incomplete"),
        ):
            canary.list_pr_reviews(10, max_pages=2)
        for bad_page in (
            {"items": []},
            [{"id": i} for i in range(101)],
            ["not-a-dict"],
        ):
            with (
                self.subTest(bad_page=type(bad_page).__name__, size=len(bad_page)),
                patch.object(canary, "api", return_value=bad_page),
                self.assertRaisesRegex(ValueError, "evidence is incomplete"),
            ):
                canary.list_pr_reviews(10)
