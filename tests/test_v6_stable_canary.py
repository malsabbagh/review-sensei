from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import qualify_v6_stable_canary as canary
finally:
    sys.path.pop(0)

SOURCE = "a" * 40
HEAD = "b" * 40
TAG = "v1.2.3"
REPO = {"id": canary.REPOSITORY_ID}
RECEIPT = {
    "source": SOURCE,
    "exact_python_pair": True,
    "projects": {"review-sensei": {"tag": TAG}},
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
    return {
        "id": 57,
        "user": {"login": canary.APP, "type": "Bot"},
        "commit_id": HEAD,
        "submitted_at": "2026-12-11T10:01:00Z",
        "state": "APPROVED",
    }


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


class StableCanaryTests(unittest.TestCase):
    def check(self, data, published=RECEIPT):
        with (
            patch.object(canary, "api", side_effect=data.__getitem__),
            patch.object(canary, "read_run_receipt", return_value=published),
        ):
            return canary.verify_case(10, 41, "APPROVED", RECEIPT, TAG, 3600)

    def test_exact_case(self):
        self.assertEqual(self.check(documents())["review_id"], 57)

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
            canary.verify_case(10, 41, "APPROVED", RECEIPT, TAG, 3600)

    def test_duplicate_prs_or_runs_are_ineligible(self):
        for args in [(10, 41, 11, 41), (10, 41, 10, 42)]:
            with (
                self.subTest(args=args),
                self.assertRaisesRegex(ValueError, "independent"),
            ):
                canary.qualify(RECEIPT, *args)

    def test_promoted_proof_requires_stable_ref_and_the_same_release_source(self):
        with (
            patch.object(canary.publication, "assert_current") as recheck,
            patch.object(
                canary, "verify_case", return_value={"state": "confirmed"}
            ) as case,
        ):
            result = canary.qualify(RECEIPT, 10, 41, 11, 42, promoted=True)
        self.assertEqual(result["tag"], "v6-stable")
        self.assertEqual(result["source"], SOURCE)
        self.assertEqual(recheck.call_count, 2)
        self.assertEqual(
            [call.args[4] for call in case.call_args_list], ["v6-stable"] * 2
        )

        data = documents()
        with self.assertRaisesRegex(ValueError, "immutable release"):
            canary.validate_caller(data["actions/runs/41"], SOURCE, "v6-stable")
        data["actions/runs/41"]["referenced_workflows"][0].update(
            path=canary.CALLEE + "@v6-stable", ref="refs/tags/v6-stable"
        )
        canary.validate_caller(data["actions/runs/41"], SOURCE, "v6-stable")
        with self.assertRaisesRegex(ValueError, "immutable release"):
            canary.validate_caller(data["actions/runs/41"], HEAD, "v6-stable")
