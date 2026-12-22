"""Named approval evidence; no providers, App writes or PR code execution."""

import unittest
from copy import deepcopy
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import yaml

from scripts.ci import named_approval_preflight as gate

REPO = "malsabbagh/review-sensei"
HEAD = "a" * 40
OLD = "b" * 40
SUBJECT = gate.Subject(REPO, 7, HEAD)
OTHER = (346, "another-contributor", "User")


def actor(who):
    return dict(zip(("id", "login", "type"), who))


def review(who, rid, when=1, state="APPROVED", sha=HEAD):
    return {
        "id": rid,
        "user": actor(who),
        "state": state,
        "commit_id": sha,
        "submitted_at": f"2026-12-01T00:00:{when:02d}Z",
    }


class API:
    def __init__(self, author=gate.OWNER):
        self.pr = {
            "id": 12345,
            "number": 7,
            "state": "open",
            "draft": False,
            "user": actor(author),
            "head": {"sha": HEAD, "repo": {"full_name": "some-fork/repo"}},
            "base": {
                "ref": "main",
                "repo": {
                    "id": gate.REPOS[REPO],
                    "full_name": REPO,
                    "owner": {"id": gate.OWNER[0]},
                },
            },
        }
        self.peers = [self.pr]
        self.reviews = [review(gate.REVIEWER, 51)]
        self.checks = [
            {
                "id": 71,
                "head_sha": HEAD,
                "name": "ReviewSensei",
                "app": {"id": gate.APP_ID},
                "status": "completed",
                "conclusion": "success",
            }
        ]
        self.on_get = None
        self.calls = []

    def __call__(self, path):
        self.calls.append(path)
        if self.on_get:
            self.on_get(path)
        u = urlsplit(path)
        repo = f"/repos/{REPO}"
        p = f"{repo}/pulls"
        if path == p + "/7":
            return deepcopy(self.pr)
        args = parse_qs(u.query)
        page = int(args["page"][0])
        if u.path == p:
            assert args["state"] == ["open"] and "base" not in args
            items, checks = self.peers, False
        elif u.path == p + "/7/reviews":
            items, checks = self.reviews, False
        elif u.path == f"{repo}/commits/{HEAD}/check-runs":
            assert args["app_id"] == [str(gate.APP_ID)]
            assert args["check_name"] == ["ReviewSensei"] and args["filter"] == ["all"]
            items, checks = self.checks, True
        else:
            raise AssertionError(f"Unexpected path {u.path}")
        chunk = deepcopy(items[100 * (page - 1) : 100 * page])
        return {"total_count": len(items), "check_runs": chunk} if checks else chunk


class NamedApprovalTests(unittest.TestCase):
    def held(self, api, reason, subject=SUBJECT):
        with self.assertRaisesRegex(gate.Hold, f"^{reason}$"):
            gate.assess(subject, api)

    def test_owner_needs_app_not_self(self):
        evidence = gate.assess(SUBJECT, API())
        self.assertEqual(evidence.app_review_id, 51)
        self.assertIsNone(evidence.owner_review_id)
        self.assertEqual(evidence.app_check_id, 71)

    def test_other_author_requires_two_named_native_reviews(self):
        api = API(OTHER)
        self.held(api, "needs_owner_approval")
        api.reviews.append(review(OTHER, 97))
        self.held(api, "needs_owner_approval")
        api.reviews.append(review(gate.OWNER, 98))
        self.assertEqual(gate.assess(SUBJECT, api).owner_review_id, 98)
        api.reviews = [review(gate.OWNER, 98)]
        self.held(api, "needs_reviewsensei_approval")

    def test_check_only_and_comments_do_not_approve(self):
        for state in ("PENDING", "COMMENTED"):
            with self.subTest(state=state):
                api = API()
                api.reviews[0]["state"] = state
                self.held(api, "needs_reviewsensei_approval")

    def test_latest_decision_not_first_page_order(self):
        api = API()
        for state in ("DISMISSED", "CHANGES_REQUESTED"):
            with self.subTest(state=state):
                api.reviews = [
                    review(gate.REVIEWER, 2, 3, state),
                    review(gate.REVIEWER, 7, 1),
                ]
                self.held(api, "needs_reviewsensei_approval")
        api.reviews = [
            review(gate.REVIEWER, 1, 2),
            review(gate.REVIEWER, 3, 1, "CHANGES_REQUESTED"),
        ]
        self.assertEqual(gate.assess(SUBJECT, api).app_review_id, 1)
        api.reviews[1]["submitted_at"] = api.reviews[0]["submitted_at"]
        self.held(api, "ambiguous_latest_review")

    def test_owner_dismissal_and_stale_head_block(self):
        api = API(OTHER)
        api.reviews.append(review(gate.OWNER, 31, 2, sha=OLD))
        self.held(api, "needs_owner_approval")
        api.reviews = [
            review(gate.REVIEWER, 2),
            review(gate.OWNER, 3, state="DISMISSED"),
        ]
        self.held(api, "needs_owner_approval")
        api.reviews = [review(gate.REVIEWER, 2, sha=OLD), review(gate.OWNER, 3)]
        self.held(api, "needs_reviewsensei_approval")

    def test_shared_head_holds_across_forks_and_target_branches_in_one_repository(self):
        api = API()
        api.peers.append(
            {
                **api.pr,
                "number": 8,
                "id": 88888,
                "draft": True,
                "base": {**api.pr["base"], "ref": "other"},
                "head": {"repo": {"full_name": "different-fork/repo"}, "sha": HEAD},
            }
        )
        self.held(api, "missing_or_shared_head")
        api.peers.pop()
        self.assertEqual(gate.assess(SUBJECT, api).app_review_id, 51)

    def test_mixed_base_and_changed_open_pr_inventory_hold(self):
        api = API()
        unrelated = dict(api.pr, number=8, id=88, head={"sha": OLD})
        api.peers = [api.pr, dict(unrelated, base={"repo": {"id": 12}})]
        self.held(api, "peer_base_mismatch")
        api.peers = [api.pr]
        api.calls.clear()

        def change_peers(path):
            if "/pulls?" in path and api.calls.count(path) == 2:
                api.peers.append(unrelated)

        api.on_get = change_peers
        self.held(api, "peer_listing_changed")

    def test_malformed_peer_metadata_cannot_authorize(self):
        api = API()
        api.peers = [dict(api.pr, base={"repo": {"id": float(gate.REPOS[REPO])}})]
        self.held(api, "peer_base_mismatch")
        api.peers = [api.pr, dict(api.pr, number=8, id=88, head={"sha": "broken"})]
        self.held(api, "invalid_peer_subject")

    def test_change_to_wrong_app_wrong_sha_or_nonpass_holds(self):
        for attr, value in (
            ("app", {"id": 7}),
            ("conclusion", "neutral"),
            ("conclusion", "skipped"),
            ("status", "in_progress"),
            ("conclusion", "failure"),
            ("name", "Another"),
            ("head_sha", OLD),
        ):
            with self.subTest(attr=attr, value=value):
                api = API()
                api.checks[0][attr] = value
                self.held(api, "app_check_not_successful")
        api = API()
        api.checks.append(dict(api.checks[0], id=72))
        self.held(api, "missing_or_ambiguous_app_check")

    def test_only_genuine_accounts_and_repository_are_eligible(self):
        api = API()
        api.reviews[0]["user"]["id"] = 99
        self.held(api, "reviewer_identity_changed")
        api = API()
        api.pr["user"]["id"] = 99
        self.held(api, "author_identity_changed")
        api = API()
        api.pr["base"]["repo"]["id"] = 99
        self.held(api, "pr_base_mismatch")
        api = API()
        self.held(api, "invalid_expected_head", gate.Subject(REPO, 7, "abcdef"))
        self.assertEqual(api.calls, [])

    def test_pr_changed_or_duplicate_listing_is_held(self):
        api = API()
        api.peers.append(deepcopy(api.pr))
        self.held(api, "ambiguous_page")
        api = API()
        api.pr["draft"] = True
        self.held(api, "pr_is_draft")
        api = API()
        api.pr["state"] = "closed"
        self.held(api, "pr_not_open")

    def test_page_two_obligation_applies(self):
        api = API()
        api.reviews = [review(OTHER, i + 100, state="COMMENTED") for i in range(100)]
        api.reviews.extend(
            [review(gate.REVIEWER, 501), review(gate.REVIEWER, 502, 2, "DISMISSED")]
        )
        self.held(api, "needs_reviewsensei_approval")
        self.assertTrue(any("page=2" in p for p in api.calls))

    def test_api_errors_or_missing_fields_hold(self):
        api = API()

        def interrupt(_):
            raise OSError("should-never-leak")

        api.on_get = interrupt
        self.held(api, "incomplete_github_evidence")
        api = API()
        del api.pr["head"]
        self.held(api, "incomplete_github_evidence")

    def test_change_between_reads_never_returns_old_evidence(self):
        api = API()

        def change_review(path):
            if (
                "/reviews?" in path
                and len([p for p in api.calls if "/reviews?" in p]) == 2
            ):
                api.reviews = [review(gate.REVIEWER, 99, 3)]

        api.on_get = change_review
        self.held(api, "approval_evidence_changed")
        api = API()

        def change_head(path):
            if path.endswith("/pulls/7") and api.calls.count(path) == 3:
                api.pr["head"]["sha"] = OLD

        api.on_get = change_head
        self.held(api, "pr_changed_during_read")

    def test_inconsistent_or_unbounded_pages_hold(self):
        with self.assertRaisesRegex(gate.Hold, "incomplete_page_total"):
            gate.scan(
                lambda _: {"total_count": 2, "items": [{"id": 2}]}, "/x", key="items"
            )
        with self.assertRaisesRegex(gate.Hold, "page_limit"):
            gate.scan(
                lambda p: [
                    {"id": int(parse_qs(urlsplit(p).query)["page"][0]) * 100 + i}
                    for i in range(100)
                ],
                "/x",
            )

    def test_workflow_is_manual_trusted_and_read_only(self):
        path = (
            Path(__file__).resolve().parents[2]
            / ".github/workflows/named-approval-observation.yml"
        )
        workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(set(workflow["on"]), {"workflow_dispatch"})
        self.assertEqual(
            workflow["permissions"],
            {"checks": "read", "contents": "read", "pull-requests": "read"},
        )
        job = workflow["jobs"]["observe"]
        self.assertIn("refs/heads/main", job["if"])
        checkout, run = job["steps"]
        self.assertRegex(checkout["uses"], r"^actions/checkout@[a-f0-9]{40}$")
        self.assertEqual(
            checkout["with"],
            {"ref": "${{ github.sha }}", "persist-credentials": "false"},
        )
        self.assertNotIn("${{", run["run"])
        self.assertEqual(
            run["env"],
            {
                "GH_TOKEN": "${{ github.token }}",
                "TARGET_REPO": "${{ inputs.repository }}",
                "PR": "${{ inputs.pr }}",
                "HEAD_SHA": "${{ inputs.head }}",
            },
        )
        self.assertEqual(
            run["run"],
            'python3 scripts/ci/named_approval_preflight.py -- "$TARGET_REPO" "$PR" "$HEAD_SHA"',
        )


if __name__ == "__main__":
    unittest.main()
