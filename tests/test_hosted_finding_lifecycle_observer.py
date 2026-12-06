"""Exercise the offline entry point against synthetic GitHub objects, never a live PR."""

import copy
import hashlib
import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts/hosted_lifecycle/check.py"
BASE, *HEADS = [digit * 40 for digit in "abcd"]
PR, REPO_ID = 41, 70001
BOT = {"__typename": "Bot", "login": "canary[bot]", "databaseId": 19}
SCOPE = [
    "--repo",
    "sample/canary",
    "--repo-id",
    str(REPO_ID),
    "--repo-node",
    "REPO",
    "--pr",
    str(PR),
    "--app-node",
    "APP",
    "--bot-login",
    BOT["login"],
    "--bot-id",
    str(BOT["databaseId"]),
    "--base",
    BASE,
    "--heads",
    *HEADS,
]


def connection(nodes):
    return {
        "totalCount": len(nodes),
        "pageInfo": {"hasNextPage": False},
        "nodes": nodes,
    }


def patch(path, value):
    def change(docs):
        obj = docs[path[0]]["data"]["repository"]["pullRequest"]
        for key in path[1:-1]:
            obj = obj[key]
        obj[path[-1]] = value

    return change


def review(ix):
    return {
        "id": f"REVIEW{ix}",
        "fullDatabaseId": str(10_000_000_001 + ix),
        "commit": {"oid": HEADS[ix]},
        "author": BOT,
        "state": "COMMENTED",
    }


def thread(ix, line):
    head = HEADS[ix]
    fingerprint = str(ix + 1) * 64
    body = f"A synthetic arithmetic observation.\n<!-- reviewsensei:finding:v2 repo={REPO_ID} pr={PR} head={head} base={BASE} fingerprint={fingerprint} state=new blocking=true -->"
    root = {
        "id": f"ROOT{ix}",
        "originalCommit": {"oid": head},
        "author": BOT,
        "body": body,
        "pullRequestReview": {"id": f"REVIEW{ix}", "commit": {"oid": head}},
    }
    return {
        "id": f"THREAD{ix}",
        "path": "inventory.py",
        "diffSide": "RIGHT",
        "originalLine": line,
        "isResolved": False,
        "resolvedBy": None,
        "comments": {"nodes": [root]},
    }


def capture(ix, sources):
    def tree(stage):
        oid = (
            subprocess.check_output(
                ["git", "hash-object", "--stdin"], input=sources[stage]
            )
            .decode()
            .strip()
        )
        return {
            "entries": [
                {"name": "inventory.py", "type": "blob", "mode": 0o100644, "oid": oid}
            ]
        }

    head = HEADS[ix]
    op = f"v6:{REPO_ID}:{PR}:{head}:check"
    # Independently serialized canonical resource in the deployed check's public format.
    digest = hashlib.sha256(
        (
            f'{{"operation_id":"{op}","resource":{{"external_id":"reviewsensei-review-v1","head_sha":"{head}","name":"ReviewSensei"}}}}'
        ).encode()
    ).hexdigest()
    gate = {
        "__typename": "CheckRun",
        "externalId": "reviewsensei-review-v1",
        "id": "CHECK" + str(ix),
        "name": "ReviewSensei",
        "checkSuite": {"app": {"id": "APP"}},
        "status": "COMPLETED",
        "conclusion": "FAILURE",
        "text": f"<!-- reviewsensei:v6:effect op={op} sha256={digest} -->",
    }
    nodes = [thread(j, 6 if j == 0 else 11) for j in range(min(2, ix + 1))]
    if ix == 2:
        nodes[0].update(
            isResolved=True,
            resolvedBy={"login": BOT["login"], "databaseId": BOT["databaseId"]},
        )
    pr = {
        "id": "PR",
        "number": PR,
        "headRepository": {"id": "REPO"},
        "state": "OPEN",
        "isDraft": False,
        "headRefOid": head,
        "baseRefOid": BASE,
        "baseRef": {"target": {"oid": BASE, "tree": tree("base")}},
        "headRef": {
            "target": {
                "oid": head,
                "tree": tree("ABC"[ix]),
                "parents": {
                    "nodes": [{"oid": BASE if ix == 0 else HEADS[ix - 1]}],
                    "totalCount": 1,
                },
                "statusCheckRollup": {"contexts": connection([gate])},
            }
        },
        "reviewThreads": connection(nodes),
        "reviews": connection([review(j) for j in range(ix + 1)]),
    }
    return {
        "data": {
            "repository": {
                "id": "REPO",
                "nameWithOwner": "sample/canary",
                "pullRequest": pr,
            }
        }
    }


def ledger_pages(*, change_envelope=lambda env: None, c_effect_id=10_000_000_003):
    from review_sensei_github.v6_recovery_ledger import (
        CompletionReceiptRecord,
        UnresolvedResultRecord,
        WriteIntentRecord,
        format_v6_record_marker,
    )

    a, b = (str(i) * 64 for i in (1, 2))
    env = {
        "review_status": "complete",
        "resolved_finding_fingerprints": [a],
        "prior_finding_dispositions": [
            {
                "fingerprint": a,
                "instance": "3" * 64,
                "status": "fixed",
                "thread_id": "THREAD0",
                "prior_head_sha": HEADS[0],
                "head_sha": HEADS[2],
                "evidence_path": "inventory.py",
                "evidence_excerpt": "+    return price * quantity",
                "reason": "Multiplication charges the price once for each unit.",
                "new_finding_id": None,
            }
        ],
        "carried_forward_findings": [
            {
                "fingerprint": b,
                "path": "inventory.py",
                "line": 11,
                "side": "RIGHT",
                "body": "Selling stock incorrectly increases the available supply.",
                "prior_head_sha": HEADS[1],
                "thread_id": "THREAD1",
                "blocking": True,
                "severity": "high",
            }
        ],
    }
    change_envelope(env)
    nodes = []
    for i, head in enumerate(HEADS):
        op, digest = f"v6:{REPO_ID}:{PR}:{head}:review", str(i + 1) * 64
        result = UnresolvedResultRecord(
            f"result-{i}",
            op,
            head,
            digest,
            (env if i == 2 else {"review_status": "complete"},),
            (),
        )
        intent = WriteIntentRecord(
            f"intent-{i}", op, 1, head, "pr_review_publish", digest, digest
        )
        receipt = CompletionReceiptRecord(
            f"receipt-{i}",
            op,
            1,
            (c_effect_id if i == 2 else 10_000_000_001 + i),
            digest,
            "2026-01-01T00:00:00Z",
        )
        for r in (result, intent, receipt):
            nodes.append(
                {
                    "id": "comment-" + r.record_id,
                    "body": format_v6_record_marker(r),
                    "author": BOT,
                }
            )

    def page(subset, more, cursor):
        return {
            "data": {
                "repository": {
                    "id": "REPO",
                    "pullRequest": {
                        "id": "PR",
                        "number": PR,
                        "baseRefOid": BASE,
                        "headRefOid": HEADS[2],
                        "comments": {
                            "nodes": subset,
                            "totalCount": len(nodes),
                            "pageInfo": {"hasNextPage": more, "endCursor": cursor},
                        },
                    },
                }
            }
        }

    pages = [page(nodes[:4], True, "cursor1"), page(nodes[4:], False, "cursor2")]
    return pages


class HostedFindingLifecycleObserverTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = {
            stage: subprocess.check_output(
                [sys.executable, str(TOOL), "fixture", stage]
            )
            for stage in ("base", "A", "B", "C")
        }
        cls.docs = [capture(i, cls.sources) for i in range(3)]

    def run_check(self, change=None, docs=None, ledger=None):
        args = copy.deepcopy(self.docs if docs is None else docs)
        if change:
            change(args)
        with tempfile.TemporaryDirectory() as root:
            paths = [Path(root) / f"{s}.json" for s in "ABC"]
            for path, doc in zip(paths, args, strict=True):
                path.write_text(json.dumps(doc))
            proof = ["--native-only"]
            if ledger is not None:
                stored = Path(root) / "ledger.json"
                stored.write_text(json.dumps(ledger))
                proof = ["--ledger", str(stored)]
            run = subprocess.run(
                [sys.executable, str(TOOL), "check", *SCOPE, *proof, *paths],
                cwd=root,
                text=True,
                capture_output=True,
            )
        self.assertEqual(run.stderr, "")
        return run.returncode, json.loads(run.stdout)

    def test_fixture_arithmetic_from_real_cli_bytes(self):
        outcomes = []
        for stage in "ABC":
            with tempfile.TemporaryDirectory() as root:
                module = Path(root) / "inventory.py"
                module.write_bytes(self.sources[stage])
                scope = runpy.run_path(str(module))
            outcomes.append(
                (
                    scope["total_price"](5, 2),
                    scope["remaining_stock"](5, 3) if stage != "A" else None,
                )
            )
        self.assertEqual(outcomes, [(7, None), (7, 8), (10, 8)])

    def test_matches_only_native_snapshots_not_a_hosted_attestation(self):
        status, report = self.run_check()
        self.assertEqual(status, 0, report)
        self.assertEqual(report["hosted_qualification"], "not_attested")
        self.assertEqual(report["originals"]["A"]["thread"], "THREAD0")
        self.assertEqual(report["originals"]["B"]["review"], "REVIEW1")
        self.assertNotIn("arithmetic observation", json.dumps(report))

    def test_contradictions_are_not_an_incomplete_run(self):
        checks = ("headRef", "target", "statusCheckRollup", "contexts", "nodes", 0)
        for path, value, reason in [
            (
                (2, "reviewThreads", "nodes", 1, "isResolved"),
                True,
                "C: original B resolved while still broken",
            ),
            (
                (1, "reviewThreads", "nodes", 0, "isResolved"),
                True,
                "B: original A resolved while still broken",
            ),
            (
                (2, "reviews", "nodes", 2, "state"),
                "APPROVED",
                "C: native approval on head with planted defect",
            ),
            (
                (2, *checks, "conclusion"),
                "SUCCESS",
                "App check succeeded with an unresolved planted defect",
            ),
        ]:
            with self.subTest(path=path):
                status, report = self.run_check(patch(path, value))
                self.assertEqual(
                    (status, report["result"], report["reason"]),
                    (1, "contradicted", reason),
                )

    def test_stale_ambiguous_partial_untrusted_malformed_are_inconclusive(self):
        threads = ("reviewThreads", "nodes")
        root = (*threads, 0, "comments", "nodes", 0)
        checks = ("headRef", "target", "statusCheckRollup", "contexts", "nodes", 0)
        for path, value in [
            ((2, "headRefOid"), HEADS[1]),
            ((2, "headRepository", "id"), "FORK"),
            ((2, "id"), "OTHER"),
            ((2, "headRef", "target", "parents", "nodes", 0, "oid"), BASE),
            ((2, "headRef", "target", "tree", "entries", 0, "oid"), "a" * 40),
            ((2, "baseRef", "target", "tree", "entries"), []),
            ((2, "reviews", "pageInfo", "hasNextPage"), True),
            ((2, "reviewThreads", "totalCount"), 3),
            ((2, "reviews", "nodes", 1, "state"), "DISMISSED"),
            ((2, *threads, 1, "originalLine"), 6),
            ((2, *threads, 0, "id"), "LOOKALIKE"),
            ((2, *root, "id"), "REPLACED"),
            ((2, *root, "originalCommit", "oid"), HEADS[1]),
            ((2, *root, "author"), {**BOT, "__typename": "User"}),
            ((2, *root, "body"), "optional"),
            ((2, *threads, 0, "resolvedBy"), None),
            ((2, *threads, 0, "resolvedBy"), {"databaseId": 4, "login": "maintainer"}),
            ((2, *checks, "status"), "QUEUED"),
            ((2, *checks, "text"), "stale PR tag"),
            ((2, *checks, "checkSuite", "app", "id"), "OTHER"),
            ((2, "reviews", "nodes"), None),
        ]:
            with self.subTest(path=path):
                status, report = self.run_check(patch(path, value))
                self.assertEqual((status, report["result"]), (2, "inconclusive"))
        status, report = self.run_check(
            docs=[{"errors": [{"message": "private sentinel must not be echoed"}]}] * 3
        )
        self.assertEqual(status, 2)
        self.assertEqual(report["reason"], "GitHub returned GraphQL errors")
        self.assertNotIn("private sentinel", json.dumps(report))

    def test_late_approval_on_an_earlier_broken_head_contradicts_the_canary(self):
        def add_approval(docs, at, target, actor):
            pr = docs[at]["data"]["repository"]["pullRequest"]
            late = {
                **review(at),
                "id": "LATE_APPROVAL",
                "fullDatabaseId": "10000000020",
                "state": "APPROVED",
                "commit": {"oid": target},
                "author": actor,
            }
            pr["reviews"] = connection([*pr["reviews"]["nodes"], late])

        for at, target in [(1, 0), (2, 0), (2, 1)]:
            for ledger in [None, ledger_pages()]:
                with self.subTest(capture=at, approved=target, ledger=bool(ledger)):
                    docs = copy.deepcopy(self.docs)
                    add_approval(docs, at, HEADS[target], BOT)
                    status, report = self.run_check(docs=docs, ledger=ledger)
                    self.assertEqual(
                        (status, report["result"], report["reason"]),
                        (
                            1,
                            "contradicted",
                            f"{'ABC'[at]}: native approval on earlier {'ABC'[target]} head with planted defect",
                        ),
                    )

        human = {"__typename": "User", "login": "maintainer"}
        for target, actor in [
            (HEADS[0], human),
            (BASE, BOT),
            (HEADS[2], BOT),  # C has not been observed at the time of capture B.
            ("e" * 40, BOT),  # Not a fixture head at all.
        ]:
            with self.subTest(target=target, actor=actor):
                docs = copy.deepcopy(self.docs)
                add_approval(docs, 1, target, actor)
                status, report = self.run_check(docs=docs)
                self.assertEqual((status, report["result"]), (2, "inconclusive"))

    def test_current_c_ledger_receipts_and_positive_carried_blocker(self):
        status, report = self.run_check(ledger=ledger_pages())
        self.assertEqual(
            (status, report["result"]), (0, "native_and_ledger_match"), report
        )
        self.assertEqual(report["ledger"]["b_disposition"], "no_disposition_row")
        self.assertEqual(
            [p["native_review"] for p in report["ledger"]["publications"]],
            ["REVIEW0", "REVIEW1", "REVIEW2"],
        )
        self.assertEqual(
            report["ledger"]["publications"][2]["receipt_comment"], "comment-receipt-2"
        )
        self.assertEqual(report["hosted_qualification"], "not_attested")

    def test_native_match_cannot_mask_missing_blocker_or_wrong_c_witness(self):
        for change, reason in [
            (
                lambda env: env["carried_forward_findings"].clear(),
                "expected exactly one C carried B",
            ),
            (
                lambda env: env["carried_forward_findings"][0].update(blocking=False),
                "C lost the original B blocker",
            ),
            (
                lambda env: env["prior_finding_dispositions"][0].update(
                    evidence_excerpt="+    return stock + int(quantity)"
                ),
                "C verified wrong A target or witness",
            ),
            (
                lambda env: env["prior_finding_dispositions"][0].update(
                    thread_id="THREAD1"
                ),
                "C verified wrong A target or witness",
            ),
        ]:
            with self.subTest(reason=reason):
                status, report = self.run_check(
                    ledger=ledger_pages(change_envelope=change)
                )
                self.assertEqual((status, report["reason"]), (2, reason))

    def test_untrusted_truncated_or_cross_pr_ledger_does_not_qualify(self):
        valid = ledger_pages()
        untrusted = copy.deepcopy(valid)
        untrusted[1]["data"]["repository"]["pullRequest"]["comments"]["nodes"][-1][
            "author"
        ] = {"__typename": "User", "login": "maintainer"}
        stale = copy.deepcopy(valid)
        stale[1]["data"]["repository"]["pullRequest"]["headRefOid"] = HEADS[1]
        for bad, reason in [
            (valid[:1], "incomplete or repeated ledger page"),
            (untrusted, "expected exactly one C publication receipt"),
            (stale, "ledger read across different PR or commit"),
        ]:
            status, report = self.run_check(ledger=bad)
            self.assertEqual((status, report["reason"]), (2, reason))

    def test_c_receipt_cannot_borrow_b_review_or_choose_between_two_c_reviews(self):
        status, report = self.run_check(ledger=ledger_pages(c_effect_id=10_000_000_002))
        self.assertEqual(
            (status, report["reason"]),
            (2, "expected exactly one C receipted exact-head native review"),
        )

        def competing(docs):
            pr = docs[2]["data"]["repository"]["pullRequest"]
            alternate = {**review(2), "id": "SECOND_C", "fullDatabaseId": "10000000009"}
            pr["reviews"] = connection([*pr["reviews"]["nodes"], alternate])

        status, report = self.run_check(competing, ledger=ledger_pages())
        self.assertEqual(
            (status, report["reason"]),
            (2, "expected exactly one C target publication review"),
        )
