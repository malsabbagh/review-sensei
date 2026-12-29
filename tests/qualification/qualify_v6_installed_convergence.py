"""Replay issue 146 through the released wheels on a clean, local consumer PR.

Run with the installed wheel environment's Python from the checkout root:
python -m tests.qualification.qualify_v6_installed_convergence
"""

import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
    verify_app_authored_record,
)

from tests.qualification.v6_qualification_transport import (
    _SOURCE_ROOT,
    _git,
    run_installed,
)
from tests.support.v6_fixture_identity import (
    APP_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
)

WORKFLOW_SHA = "e959963efeeb1893235e4169455d24a5e1c86af6"
# Distinct local model names exercise the released association pass on mixed
# heads (a verified fix alongside a genuinely new finding).
POLICY = """schema: 1
inference:
  backend: local-ollama
  model: fixture-review
decision:
  enabled: true
  provider: ollama
  model: fixture-decisions
  max_calls: 8
github:
  writes: true
  reviews: auto-approve
advanced:
  review_work:
    mode: unified
"""
FILE = "inventory.py"
BASE = '''"""Price and stock adjustments, in integer units."""
'''
BUGS = (
    BASE
    + """
def total_price(price, quantity):
    return price + quantity


def remaining_stock(stock, quantity):
    return stock + quantity
"""
)
A_FIX = "    return price * quantity"
B_FIX = "    return max(0, stock - quantity)"
D_FIX = "    return min(limit, quantity)"
A = "total_price adds price and quantity. Two items priced at five cost seven instead of ten."
B = "remaining_stock adds a sale to stock. Selling three of five items reports eight left."
D = "limited_order uses max and can exceed the order limit. A request for seven with a limit of three returns seven."
C = "Consider documenting limited_order's argument units."


def finding(body, line, *, blocking=True):
    return {
        "path": FILE,
        "symbol": {
            A: "total_price",
            B: "remaining_stock",
            D: "limited_order",
            C: "limited_order",
        }[body],
        "line": line,
        "body": body,
        "defect_kind": "calculation" if blocking else "documentation",
        "severity": "high" if blocking else "low",
        "blocking": blocking,
    }


def fix(body, line, rationale):
    return {
        "body": body,
        "evidence_path": FILE,
        "evidence_excerpt": "+" + line,
        "rationale": rationale,
    }


class InstalledPRCase(unittest.TestCase):
    policy = POLICY
    workflow_sha = WORKFLOW_SHA
    candidate_archives = None
    expect_check_ledger = False
    expect_packed_changed_head = False
    expect_provider_usage = False

    def setUp(self):
        if self.expect_packed_changed_head and self.candidate_archives is not None:
            # Decide the fixture contract from the pinned source before any run.
            self.expect_provider_usage = bool(
                _git(
                    _SOURCE_ROOT,
                    "ls-tree",
                    self.workflow_sha,
                    "--",
                    "packages/python/review-sensei-github/src/review_sensei_github/v6_provider_usage.py",
                )
            )
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = root / "consumer"
        self.repo.mkdir()
        self.state = root / "remote"
        self.state.mkdir()
        self.launcher = Path(sys.executable).parent / "review-sensei-github"
        self.assertTrue(self.launcher.is_file(), "install the released hosted wheel")
        self.git("init", "-q", "-b", "main")
        (self.repo / ".reviewsensei.yml").write_text(self.policy, encoding="utf-8")
        self.base = self.commit(BASE, "Base")
        self.git("checkout", "-q", "-b", "feature")
        self.evidence = []
        self.addCleanup(lambda: print(json.dumps(self.evidence, indent=2)))

    def git(self, *args):
        env = {
            "PATH": os.defpath,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_DATE": "2026-01-01T12:00:00Z",
            "GIT_COMMITTER_DATE": "2026-01-01T12:00:00Z",
        }
        return subprocess.check_output(
            [
                shutil.which("git"),
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                f"core.hooksPath={os.devnull}",
                *args,
            ],
            cwd=self.repo,
            env=env,
            text=True,
            stderr=subprocess.PIPE,
        ).strip()

    def commit(self, source, name):
        (self.repo / FILE).write_text(source, encoding="utf-8")
        self.git("add", FILE, ".reviewsensei.yml")
        self.git("commit", "-qm", name)
        return self.git("rev-parse", "HEAD")

    def run_head(self, label, head, scenario, *, run_id, expect_hold=False):
        self.assertEqual(self.git("status", "--porcelain"), "")
        output = run_installed(
            launcher=self.launcher,
            repo=self.repo,
            state_dir=self.state,
            head=head,
            base=self.base,
            run_id=run_id,
            workflow_sha=self.workflow_sha,
            candidate_archives=self.candidate_archives,
            event_action="opened" if head == self.first else "synchronize",
            scenario=scenario,
        )
        out = output["outcome"]
        counts = Counter(e["kind"] for e in output["events"])
        effects = [e for e in output["events"] if e["kind"] != "issue_comment"]
        self.evidence.append(
            {
                "step": label,
                "workflow_sha": self.workflow_sha,
                "artifacts": output["artifacts"],
                "head": head,
                "base": self.base,
                "run_id": run_id,
                "pid": output["pid"],
                "counts": dict(counts),
                "effects": effects,
                "reported_calls": out.get("model_calls_started"),
                "coordinator": dict(Counter(output["coordinator_calls"])),
            }
        )
        if expect_hold:
            self.assertEqual(output["rc"], 1, (out, counts))
            self.assertEqual(out["status"], "hold", (out, counts))
            self.assertEqual(
                out.get("diagnostic"), "v6_published_verdict_unverified", (out, counts)
            )
            self.assertNotIn("published_review_verdict", out)
        else:
            self.assertEqual(output["rc"], 0, (out, counts))
            self.assertEqual(out["status"], "completed", (out, counts))
        self.assertNotIn("other", counts)
        pr = output["pr"]
        (check,) = (c for c in pr["check_runs"] if c["id"] == out["check_run_id"])
        self.assertEqual(
            (check["name"], check["head_sha"], check["status"], check["conclusion"]),
            ("ReviewSensei", head, "completed", out["check_conclusion"]),
        )
        self.evidence[-1].update(
            check_id=check["id"], check_external_id=check["external_id"]
        )
        self.assert_check_identity(output, check, head)
        records = [
            marker
            for comment in pr["comments"]
            for marker in extract_v6_record_markers(comment["body"])
        ]
        (review,) = (
            r
            for r in records
            if isinstance(r, UnresolvedResultRecord) and r.pr_head_sha == head
        )
        (intent,) = (
            r
            for r in records
            if isinstance(r, WriteIntentRecord)
            and r.effect_kind == "pr_review_publish"
            and r.operation_id == review.operation_id
        )
        (receipt,) = (
            r
            for r in records
            if isinstance(r, CompletionReceiptRecord)
            and r.operation_id == review.operation_id
            and r.payload_sha256 == intent.payload_sha256
        )
        self.assertEqual(intent.payload_sha256, review.payload_sha256)
        (native,) = (r for r in pr["reviews"] if r["id"] == receipt.github_effect_id)
        expected_state = (
            "CHANGES_REQUESTED"
            if out["check_conclusion"] == "failure"
            and "reviews: auto-approve" in self.policy
            else "COMMENTED"
        )
        self.assertEqual((native["state"], native["commit_id"]), (expected_state, head))
        env = review.findings_payload[0]
        self.evidence[-1].update(
            operation=review.operation_id,
            receipt=receipt.record_id,
            result=review.payload_sha256,
            effect_id=receipt.github_effect_id,
            records=dict(
                Counter(
                    type(r).__name__
                    for r in records
                    if r.operation_id == review.operation_id
                )
            ),
            dispositions=[
                dict(row) for row in env.get("prior_finding_dispositions", [])
            ],
        )
        self.assertEqual(self.git("status", "--porcelain"), "")
        return output, review.findings_payload[0]

    def assert_check_identity(self, output, check, head):
        op = f"v6:{REPO_ID}:{PR_NUMBER}:{head}:check"
        records = [
            (r, comment)
            for comment in output["pr"]["comments"]
            for r in extract_v6_record_markers(comment["body"])
            if r.operation_id == op
        ]
        if not self.expect_check_ledger:
            self.assertEqual(records, [], "wrong first-publication contract selected")
            return
        self.assertEqual(len(records), 2, "expected a single check intent and receipt")
        (intent, reservation), (receipt, confirmation) = records
        self.assertIsInstance(intent, WriteIntentRecord)
        self.assertIsInstance(receipt, CompletionReceiptRecord)
        for comment in (reservation, confirmation):
            self.assertTrue(verify_app_authored_record(comment, expected_app_id=APP_ID))
        self.assertEqual(intent.pr_head_sha, head)
        self.assertEqual(intent.target_location, f"/repos/{OWNER}/{REPO}/check-runs")
        self.assertEqual(intent.effect_kind, "check_run")
        self.assertEqual(receipt.writer_epoch, intent.writer_epoch)
        self.assertEqual(receipt.payload_sha256, intent.payload_sha256)
        self.assertEqual(receipt.github_effect_id, check["id"])
        self.assertEqual(check["app"]["id"], APP_ID)
        self.assertEqual(check["external_id"], "reviewsensei-review-v1")
        tag = f"<!-- reviewsensei:v6:effect op={op} sha256={intent.payload_sha256} -->"
        self.assertIn(tag, check["output"]["text"].splitlines())
        ids = [
            (e["kind"], e["id"])
            for e in output["events"]
            if e["kind"] in ("issue_comment", "check")
        ]
        if ("check", check["id"]) in ids:
            self.assertLess(
                ids.index(("issue_comment", reservation["id"])),
                ids.index(("check", check["id"])),
            )
            self.assertLess(
                ids.index(("check", check["id"])),
                ids.index(("issue_comment", confirmation["id"])),
            )
        self.evidence[-1]["check_proof"] = {
            "intent_comment": reservation["id"],
            "receipt_comment": confirmation["id"],
            "native_id": receipt.github_effect_id,
        }

    def assert_verdict(self, output, head, *, eligible):
        outcome = output["outcome"]
        desired = "success" if eligible else "failure"
        self.assertEqual(outcome["check_conclusion"], desired, outcome)
        (check,) = (e for e in output["events"] if e["kind"] == "check")
        self.assertEqual(check["conclusion"], desired)
        self.assertEqual(check["id"], outcome["check_run_id"])
        approvals = [
            r
            for r in output["pr"]["reviews"]
            if r["state"] == "APPROVED" and r["commit_id"] == head
        ]
        self.assertEqual(len(approvals), int(eligible), outcome)
        for approval in approvals:
            self.assertTrue(
                verify_app_authored_record(approval, expected_app_id=APP_ID)
            )
        self.assertEqual(
            outcome.get("approval_review_id"), approvals[0]["id"] if eligible else None
        )

    def assert_replay(self, before, after):
        with self.subTest(replay=self.evidence[-1]["step"]):
            self.assertNotEqual(before["pid"], after["pid"])
            for key in ("comments", "reviews", "review_threads", "review_comments"):
                self.assertTrue(before["pr"][key] == after["pr"][key], key)
            self.assertEqual(after["outcome"]["model_calls_started"], 0)
            self.assertEqual([e for e in after["events"] if e["kind"] != "check"], [])
            self.assertEqual(
                [c["id"] for c in before["pr"]["check_runs"]],
                [c["id"] for c in after["pr"]["check_runs"]],
                "an unchanged PR replay created a second native check",
            )
            self.assertEqual(
                after["events"], [], "unchanged replay made a native write"
            )
            self.assertEqual(before["pr"]["check_runs"], after["pr"]["check_runs"])
            self.assertEqual(
                before["outcome"]["check_run_id"], after["outcome"]["check_run_id"]
            )


def _fixture_fp(body, line):
    from review_sensei.context import finding_lifecycle_for_comment
    from review_sensei.models import ReviewComment

    return finding_lifecycle_for_comment(
        ReviewComment(**finding(body, line))
    ).fingerprint


class InstalledConvergence(InstalledPRCase):
    def assert_fresh_effects(
        self,
        result,
        previous,
        *,
        head,
        prior_head,
        run_id,
        dispositions,
        decisions,
        verifications,
        inlines,
        resolves,
        approves=0,
    ):
        step = self.evidence[-1]
        expected = Counter(
            issue_comment=7 + 2 * approves + 2 * self.expect_check_ledger,
            infer_review=1,
            infer_decision=decisions,
            infer_verify=verifications,
            inline_comment=inlines,
            resolve_thread=resolves,
            review=1 + approves,
            check=1,
        )
        counts = Counter(step["counts"])
        if self.expect_packed_changed_head:
            from tests.qualification.v6_changed_head_oracle import assert_packed_head

            marker = assert_packed_head(
                self,
                result,
                initial_comments=previous["pr"]["comments"] if previous else [],
                head=head,
                previous_head=prior_head,
                run_id=run_id,
                dispositions=[
                    (_fixture_fp(body, line), thread, source, status)
                    for body, line, thread, source, status in dispositions
                ],
                approval=bool(approves),
            )
            if marker is not None:
                expected["issue_comment"] += 2 * int(self.expect_provider_usage)
                counts = Counter(
                    e["kind"]
                    for e in result["events"]
                    if (e["kind"], e.get("id")) != ("issue_comment", marker)
                )
        self.assertEqual(counts, expected, step["step"])
        self.assertEqual(step["reported_calls"], 1 + decisions + verifications)
        self.assertEqual(step["coordinator"]["/github/v6/lease/acquire"], 1)
        for record in (
            "BatchDispatchRecord",
            "BatchOutputRecord",
            "BatchPlanRecord",
            "UnresolvedResultRecord",
        ):
            self.assertEqual(step["records"][record], 1)

    def test_installed_convergence(self):
        self.first = self.commit(BUGS, "Add price and stock calculations")
        inventory = runpy.run_path(str(self.repo / FILE))
        self.assertEqual(
            (inventory["total_price"](5, 2), inventory["remaining_stock"](5, 3)), (7, 8)
        )
        first_scenario = {"findings": [finding(A, 4), finding(B, 8)]}
        initial, env = self.run_head("A/B", self.first, first_scenario, run_id=5002)
        self.assertEqual({f["body"] for f in env["findings"]}, {A, B})
        self.assert_verdict(initial, self.first, eligible=False)
        self.assert_fresh_effects(
            initial,
            None,
            head=self.first,
            prior_head=None,
            run_id=5002,
            dispositions=[],
            decisions=1,
            verifications=0,
            inlines=2,
            resolves=0,
        )
        first_threads = {
            t["originalLine"]: t["id"] for t in initial["pr"]["review_threads"]
        }
        self.assertEqual(set(first_threads), {4, 8})
        dupe, _ = self.run_head(
            "A/B duplicate", self.first, first_scenario, run_id=5003
        )
        self.assert_replay(initial, dupe)

        a_fixed = BUGS.replace("    return price + quantity", A_FIX).replace(
            "    return stock + quantity", "    return stock + int(quantity)"
        )
        second = self.commit(
            a_fixed, "Correct price and convert quantity to an integer"
        )
        inventory = runpy.run_path(str(self.repo / FILE))
        self.assertEqual(
            (inventory["total_price"](5, 2), inventory["remaining_stock"](5, 3)),
            (10, 8),
        )
        verify_a = fix(
            A, A_FIX, "Multiplication charges price once for each unit in quantity."
        )
        corrected, env = self.run_head(
            "A fixed, B omitted", second, {"assessments": [verify_a]}, run_id=5004
        )
        rows = {r["thread_id"]: r for r in env["prior_finding_dispositions"]}
        a, b = (rows[first_threads[i]] for i in (4, 8))
        self.assertEqual(
            (a["head_sha"], a["status"], a["evidence_excerpt"]),
            (second, "fixed", "+" + A_FIX),
            (
                [e for e in corrected["events"] if "infer" in e["kind"]],
                corrected["outcome"],
            ),
        )
        self.assertEqual((b["head_sha"], b["status"]), (second, "uncertain"))
        self.assertEqual(
            {r["fingerprint"] for r in env["carried_forward_findings"]},
            {b["fingerprint"]},
        )
        self.assertEqual(
            {
                e["thread_id"]
                for e in corrected["events"]
                if e["kind"] == "resolve_thread"
            },
            {first_threads[4]},
        )
        self.assertEqual(
            {t["id"]: t["isResolved"] for t in corrected["pr"]["review_threads"]},
            {first_threads[4]: True, first_threads[8]: False},
        )
        self.assert_verdict(corrected, second, eligible=False)
        self.assert_fresh_effects(
            corrected,
            dupe,
            head=second,
            prior_head=self.first,
            run_id=5004,
            dispositions=[
                (A, 4, first_threads[4], self.first, "fixed"),
                (B, 8, first_threads[8], self.first, "uncertain"),
            ],
            decisions=0,
            verifications=1,
            inlines=0,
            resolves=1,
        )
        repeated, _ = self.run_head(
            "A fix replay", second, {"assessments": [verify_a]}, run_id=5005
        )
        self.assert_replay(corrected, repeated)

        changed = (
            a_fixed.replace("    return stock + int(quantity)", B_FIX)
            + """

def limited_order(limit, quantity):
    return max(limit, quantity)
"""
        )
        third = self.commit(changed, "Correct stock and introduce a per-order cap")
        inventory = runpy.run_path(str(self.repo / FILE))
        self.assertEqual(
            (inventory["remaining_stock"](5, 3), inventory["limited_order"](3, 7)),
            (2, 7),
        )
        verify_b = fix(
            B, B_FIX, "Subtracting quantity removes sold stock before clamping at zero."
        )
        regression, env = self.run_head(
            "B fixed, D introduced",
            third,
            {"findings": [finding(D, 12)], "assessments": [verify_b]},
            run_id=5006,
        )
        self.assertEqual([f["body"] for f in env["findings"]], [D])
        self.assertEqual(
            [(r["thread_id"], r["status"]) for r in env["prior_finding_dispositions"]],
            [(first_threads[8], "fixed")],
        )
        self.assertEqual(env.get("carried_forward_findings", []), [])
        self.assert_verdict(regression, third, eligible=False)
        self.assert_fresh_effects(
            regression,
            repeated,
            head=third,
            prior_head=second,
            run_id=5006,
            dispositions=[(B, 8, first_threads[8], self.first, "fixed")],
            decisions=2,
            verifications=1,
            inlines=1,
            resolves=1,
        )
        (d_thread,) = (
            e["thread_id"]
            for e in regression["events"]
            if e["kind"] == "inline_comment"
        )

        last = self.commit(
            changed.replace("    return max(limit, quantity)", D_FIX),
            "Enforce the order cap",
        )
        self.assertEqual(
            runpy.run_path(str(self.repo / FILE))["limited_order"](3, 7), 3
        )
        verify_d = fix(
            D, D_FIX, "Taking the minimum caps limited_order at the supplied limit."
        )
        last_scenario = {
            "assessments": [verify_d],
            "findings": [finding(C, 12, blocking=False)],
        }
        clean, env = self.run_head(
            "D fixed, optional C", last, last_scenario, run_id=5007
        )
        self.assertEqual([f["body"] for f in env["findings"]], [C])
        (d_row,) = env["prior_finding_dispositions"]
        self.assertEqual(
            (
                d_row["thread_id"],
                d_row["status"],
                d_row["prior_head_sha"],
                d_row["head_sha"],
                d_row["evidence_excerpt"],
            ),
            (d_thread, "fixed", third, last, "+" + D_FIX),
        )
        self.assertEqual(env.get("carried_forward_findings", []), [])
        self.assert_verdict(clean, last, eligible=True)
        self.assert_fresh_effects(
            clean,
            regression,
            head=last,
            prior_head=third,
            run_id=5007,
            dispositions=[(D, 12, d_thread, third, "fixed")],
            decisions=2,
            verifications=1,
            inlines=1,
            resolves=1,
            approves=1,
        )
        replay, _ = self.run_head("approval replay", last, last_scenario, run_id=5008)
        self.assert_replay(clean, replay)


if __name__ == "__main__":
    unittest.main()
