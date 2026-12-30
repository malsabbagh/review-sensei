"""Qualify #557 across separate real Git heads and native publications in a simulated PR."""

import json
import runpy
import signal
import unittest
from dataclasses import replace

from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    UnresolvedResultRecord,
    extract_v6_record_markers,
    format_v6_record_comment,
)

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment
from tests.qualification.qualify_v6_installed_convergence import (
    A_FIX,
    BUGS,
    FILE,
    POLICY,
    A,
    B,
    InstalledPRCase,
    finding,
    fix,
)
from tests.qualification.v6_qualification_transport import run_installed

PRICE = BUGS.split("\n\ndef remaining_stock")[0] + "\n"
EDITED = BUGS.replace("return price + quantity", A_FIX.strip()).replace(
    "return stock + quantity", "return stock + int(quantity)"
)
PRICE_FIXED = fix(A, A_FIX, "Multiplication charges the price once for each unit.")


class InstalledFindingLifecycle(InstalledPRCase):
    def publish_originals(self):
        self.first = self.commit(PRICE, "Introduce the price calculation")
        first, _ = self.run_head(
            "publish A", self.first, {"findings": [finding(A, 4)]}, run_id=5101
        )
        self.assert_verdict(first, self.first, eligible=False)
        (a,) = first["pr"]["review_threads"]
        self.second = self.commit(BUGS, "Introduce a separate stock calculation")
        stock = finding(B, 8)
        second, env = self.run_head(
            "publish B", self.second, {"findings": [stock]}, run_id=5102
        )
        self.assert_verdict(second, self.second, eligible=False)
        self.assertEqual([f["body"] for f in env["findings"]], [B])
        a2, b = second["pr"]["review_threads"]
        self.assertEqual(a["id"], a2["id"])
        self.originals = (a["id"], b["id"])
        self.assertNotEqual(*self.originals)
        self.review_ids = {}
        for head, node in zip((self.first, self.second), (a2, b), strict=True):
            (root,) = node["comments"]["nodes"]
            native = root["pullRequestReview"]["databaseId"]
            self.assertEqual(root["originalCommit"]["oid"], head)
            receipts = [
                r
                for r in self.records(second["pr"])
                if isinstance(r, CompletionReceiptRecord)
                and r.github_effect_id == native
            ]
            self.assertEqual(len(receipts), 1)
            self.review_ids[head] = native
        self.assertNotEqual(*self.review_ids.values())
        self.a = finding_lifecycle_for_comment(
            ReviewComment(**finding(A, 4))
        ).fingerprint
        self.b = finding_lifecycle_for_comment(ReviewComment(**stock)).fingerprint
        return second

    @staticmethod
    def records(pr):
        return [r for c in pr["comments"] for r in extract_v6_record_markers(c["body"])]

    def edited_head(self):
        head = self.commit(EDITED, "Fix A but edit B's still-incorrect anchor")
        inventory = runpy.run_path(str(self.repo / FILE))
        self.assertEqual(inventory["total_price"](5, 2), 10)
        self.assertEqual(inventory["remaining_stock"](5, 3), 8)  # Should be 2.
        return head

    def assert_c_dispositions(self, head, env):
        rows = {r["fingerprint"]: r for r in env["prior_finding_dispositions"]}
        ap, bp = self.originals
        self.assertEqual(
            [
                (
                    rows[f]["status"],
                    rows[f]["thread_id"],
                    rows[f]["prior_head_sha"],
                    rows[f]["head_sha"],
                    rows[f]["evidence_excerpt"],
                )
                for f in (self.a, self.b)
            ],
            [
                ("fixed", ap, self.first, head, "+" + A_FIX),
                ("uncertain", bp, self.second, head, ""),
            ],
        )
        self.assertEqual(env["resolved_finding_fingerprints"], [self.a])
        self.assertEqual(
            [f["fingerprint"] for f in env["carried_forward_findings"]], [self.b]
        )

    def assert_c_threads(self, out):
        a, b = self.originals
        self.assertEqual(
            {n["id"]: n["isResolved"] for n in out["pr"]["review_threads"]},
            {a: True, b: False},
        )

    def test_explicit_fix_only_on_third_push_and_inert_replay(self):
        self.publish_originals()
        head = self.edited_head()
        scenario = {"assessments": [PRICE_FIXED]}
        output, env = self.run_head("fix only A", head, scenario, run_id=5103)
        (verification,) = [e for e in output["events"] if e["kind"] == "infer_verify"]
        self.assertCountEqual(verification["candidates"], [self.a, self.b])
        self.assertEqual(verification["assessed"], [self.a])
        self.assert_c_dispositions(head, env)
        (resolution,) = [e for e in output["events"] if e["kind"] == "resolve_thread"]
        self.assertEqual(resolution["thread_id"], self.originals[0])
        self.assert_c_threads(output)
        self.assert_verdict(output, head, eligible=False)
        replay, _ = self.run_head("replay C", head, scenario, run_id=5104)
        self.assert_replay(output, replay)

    @unittest.skipUnless(
        hasattr(signal, "SIGKILL"), "requires POSIX process interruption"
    )
    def test_recover_partial_fix_after_accepted_c_review_or_resolution(self):
        self.publish_originals()
        head = self.edited_head()
        ledger = self.state / "host.json"
        before_c = ledger.read_bytes()
        for boundary in ("REQUEST_CHANGES", "resolve_thread"):
            with self.subTest(boundary=boundary):
                ledger.write_bytes(before_c)
                killed = run_installed(
                    launcher=self.launcher,
                    repo=self.repo,
                    state_dir=self.state,
                    head=head,
                    base=self.base,
                    run_id=5103,
                    workflow_sha=self.workflow_sha,
                    candidate_archives=self.candidate_archives,
                    scenario={"assessments": [PRICE_FIXED]},
                    fault={"kill_after": boundary},
                )
                self.assertEqual(killed["rc"], 128 + signal.SIGKILL)
                self.assertIsNone(killed["outcome"])
                self.assertEqual(killed["coordinator"]["state"], "ACTIVE")
                events = killed["events"]
                actual_calls = [e for e in events if e["kind"].startswith("infer_")]
                (verification,) = [
                    e for e in actual_calls if e["kind"] == "infer_verify"
                ]
                self.assertCountEqual(verification["candidates"], [self.a, self.b])
                self.assertEqual(verification["assessed"], [self.a])
                (c_review,) = [
                    r for r in killed["pr"]["reviews"] if r["commit_id"] == head
                ]
                if boundary == "REQUEST_CHANGES":
                    self.assertEqual(killed["interrupted"]["id"], c_review["id"])
                    self.assertFalse(
                        any(t["isResolved"] for t in killed["pr"]["review_threads"])
                    )
                else:
                    self.assertEqual(
                        killed["interrupted"]["thread_id"], self.originals[0]
                    )
                    self.assert_c_threads(killed)

                # A new process gets only the synthetic remote state; no model answers.
                resumed, env = self.run_head(
                    "recover C: " + boundary, head, {}, run_id=5104
                )
                self.assertNotEqual(killed["pid"], resumed["pid"])
                self.assertEqual(
                    resumed["coordinator"]["generation"],
                    killed["coordinator"]["generation"] + 1,
                )
                self.assert_c_dispositions(head, env)
                self.assert_c_threads(resumed)
                self.assert_verdict(resumed, head, eligible=False)
                self.assertEqual(resumed["outcome"]["model_calls_started"], 0)
                self.assertEqual(
                    resumed["outcome"]["operation_model_calls_total"], len(actual_calls)
                )
                self.assertFalse(
                    any(e["kind"].startswith("infer_") for e in resumed["events"])
                )
                self.assertEqual(resumed["pr"]["reviews"], killed["pr"]["reviews"])
                self.assertEqual(
                    resumed["pr"]["review_comments"], killed["pr"]["review_comments"]
                )
                effects = events + resumed["events"]
                self.assertEqual(
                    [e["thread_id"] for e in effects if e["kind"] == "resolve_thread"],
                    [self.originals[0]],
                )
                self.assertEqual(
                    [e["id"] for e in effects if e["kind"] == "review"],
                    [c_review["id"]],
                )
                checks = [
                    c for c in resumed["pr"]["check_runs"] if c["head_sha"] == head
                ]
                self.assertEqual(
                    [c["id"] for c in checks], [resumed["outcome"]["check_run_id"]]
                )
                replay, _ = self.run_head("replay recovered C", head, {}, run_id=5105)
                self.assert_replay(resumed, replay)
                self.assertEqual(
                    replay["outcome"]["operation_model_calls_total"], len(actual_calls)
                )
                if boundary == "REQUEST_CHANGES":
                    # Emulate the pre-witness result, without changing native findings,
                    # its payload digest, receipts or owner. Old charges are unknowable.
                    saved = json.loads(ledger.read_text())
                    ((comment, result),) = [
                        (c, r)
                        for c in saved["pr"]["comments"]
                        for r in extract_v6_record_markers(c["body"])
                        if isinstance(r, UnresolvedResultRecord)
                        and r.pr_head_sha == head
                    ]
                    comment["body"] = format_v6_record_comment(
                        replace(
                            result,
                            required_evidence_digests=tuple(
                                t
                                for t in result.required_evidence_digests
                                if not t.startswith("v6:post_batch_provider_calls:")
                            ),
                        )
                    )
                    ledger.write_text(json.dumps(saved))
                    legacy, _ = self.run_head("replay legacy C", head, {}, run_id=5106)
                    self.assertEqual(
                        legacy["outcome"]["operation_model_calls_total"], "unknown"
                    )
                    self.assertEqual(legacy["outcome"]["model_calls_started"], 0)
                    self.assertFalse(legacy["events"])
                    self.assert_c_threads(legacy)
                    self.assertEqual(legacy["pr"]["reviews"], replay["pr"]["reviews"])
                    self.assertEqual(
                        legacy["pr"]["check_runs"], replay["pr"]["check_runs"]
                    )

    def test_stale_provider_verdict_cannot_clear(self):
        self.publish_originals()
        head = self.edited_head()
        output, env = self.run_head(
            "stale A on C",
            head,
            {"response_head": self.first, "assessments": [PRICE_FIXED]},
            run_id=5103,
        )
        (verification,) = [e for e in output["events"] if e["kind"] == "infer_verify"]
        self.assertEqual(
            (verification["head"], verification["response_head"]), (head, self.first)
        )
        self.assertCountEqual(verification["candidates"], [self.a, self.b])
        self.assertEqual(env["resolved_finding_fingerprints"], [])
        self.assertCountEqual(
            [f["fingerprint"] for f in env["carried_forward_findings"]],
            [self.a, self.b],
        )
        self.assertFalse(any(n["isResolved"] for n in output["pr"]["review_threads"]))
        self.assert_verdict(output, head, eligible=False)

    def test_moved_candidate_must_consider_both_original_publications(self):
        self.publish_originals()
        renamed = BUGS.replace(
            "total_price(price, quantity)", "order_cost(price, count)"
        ).replace(
            "    return price + quantity",
            '    """Charge for the order in whole units."""\n    return price + count',
        )
        head = self.commit(renamed, "Rename price calculation without fixing it")
        moved = ReviewComment(
            FILE,
            5,
            "The renamed order cost still adds the item count.",
            blocking=True,
            severity="high",
            symbol="order_cost",
        )
        new_id = finding_instance_fingerprint(moved)
        # Replay the identical PR state in independent counterfactuals. Only the
        # decider's judgment about the second, separately published root differs.
        ledger = self.state / "host.json"
        snapshot = ledger.read_text()
        for competing in (False, True):
            with self.subTest(competing=competing):
                ledger.write_text(snapshot)
                matches = {self.a: "return price + count"}
                if competing:
                    matches[self.b] = "return price + count"
                output, env = self.run_head(
                    "ambiguous move" if competing else "unique move",
                    head,
                    {"findings": [moved.to_dict()], "equivalence": {new_id: matches}},
                    run_id=5103,
                )
                compared = [e for e in output["events"] if e.get("prior_targets")]
                self.assertCountEqual(
                    [thread for e in compared for thread in e["prior_targets"]],
                    self.originals,
                )
                rows = {r["thread_id"]: r for r in env["prior_finding_dispositions"]}
                self.assertEqual(set(rows), set(self.originals))
                a, b = (rows[t] for t in self.originals)
                self.assertIsNone(b["new_finding_id"])
                if competing:
                    self.assertIsNone(a["new_finding_id"])
                    self.assertEqual([c["path"] for c in env["comments"]], [FILE])
                    self.assertEqual(len(output["pr"]["review_threads"]), 3)
                else:
                    self.assertEqual(
                        (a["status"], a["new_finding_id"]), ("still_present", new_id)
                    )
                    self.assertEqual(env["comments"], [])
                    self.assertEqual(
                        [t["id"] for t in output["pr"]["review_threads"]],
                        list(self.originals),
                    )
                self.assertFalse(
                    any(n["isResolved"] for n in output["pr"]["review_threads"])
                )
                self.assert_verdict(output, head, eligible=False)

    def test_unpublished_or_untrusted_prev_result_is_not_review_input(self):
        self.publish_originals()
        head = self.edited_head()
        ledger = self.state / "host.json"
        snapshot = ledger.read_text()
        for provenance in ("unpublished", "untrusted_receipt"):
            with self.subTest(provenance=provenance):
                state = json.loads(snapshot)
                pr = state["pr"]
                native = self.review_ids[self.second]
                (receipt,) = [
                    c
                    for c in pr["comments"]
                    if any(
                        isinstance(r, CompletionReceiptRecord)
                        and r.github_effect_id == native
                        for r in extract_v6_record_markers(c["body"])
                    )
                ]
                if provenance == "unpublished":
                    # Restore the visible state before B's native publication:
                    # analysis exists, but no native review, thread or completion receipt.
                    pr["comments"].remove(receipt)
                    pr["reviews"] = [r for r in pr["reviews"] if r["id"] != native]
                    pr["review_comments"] = [
                        c
                        for c in pr["review_comments"]
                        if c["pull_request_review_id"] != native
                    ]
                    pr["review_threads"] = [
                        t for t in pr["review_threads"] if t["id"] != self.originals[1]
                    ]
                else:
                    # Preserve the byte-exact receipt body and native review but
                    # make the apparent receipt a user's comment, not the App's.
                    receipt["user"] = {
                        "type": "User",
                        "id": 99555,
                        "login": "fixture-user",
                    }
                    receipt.pop("performed_via_github_app", None)
                ledger.write_text(json.dumps(state))
                out, env = self.run_head(provenance, head, {}, run_id=5103)
                (verification,) = [
                    e for e in out["events"] if e["kind"] == "infer_verify"
                ]
                self.assertEqual(verification["candidates"], [self.a])
                self.assertEqual(
                    [r["fingerprint"] for r in env["prior_finding_dispositions"]],
                    [self.a],
                )
                self.assert_verdict(out, head, eligible=False)
                self.assertFalse(
                    any(t["isResolved"] for t in out["pr"]["review_threads"])
                )

    def test_accepted_proof_is_not_a_live_head_write_fence(self):
        self.publish_originals()
        head = self.edited_head()
        advanced = self.commit(
            EDITED + "\n# Subsequent push.\n", "Advance during native thread read"
        )
        output = run_installed(
            launcher=self.launcher,
            repo=self.repo,
            state_dir=self.state,
            head=head,
            base=self.base,
            run_id=5103,
            workflow_sha=self.workflow_sha,
            candidate_archives=self.candidate_archives,
            scenario={"assessments": [PRICE_FIXED]},
            fault={"advance_after_thread_scan": advanced},
        )
        self.assertEqual(
            [
                (e["old_head"], e["new_head"])
                for e in output["events"]
                if e["kind"] == "head_advanced_after_thread_scan"
            ],
            [(head, advanced)],
        )
        self.assertIn(
            "thread_resolution_write_fence_unverified",
            output["outcome"]["post_delivery_diagnostics"],
        )
        (saved,) = [
            r
            for r in self.records(output["pr"])
            if isinstance(r, UnresolvedResultRecord) and r.pr_head_sha == head
        ]
        (fixed,) = [
            r
            for r in saved.findings_payload[0]["prior_finding_dispositions"]
            if r["status"] == "fixed"
        ]
        self.assertEqual(
            (fixed["thread_id"], fixed["head_sha"], fixed["evidence_excerpt"]),
            (self.originals[0], head, "+" + A_FIX),
        )
        self.assertEqual(output["pr"]["head_sha"], advanced)
        self.assertFalse(any(e["kind"] == "resolve_thread" for e in output["events"]))
        self.assertFalse(any(n["isResolved"] for n in output["pr"]["review_threads"]))
        self.assertNotIn("approval_review_id", output["outcome"])
        self.assertEqual(
            [r for r in output["pr"]["reviews"] if r["state"] == "APPROVED"], []
        )


class InstalledHumanFinding(InstalledPRCase):
    policy = POLICY + "review:\n  quality: high-signal\n"

    def test_only_a_human_can_clear_a_human_required_finding(self):
        self.first = self.commit(BUGS, "Introduce stock calculation")
        initial, env = self.run_head(
            "human-required B",
            self.first,
            {"findings": [finding(B, 8)]},
            run_id=5101,
        )
        self.assertEqual(initial["outcome"]["published_review_verdict"], 2)
        self.assertEqual(initial["outcome"]["check_conclusion"], "action_required")
        (original,) = env["findings"]
        self.assertTrue(original["needs_human"])
        (thread,) = initial["pr"]["review_threads"]
        stock_fix = "    return stock - quantity"
        head = self.commit(
            BUGS.replace("    return stock + quantity", stock_fix),
            "Fix stock calculation without human clearance",
        )
        self.assertEqual(
            runpy.run_path(str(self.repo / FILE))["remaining_stock"](5, 3), 2
        )
        out, env = self.run_head(
            "model cannot clear B",
            head,
            {"assessments": [fix(B, stock_fix, "Subtracting the sale reduces stock.")]},
            run_id=5102,
        )
        self.assertEqual(out["outcome"]["published_review_verdict"], 2)
        self.assertFalse(
            any(e["kind"] in {"infer_verify", "resolve_thread"} for e in out["events"])
        )
        self.assertEqual(env["resolved_finding_fingerprints"], [])
        (carried,) = env["carried_forward_findings"]
        self.assertTrue(carried["needs_human"])
        self.assertEqual(
            [(n["id"], n["isResolved"]) for n in out["pr"]["review_threads"]],
            [(thread["id"], False)],
        )
        self.assertEqual(out["outcome"]["check_conclusion"], "action_required")
        self.assertIn(
            "human_adjudication_open", out["outcome"]["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", out["outcome"])
        self.assertFalse(any(r["state"] == "APPROVED" for r in out["pr"]["reviews"]))
