"""Keep the selected native approval and publication order current during bounded reads."""

import hashlib
import io
import json
import os
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
from itertools import product
from unittest.mock import patch

from review_sensei_github import consumer_approval as policy
from review_sensei_github.v6_recovery_ledger import CompletionReceiptRecord, effect_tag

from .consumer_approval_fixture import (
    RID,
    SLOT,
    TIME,
    USER,
    ConsumerApprovalFixture,
    terminal,
)
from .test_approval_retry import (
    APP,
    BASE,
    BOT,
    HEAD,
    REPO,
    TAG,
)


class ConsumerReviewSnapshotTest(ConsumerApprovalFixture):
    def test_inspector_cannot_offer_a_retry_started_during_the_final_census(self):
        self.provider_failure()
        pages = []

        def start_retry(path, **kwargs):
            response = self.read(path, **kwargs)
            if path.startswith(self.review):
                pages.append(path)
                if len(pages) == 2:
                    self.current.update(
                        run_attempt=2, status="in_progress", conclusion=None
                    )
            return response

        with (
            patch.object(policy, "api", start_retry),
            self.assertRaises(policy.Ineligible),
        ):
            self.probe(inspect=True)
        self.assertEqual(len(pages), 4)
        self.assertEqual(self.original["run_attempt"], 1)

    def test_another_run_can_appear_during_the_final_review_page(self):
        self.provider_failure()
        original = self.runs
        for verify, boundary in (
            (False, 2),
            (True, 2),
            (False, 3),
            (True, 3),
            (False, 4),
            (True, 4),
        ):
            self.runs = original
            pages = []

            def insert_competitor(path, **kwargs):
                response = self.read(path, **kwargs)
                if path.startswith(self.review):
                    pages.append(path)
                    if len(pages) == boundary:
                        competitor = dict(
                            self.original, id=98, status="in_progress", conclusion=None
                        )
                        self.runs = {
                            "total_count": original["total_count"] + 1,
                            "workflow_runs": [*original["workflow_runs"], competitor],
                        }
                return response

            with (
                self.subTest(verify=verify, boundary=boundary),
                patch.object(policy, "api", insert_competitor),
                self.assertRaisesRegex(
                    policy.Ineligible, "No unique original|PR history changed"
                ),
            ):
                self.probe(verify=verify, inspect=not verify)
            self.assertEqual(len(pages), boundary)

    def test_check_must_still_pass_after_the_final_review_page(self):
        self.provider_failure()
        check = self.checks["check_runs"][0]
        for verify in (False, True):
            for change in (
                {"conclusion": "failure"},
                {"conclusion": "action_required"},
                {"id": 999},
            ):
                pages = []

                def change_during_review(path, **kwargs):
                    response = self.read(path, **kwargs)
                    if path.startswith(self.review):
                        pages.append(path)
                        if len(pages) == 2:
                            check.update(change)
                    return response

                with (
                    self.subTest(change=change, verify=verify),
                    patch.dict(check, {}),
                    patch.object(policy, "api", change_during_review),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(pages), 2)

    def test_rescan_may_start_after_failure_during_original_job_cleanup(self):
        self.provider_failure()
        # Review failed at 00:00. The rescan started at 00:01 and published
        # approval at 00:04. Its receipt was bound at 00:04:30, after the
        # original job finished in each case.
        for end in ("00:02:00", "00:04:00", "00:04:15"):
            with self.subTest(cleanup=end):
                self.job["completed_at"] = f"2026-12-15T{end}Z"
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
        for obj, changes in (
            (self.job, {"status": "in_progress"}),
            (self.job, {"completed_at": "2026-12-14T23:59:59Z"}),
            (self.job["steps"][-1], {"conclusion": "failure"}),
            (self.job["steps"][6], {"completed_at": self.rescan["created_at"]}),
            (self.job["steps"][6], {"completed_at": self.approval["submitted_at"]}),
            (self.job["steps"][6], {"status": "in_progress"}),
        ):
            for verify in (False, True):
                with patch.dict(obj, changes), self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)

    def test_run_discovery_deadline_spans_both_listings_attempt_and_jobs(self):
        self.provider_failure()
        now, timeouts = [0.0], []

        def delayed(path, **kwargs):
            if f"runs?head_sha={BASE}" in path or path.startswith("actions/runs/41/"):
                timeouts.append(kwargs.get("timeout"))
                now[0] += 2.0
            return self.read(path, **kwargs)

        with (
            patch.object(policy, "DISCOVERY_SECONDS", 7),
            patch.object(policy, "time") as clock,
            patch.object(policy, "api", delayed),
            self.assertRaises(policy.Ineligible),
        ):
            clock.monotonic.side_effect = lambda: now[0]
            self.probe(verify=True)
        self.assertEqual(timeouts, [7, 5, 3, 1])
        self.assertEqual([c.args[1]["run_id"] for c in self.log.call_args_list], [21])

    def test_final_workflow_search_cannot_hide_a_superseding_verdict(self):
        self.provider_failure()
        # Keep the original approval, check and run unchanged. A newer
        # verdict can land on a different page during the skipped-job read.
        others = [
            dict(self.approval_effect, id=1000 + i, commit_id=TAG) for i in range(98)
        ]
        for verify in (False, True):
            for state in ("APPROVED", "CHANGES_REQUESTED"):
                skipped_reads = []
                self.other_publications = others.copy()

                def supersede(path, **kwargs):
                    result = self.read(path, **kwargs)
                    if path == "actions/runs/20/attempts/1/jobs?per_page=100":
                        skipped_reads.append(path)
                        if len(skipped_reads) == 3:
                            self.other_publications.append(
                                dict(
                                    self.approval,
                                    id=3000,
                                    state=state,
                                    submitted_at="2026-12-15T00:04:30Z",
                                )
                            )
                    return result

                with (
                    self.subTest(verify=verify, state=state),
                    patch.object(policy, "api", supersede),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(skipped_reads), 3)
                self.assertEqual(self.approval["state"], "APPROVED")
                self.assertEqual(self.checks["check_runs"][0]["conclusion"], "success")

    def test_new_approval_during_the_final_listing_cannot_reuse_an_old_receipt(self):
        self.provider_failure()
        for verify, boundary in product((False, True), (4, 5, 6)):
            for count in (0, 98):
                listings = []
                self.other_publications = [
                    dict(self.approval_effect, id=1000 + i, commit_id=TAG)
                    for i in range(count)
                ]

                def approve_during_listing(path, **kwargs):
                    response = self.read(path, **kwargs)
                    if "runs?event=pull_request" in path:
                        listings.append(path)
                        if len(listings) == boundary:
                            self.other_publications.append(
                                dict(
                                    self.approval,
                                    id=3000,
                                    submitted_at="2026-12-15T00:04:40Z",
                                )
                            )
                    return response

                with (
                    self.subTest(verify=verify, count=count, boundary=boundary),
                    patch.object(policy, "api", approve_during_listing),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(listings), boundary)
                self.assertEqual(self.approval["state"], "APPROVED")
                self.assertEqual(self.checks["check_runs"][0]["id"], 71)

    def test_new_verdict_during_final_live_reads_invalidates_the_selected_receipt(self):
        self.provider_failure()
        for verify, boundary in product((False, True), (5, 6)):
            paths = ["pulls/7", f"commits/{HEAD}/check-runs?"]
            if not verify and boundary == 5:
                paths.append("actions/runs/21")
            for at in paths:
                for state in ("APPROVED", "COMMENTED"):
                    self.other_publications = []
                    listings = []

                    def supersede(path, **kwargs):
                        response = self.read(path, **kwargs)
                        if "runs?event=pull_request" in path:
                            listings.append(path)
                        if len(listings) == boundary and (
                            path == at or (at.endswith("?") and path.startswith(at))
                        ):
                            self.other_publications.append(
                                dict(
                                    self.approval,
                                    id=3001,
                                    state=state,
                                    body=effect_tag("new", "b" * 64),
                                    submitted_at="2026-12-15T00:04:50Z",
                                )
                            )
                        return response

                    with (
                        self.subTest(
                            verify=verify, at=at, boundary=boundary, state=state
                        ),
                        patch.object(policy, "api", supersede),
                        self.assertRaisesRegex(
                            policy.Ineligible, "Review history changed"
                        ),
                    ):
                        self.probe(verify=verify, inspect=not verify)
                    self.assertEqual(len(self.other_publications), 1)
                    self.assertEqual(self.approval["state"], "APPROVED")
                    self.assertEqual(
                        self.checks["check_runs"][0]["conclusion"], "success"
                    )

    def test_closing_review_reads_cannot_hide_new_publications_or_changed_targets(self):
        self.provider_failure()
        for verify, review_id, event in product(
            (False, True), (82, 83), ("check", "publication", "pr", "workflow")
        ):
            reads = []
            review_path = f"pulls/7/reviews/{review_id}"

            def change(path, **kwargs):
                response = self.read(path, **kwargs)
                if path == review_path:
                    reads.append(path)
                    if len(reads) > 1:
                        return response
                    if event == "check":
                        self.checks["check_runs"][0]["conclusion"] = "failure"
                    elif event == "workflow":
                        competitor = dict(
                            self.original, id=99, status="in_progress", conclusion=None
                        )
                        self.runs.update(
                            total_count=self.runs["total_count"] + 1,
                            workflow_runs=[*self.runs["workflow_runs"], competitor],
                        )
                    elif event == "publication":
                        self.other_publications.append(
                            dict(
                                self.approval_effect,
                                id=88,
                                submitted_at="2026-12-15T00:05:00Z",
                                body=effect_tag("later", "c" * 64),
                            )
                        )
                    else:
                        self.live["state"] = "closed"
                return response

            with (
                self.subTest(verify=verify, review_id=review_id, event=event),
                patch.dict(self.checks["check_runs"][0], {}),
                patch.dict(self.live, {}),
                patch.dict(self.runs, {}),
                patch.object(self, "other_publications", []),
                patch.object(policy, "api", change),
            ):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)
                # The selected approval (83) gets a direct read and a first
                # pass before the live checks. A new publication can leave
                # all of them green, reaching the second pass, the post-check
                # approval re-read, and the end probe.
                expected = 1
                if review_id == 83:
                    expected = 4 if event == "publication" else 2
                self.assertEqual(reads, [review_path] * expected)
                self.assertEqual(self.approval["state"], "APPROVED")

    def test_closing_live_checks_detect_changes_during_the_preceding_page(self):
        self.provider_failure()
        competitor = dict(self.original, id=99, status="in_progress", conclusion=None)
        for verify in (False, True):
            for record, change in (
                (self.live, {"state": "closed"}),
                (self.checks["check_runs"][0], {"conclusion": "failure"}),
                (
                    self.runs,
                    {
                        "total_count": self.runs["total_count"] + 1,
                        "workflow_runs": [*self.runs["workflow_runs"], competitor],
                    },
                ),
            ):
                pages = []

                def change_during_tail(path, **kwargs):
                    response = self.read(path, **kwargs)
                    if path.startswith(self.review):
                        pages.append(path)
                        if len(pages) == 5:
                            record.update(change)
                    return response

                with (
                    self.subTest(verify=verify, field=next(iter(change))),
                    patch.dict(record, {}),
                    patch.object(policy, "api", change_during_tail),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(pages), 5)

    def test_tail_identity_includes_the_author_and_publication_marker(self):
        self.provider_failure()
        marked = effect_tag("later", "b" * 64)
        for verify in (False, True):
            for initial in ({"body": "Discussion"}, {"user": USER, "body": marked}):
                comment = dict(
                    self.approval_effect,
                    id=94,
                    submitted_at="2026-12-15T00:04:30Z",
                    **initial,
                )
                self.other_publications = [comment]
                pages = []

                def edit(path, **kwargs):
                    if path.startswith(self.review):
                        pages.append(path)
                        if len(pages) == 5:
                            comment.update(user=self.approval["user"], body=marked)
                    return self.read(path, **kwargs)

                with (
                    self.subTest(verify=verify, edit="user" in initial),
                    patch.object(policy, "api", edit),
                    self.assertRaisesRegex(policy.Ineligible, "Review history changed"),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(pages), 5)

    def test_deferred_same_second_requires_the_approving_commands_exact_receipt(self):
        self.provider_failure()
        self.log_bytes = terminal(
            dict(
                self.history,
                generation=1,
                lease_epoch=1,
                slot_key=SLOT,
                check_run_id=71,
                consumer_retry_binding=policy.attestation(RID, 7, HEAD, BASE, 21),
            )
        )
        self.approval_effect.update(
            submitted_at=self.approval["submitted_at"],
            body=effect_tag("rescan", "a" * 64),
        )
        receipt = self.rescan_outcome
        del receipt["consumer_rescan_intent"]
        scope = dict(policy.attestation(RID, 7, HEAD, BASE, 41), event="issue_comment")
        receipt["consumer_command_scope"] = scope
        for verify in (False, True):
            self.save_rescan()
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "conditional"
            )
            # Accounting for a signed publication is not selection of
            # a provider-failure rescan. Setup alone cannot order writes.
            job = self.rescan_jobs["jobs"][1]
            with (
                patch.dict(self.rescan, created_at=TIME),
                patch.dict(job, started_at=TIME),
                patch.dict(job["steps"][6], started_at=TIME),
            ):
                self.assertEqual(
                    self.probe(verify=verify), "approved" if verify else "conditional"
                )
            for obj, change in (
                (scope, {"pr": 8}),
                (scope, {"head": TAG}),
                (scope, {"run_id": 45}),
                (receipt, {"generation": 1}),
                (receipt, {"lease_epoch": 1}),
                (receipt, {"github_effect_id": 91}),
                (receipt, {"approval_review_id": 92}),
                (receipt, {"check_run_id": 72}),
                (receipt, {"slot_key": "other"}),
                (receipt, {"lease_released": False}),
                (receipt, {"receipt_record_id": ""}),
                (receipt, {"consumer_command_scope": None}),
                (self.rescan, {"conclusion": "failure"}),
            ):
                with (
                    self.subTest(verify=verify, change=change),
                    patch.dict(obj, change),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.save_rescan()
                    self.probe(verify=verify, inspect=not verify)
            self.save_rescan()
            with (
                patch.object(
                    self, "other_publications", [dict(self.approval_effect, id=97)]
                ),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=verify, inspect=not verify)

    def test_deferred_verdict_cannot_order_coincident_marked_publications(self):
        comment = dict(self.approval, id=92, state="COMMENTED", body="Discussion")
        self.other_publications = [comment]
        for verify in (False, True):
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "conditional"
            )
            with (
                self.subTest(verify=verify),
                patch.dict(comment, body=effect_tag("later", "a" * 64)),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=verify, inspect=not verify)

    def test_later_app_publication_is_distinct_from_an_ordinary_comment(self):
        self.provider_failure()
        when = "2026-12-15T00:06:00Z"
        receipt = CompletionReceiptRecord("receipt:3", "later", 3, 92, "a" * 64, when)
        later = dict(
            self.approval_effect, id=receipt.github_effect_id, submitted_at=when
        )
        marker = effect_tag(receipt.operation_id, receipt.payload_sha256)
        # A successful, non-approving publication can reuse the same check.
        result = dict(
            self.rescan_outcome,
            generation=3,
            lease_epoch=3,
            github_effect_id=receipt.github_effect_id,
            receipt_record_id=receipt.record_id,
        )
        del result["approval_review_id"], result["consumer_rescan_intent"]
        self.assertTrue(policy.settled_publication(result))
        self.assertEqual(result["check_run_id"], self.checks["check_runs"][0]["id"])
        for verify in (False, True):
            for changes in (
                {"body": "Ordinary conversation"},
                {"body": marker, "commit_id": TAG},
                {"body": marker, "user": USER},
            ):
                self.other_publications = [dict(later, **changes)]
                self.assertEqual(
                    self.probe(verify=verify), "approved" if verify else "conditional"
                )
            for submitted in (when, self.approval["submitted_at"]):
                self.other_publications = [
                    dict(
                        later,
                        body="A later review\n\n" + marker,
                        submitted_at=submitted,
                    )
                ]
                with (
                    self.subTest(verify=verify, submitted=submitted),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)

    def test_first_page_dismissal_during_the_last_page_read_blocks_both_paths(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=1000 + i, commit_id=TAG) for i in range(99)
        ]
        for verify, boundary in product((False, True), (4, 5, 6, 7)):
            tail_reads = []

            def dismiss_during_tail(path, **kwargs):
                response = self.read(path, **kwargs)
                if path == self.review + "&page=2":
                    tail_reads.append(path)
                    if len(tail_reads) == boundary:
                        self.approval["state"] = "DISMISSED"
                return response

            with (
                self.subTest(verify=verify, boundary=boundary),
                patch.dict(self.approval, {}),
                patch.object(policy, "api", dismiss_during_tail),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=verify, inspect=not verify)
            self.assertEqual(len(tail_reads), 7)
            self.assertEqual(
                self.reads[-1][0], f"pulls/7/reviews/{self.approval['id']}"
            )

    def test_final_history_read_cannot_hide_lost_approval(self):
        self.provider_failure()
        for verify in (False, True):
            for obj, change, during, expected_reads in (
                (self.approval, {"state": "DISMISSED"}, 2, 2),
                (self.checks["check_runs"][0], {"conclusion": "failure"}, 2, 2),
                (self.live, {"state": "closed"}, 2, 2),
                (self.approval, {"state": "DISMISSED"}, 3, 3),
                (self.checks["check_runs"][0], {"conclusion": "failure"}, 3, 3),
                (self.live, {"state": "closed"}, 3, 3),
            ):
                calls = []

                def live_read(path, *, repository=REPO, timeout=30):
                    result = self.read(path, repository=repository, timeout=timeout)
                    if path == "actions/runs/20/attempts/1/jobs?per_page=100":
                        calls.append(path)
                        if len(calls) == during:
                            obj.update(change)
                    return result

                with (
                    self.subTest(verify=verify, change=change, during=during),
                    patch.dict(obj, {}),
                    patch.object(policy, "api", live_read),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(calls), expected_reads)

    def test_selected_approval_on_an_earlier_page_can_change_during_witness_read(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=1200 + i, commit_id=TAG) for i in range(100)
        ]
        for verify in (False, True):
            order = []

            def dismiss_selected(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path in ("pulls/7/reviews/82", "pulls/7/reviews/83"):
                    order.append(row["id"])
                    if order == [82, 83, 82]:
                        self.approval["state"] = "DISMISSED"
                return row

            with (
                patch.dict(self.approval, {}),
                patch.object(policy, "api", dismiss_selected),
            ):
                with self.assertRaisesRegex(
                    policy.Ineligible, "App publication changed"
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(order, [82, 83, 82, 83])

    def test_live_state_must_still_match_after_the_last_review_page(self):
        self.provider_failure()
        competitor = dict(self.original, id=99, status="in_progress", conclusion=None)
        for verify, pages in product((False, True), (1, 2)):
            self.other_publications = [
                dict(self.approval, id=1200 + i, commit_id=TAG)
                for i in range((pages - 1) * 100)
            ]
            self.reads.clear()
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "conditional"
            )
            tail = self.review + f"&page={pages}"
            expected = sum(path == tail for path, _ in self.reads)
            self.assertGreater(expected, 0)
            for record, changes in (
                (self.live, {"state": "closed"}),
                (self.checks["check_runs"][0], {"conclusion": "failure"}),
                (
                    self.runs,
                    {
                        "total_count": self.runs["total_count"] + 1,
                        "workflow_runs": [*self.runs["workflow_runs"], competitor],
                    },
                ),
                (self.rescans, {"total_count": 0, "workflow_runs": []}),
            ):
                observed = []

                def change_on_last_page(path, **kwargs):
                    row = deepcopy(self.read(path, **kwargs))
                    if path == tail:
                        observed.append(path)
                        if len(observed) == expected:
                            record.update(changes)
                    return row

                with (
                    self.subTest(verify=verify, pages=pages, field=next(iter(changes))),
                    patch.dict(record, {}),
                    patch.object(policy, "api", change_on_last_page),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)
                self.assertEqual(len(observed), expected)

    def test_last_page_changes_during_closing_inventory_with_a_green_check(self):
        self.provider_failure()
        for verify, count in product((False, True), (0, 98)):
            self.other_publications = [
                dict(self.approval, id=1200 + i, commit_id=TAG) for i in range(count)
            ]
            self.reads.clear()
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "conditional"
            )
            paths = [path for path, _ in self.reads]
            for change, part in product(
                ("approval", "marker", "new"),
                (
                    "event=issue_comment",
                    "event=pull_request",
                    "pulls/7",
                    "/check-runs?",
                ),
            ):
                matching = [
                    i
                    for i, path in enumerate(paths)
                    if (path == part if part == "pulls/7" else part in path)
                ]
                # Target confirm_inventory() before the reverse review-ID pass;
                # a final confirm_inventory() runs after it.
                last = matching[-2]
                if part == "/check-runs?":
                    self.assertEqual(paths[last - 1], "pulls/7")
                observed = []

                def mutate(path, **kwargs):
                    row = deepcopy(self.read(path, **kwargs))
                    observed.append(path)
                    if len(observed) - 1 == last:
                        self.assertEqual(path, paths[last])
                        if change == "approval":
                            self.approval["state"] = "DISMISSED"
                        elif change == "marker":
                            self.approval_effect["body"] = effect_tag("other", "c" * 64)
                        else:
                            self.other_publications.append(
                                dict(
                                    self.approval_effect,
                                    id=2400,
                                    submitted_at="2026-12-15T00:04:50Z",
                                    body=effect_tag("new", "b" * 64),
                                )
                            )
                    return row

                with (
                    self.subTest(verify=verify, count=count, change=change, part=part),
                    patch.dict(self.approval, {}),
                    patch.dict(self.approval_effect, {}),
                    patch.object(
                        self, "other_publications", self.other_publications.copy()
                    ),
                    patch.object(policy, "api", mutate),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)
                self.assertGreater(len(observed), last + 1)
                self.assertEqual(self.checks["check_runs"][0]["conclusion"], "success")

    def test_unmarked_app_comment_that_gains_a_marker_during_final_check_blocks_recovery(
        self,
    ):
        self.provider_failure()
        for verify, padding in product((False, True), (0, 100)):
            comment = dict(
                self.approval_effect,
                id=2400,
                submitted_at="2026-12-15T00:04:50Z",
                body="Ordinary discussion",
            )
            self.other_publications = [
                comment,
                *(
                    dict(self.approval, id=1200 + i, commit_id=TAG)
                    for i in range(padding)
                ),
            ]
            self.reads.clear()
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "conditional"
            )
            # Target confirm_inventory()'s /check-runs? read, which precedes
            # the reverse review-ID pass and the final unique check listing.
            last = sum("/check-runs?" in path for path, _ in self.reads) - 1
            checks = []

            def edit(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if "/check-runs?" in path:
                    checks.append(path)
                    if len(checks) == last:
                        comment["body"] = effect_tag("later", "c" * 64)
                return row

            with (
                self.subTest(verify=verify, padding=padding),
                patch.object(policy, "api", edit),
                self.assertRaisesRegex(policy.Ineligible, "App publication changed"),
            ):
                self.probe(verify=verify)
            self.assertEqual(len(checks), last)
            self.assertEqual(self.checks["check_runs"][0]["conclusion"], "success")

    def test_changed_live_check_or_competitor_during_identity_sweep_stops_retry(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=2400 + i, body="Normal discussion")
            for i in range(4)
        ]
        competitor = dict(self.original, id=99, status="in_progress", conclusion=None)
        for verify, case in product((False, True), ("check", "competitor")):
            changed = []

            def mutate(path, **kwargs):
                result = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/2402" and not changed:
                    changed.append(case)
                    if case == "check":
                        self.checks["check_runs"][0]["conclusion"] = "failure"
                    else:
                        self.runs["workflow_runs"].append(competitor)
                        self.runs["total_count"] += 1
                return result

            with (
                self.subTest(verify=verify, case=case),
                patch.dict(self.checks["check_runs"][0], {}),
                patch.object(
                    self,
                    "runs",
                    dict(self.runs, workflow_runs=self.runs["workflow_runs"].copy()),
                ),
                patch.object(policy, "api", mutate),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=verify)
            self.assertEqual(changed, [case])

    def test_red_check_during_reverse_review_pass_blocks_recovery(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=2400 + i, body="Normal discussion")
            for i in range(4)
        ]
        for verify in (False, True):
            seen = []
            check = self.checks["check_runs"][0]

            def turn_red(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/2402":
                    seen.append(check["conclusion"])
                    if len(seen) == 2:
                        check["conclusion"] = "failure"
                return row

            with (
                self.subTest(verify=verify),
                patch.dict(check, {}),
                patch.object(policy, "api", turn_red),
            ):
                with self.assertRaisesRegex(policy.Ineligible, "App check"):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(seen, ["success", "success"])
                self.assertEqual(check["conclusion"], "failure")
                self.assertEqual(self.approval["state"], "APPROVED")

    def test_competing_run_and_retry_actor_change_during_reverse_pass_block_recovery(
        self,
    ):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=2400 + i, body="Normal discussion")
            for i in range(4)
        ]
        competitor = dict(self.original, id=99, status="in_progress", conclusion=None)
        for verify in (False, True):
            seen = []

            def add_competitor(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/2402":
                    seen.append(path)
                    if len(seen) == 2:
                        self.runs.update(
                            total_count=self.runs["total_count"] + 1,
                            workflow_runs=[*self.runs["workflow_runs"], competitor],
                        )
                return row

            with (
                self.subTest(case="competitor", verify=verify),
                patch.dict(
                    self.runs,
                    total_count=self.runs["total_count"],
                    workflow_runs=list(self.runs["workflow_runs"]),
                ),
                patch.object(policy, "api", add_competitor),
                self.assertRaisesRegex(
                    policy.Ineligible, "Original PR history changed"
                ),
            ):
                self.probe(verify=verify, inspect=not verify)
            self.assertEqual(len(seen), 2)
        seen = []

        def swap_actor(path, **kwargs):
            row = deepcopy(self.read(path, **kwargs))
            if path == "pulls/7/reviews/2402":
                seen.append(path)
                if len(seen) == 2:
                    self.current["triggering_actor"] = dict(BOT)
            return row

        with (
            self.subTest(case="retry_actor", verify=True),
            patch.dict(self.current, triggering_actor=dict(USER)),
            patch.object(policy, "api", swap_actor),
            self.assertRaisesRegex(policy.Ineligible, "Current retry identity changed"),
        ):
            self.probe(verify=True)
        self.assertEqual(len(seen), 2)

    def test_second_check_during_reverse_review_pass_blocks_recovery(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=2400 + i, body="Normal discussion")
            for i in range(4)
        ]
        for verify in (False, True):
            seen = []
            original_runs = list(self.checks["check_runs"])

            def add_second_check(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/2402":
                    seen.append(len(self.checks["check_runs"]))
                    if len(seen) == 2:
                        self.checks["check_runs"] = [
                            *original_runs,
                            dict(original_runs[0], id=72),
                        ]
                        self.checks["total_count"] = 2
                return row

            with (
                self.subTest(verify=verify),
                patch.dict(self.checks, total_count=1, check_runs=list(original_runs)),
                patch.object(policy, "api", add_second_check),
            ):
                with self.assertRaisesRegex(
                    policy.Ineligible, "Missing or ambiguous App check"
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(seen, [1, 1])
                self.assertEqual(len(self.checks["check_runs"]), 2)
                self.assertEqual(self.approval["state"], "APPROVED")

    def test_approval_dismissed_during_final_check_lookup_blocks_recovery(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=2400 + i, body="Normal discussion")
            for i in range(4)
        ]
        for verify in (False, True):
            seen = []
            dismissed = []

            def dismiss_during_final_check(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/2402":
                    seen.append(path)
                elif len(seen) == 2 and path.startswith(
                    f"commits/{HEAD}/check-runs?app_id="
                ):
                    dismissed.append(self.approval["state"])
                    self.approval["state"] = "DISMISSED"
                return row

            with (
                self.subTest(verify=verify),
                patch.dict(self.approval, {}),
                patch.object(policy, "api", dismiss_during_final_check),
            ):
                with self.assertRaisesRegex(
                    policy.Ineligible, "App publication changed"
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(dismissed, ["APPROVED"])
                self.assertEqual(self.approval["state"], "DISMISSED")
                self.assertEqual(self.checks["total_count"], 1)
                self.assertEqual(len(self.checks["check_runs"]), 1)

    def test_final_check_lookup_cannot_substitute_a_different_success(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=2400 + i, body="Normal discussion")
            for i in range(4)
        ]
        for verify in (False, True):
            seen = []
            lookups = []

            def substitute(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/2402":
                    seen.append(path)
                elif len(seen) == 2 and path.startswith(
                    f"commits/{HEAD}/check-runs?app_id="
                ):
                    lookups.append(row["check_runs"][0]["id"])
                    row["check_runs"][0]["id"] = 72
                return row

            with (
                self.subTest(verify=verify),
                patch.object(policy, "api", substitute),
            ):
                with self.assertRaisesRegex(policy.Ineligible, "App check changed"):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(lookups, [71])

    def test_a_marker_added_during_a_later_review_lookup_invalidates_the_snapshot(self):
        self.provider_failure()
        for verify, padding in product((False, True), (0, 100)):
            earlier = dict(
                self.approval_effect,
                id=2400,
                submitted_at="2026-12-15T00:04:50Z",
                body="Ordinary discussion",
            )
            self.other_publications = [
                earlier,
                *(
                    dict(self.approval, id=1200 + i, commit_id=TAG)
                    for i in range(padding)
                ),
                dict(earlier, id=2401),
            ]
            observed = []

            def edit(path, **kwargs):
                result = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/2400":
                    observed.append(2400)
                if path == "pulls/7/reviews/2401" and 2400 in observed:
                    observed.append(2401)
                    earlier["body"] = effect_tag("later", "c" * 64)
                return result

            with (
                self.subTest(verify=verify, padding=padding),
                patch.object(policy, "api", edit),
                self.assertRaisesRegex(policy.Ineligible, "App publication changed"),
            ):
                self.probe(verify=verify)
            self.assertEqual(observed[:2], [2400, 2401])
            self.assertEqual(self.checks["check_runs"][0]["conclusion"], "success")

    def test_earlier_page_dismissal_during_closing_live_reads(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval, id=1200 + i, commit_id=TAG) for i in range(100)
        ]
        for verify in (False, True):
            # Locate the last of each real read without hard-coding page counts.
            paths = []

            def snapshot(path, **kwargs):
                paths.append(path)
                return deepcopy(self.read(path, **kwargs))

            with patch.object(policy, "api", snapshot):
                self.assertEqual(
                    self.probe(verify=verify), "approved" if verify else "conditional"
                )
            for target, part in product(
                (self.approval, self.approval_effect),
                (
                    "event=issue_comment",
                    "event=pull_request",
                    "pulls/7",
                    "/check-runs?",
                ),
            ):

                def matches(path):
                    return path == part if part == "pulls/7" else part in path

                matching = [i for i, path in enumerate(paths) if matches(path)]
                # Target confirm_inventory() before the reverse review-ID pass;
                # a final confirm_inventory() runs after it.
                last = matching[-2]
                if part == "/check-runs?":
                    self.assertEqual(paths[last - 1], "pulls/7")
                seen = []

                def dismiss(path, **kwargs):
                    row = deepcopy(self.read(path, **kwargs))
                    seen.append(path)
                    if len(seen) - 1 == last:
                        self.assertEqual(path, paths[last])
                        target["state"] = "DISMISSED"
                    return row

                with (
                    self.subTest(verify=verify, target=target["id"], part=part),
                    patch.dict(target, {}),
                    patch.object(policy, "api", dismiss),
                    self.assertRaisesRegex(
                        policy.Ineligible, "App publication changed"
                    ),
                ):
                    self.probe(verify=verify)
                self.assertGreater(len(seen), last + 1)

    def test_deferred_approval_dismissed_after_lookup_off_the_last_page(self):
        # Deferred verdicts need no separate command witnesses here.
        self.other_publications = [
            dict(self.approval, id=1200 + i, commit_id=TAG) for i in range(100)
        ]
        for verify in (False, True):
            lookups = []

            def dismiss_after_lookup(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == f"pulls/7/reviews/{self.approval['id']}":
                    lookups.append(row["state"])
                    self.approval["state"] = "DISMISSED"
                return row

            with (
                self.subTest(verify=verify),
                patch.dict(self.approval, {}),
                patch.object(policy, "api", dismiss_after_lookup),
                self.assertRaisesRegex(policy.Ineligible, "App publication changed"),
            ):
                self.probe(verify=verify, inspect=not verify)
            self.assertEqual(lookups, ["APPROVED", "DISMISSED"])

    def test_rescan_needs_its_publication_marker_from_the_first_read(self):
        self.provider_failure()
        for verify, body in product(
            (False, True),
            (
                None,
                "ordinary comment",
                effect_tag("rescan", "a" * 64) + " edited",
                effect_tag("other", "a" * 64),
                effect_tag("rescan", "b" * 64),
            ),
        ):
            with (
                self.subTest(verify=verify, body=body),
                patch.dict(self.approval_effect, body=body),
                self.assertRaisesRegex(policy.Ineligible, "publication receipt"),
            ):
                self.probe(verify=verify, inspect=not verify)

    def test_publication_recheck_binds_the_operation_and_payload_marker(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=1200 + i, commit_id=TAG) for i in range(100)
        ]
        original = effect_tag("rescan", "a" * 64)
        for verify, replacement in product(
            (False, True),
            (effect_tag("other", "a" * 64), effect_tag("rescan", "b" * 64)),
        ):
            changed = []

            def replace_marker(path, **kwargs):
                row = deepcopy(self.read(path, **kwargs))
                if path == "pulls/7/reviews/83" and not changed:
                    self.approval_effect["body"] = replacement
                    changed.append(True)
                return row

            with (
                self.subTest(verify=verify, replacement=replacement),
                patch.dict(self.approval_effect, body=original),
                patch.object(policy, "api", replace_marker),
            ):
                with self.assertRaisesRegex(
                    policy.Ineligible, "App publication changed"
                ):
                    self.probe(verify=verify, inspect=not verify)
                self.assertTrue(changed)

    def test_retry_binds_the_live_attempt_and_actor_through_closing_reads(self):
        for change in (
            "listed_attempt",
            "current_attempt",
            "actor_id",
            "actor_login",
            "actor_type",
        ):
            injected = []
            selected = False

            def mutate(path, **kwargs):
                nonlocal selected
                row = self.read(path, **kwargs)
                if (
                    selected
                    and change == "listed_attempt"
                    and "runs?event=pull_request" in path
                ):
                    row = deepcopy(row)
                    next(r for r in row["workflow_runs"] if r["id"] == 21)[
                        "run_attempt"
                    ] = 3
                    injected.append(change)
                if path == "pulls/7/reviews/83" and not selected:
                    selected = True
                    if change == "current_attempt":
                        self.current["run_attempt"] = 3
                        injected.append(change)
                    elif change.startswith("actor_"):
                        field = change.removeprefix("actor_")
                        self.current["triggering_actor"] = dict(
                            USER, **{field: 987 if field == "id" else "Bot"}
                        )
                        injected.append(change)
                return row

            with (
                self.subTest(change=change),
                patch.dict(self.current, {}),
                patch.object(policy, "api", mutate),
            ):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=True)
                self.assertEqual(injected, [change])

    def test_dismissed_tied_request_on_an_earlier_page_cannot_order_receipts(self):
        self.provider_failure()
        self.rescan_outcome.update(generation=3, lease_epoch=3)
        self.save_rescan()
        self.rescans = {
            "total_count": 2,
            "workflow_runs": [self.rescan, dict(self.rescan, id=45)],
        }
        prior = self.other_result
        del prior["consumer_rescan_intent"], prior["approval_review_id"]
        prior.update(
            consumer_command_scope=dict(
                policy.attestation(RID, 7, HEAD, BASE, 45), event="issue_comment"
            ),
            check_conclusion="failure",
            published_review_verdict=1,
            github_effect_id=92,
            receipt_record_id="receipt:prior",
        )
        self.approval_effect["submitted_at"] = self.approval["submitted_at"]
        change = dict(
            self.approval,
            id=92,
            state="CHANGES_REQUESTED",
            body=effect_tag("rescan", "a" * 64),
        )
        self.other_publications = [change] + [
            dict(self.approval_effect, id=1000 + i, commit_id=TAG) for i in range(98)
        ]
        for verify in (False, True):
            self.assertEqual(
                self.probe(verify=verify), "approved" if verify else "conditional"
            )
            tails = []

            def withdraw(path, **kwargs):
                rows = self.read(path, **kwargs)
                if path == self.review + "&page=2":
                    tails.append(path)
                    if len(tails) == 6:
                        change["state"] = "DISMISSED"
                return rows

            with patch.dict(change, {}), patch.object(policy, "api", withdraw):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(len(tails), 6)

            def withdraw_at_approval(path, **kwargs):
                response = self.read(path, **kwargs)
                if path == "pulls/7/reviews/83":
                    change["state"] = "DISMISSED"
                return response

            with (
                patch.dict(change, {}),
                patch.object(policy, "api", withdraw_at_approval),
            ):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)
                self.assertEqual(change["state"], "DISMISSED")
                self.assertEqual(self.approval["state"], "APPROVED")

    def test_only_a_settled_blocking_rescan_can_attest_to_a_prior_command(self):
        from review_sensei.models import ReviewComment
        from tests.github.test_v6_wave2b_integration import V6Wave2BIntegrationTests

        # ADR 0057, Decision and review-event selection, supersedes the
        # always-comment rule for auto-approve. Both checks fail. Only the
        # verified change request carries verdict 1 in the actual v6-run
        # terminal JSON. A comment receipt alone proves delivery.
        for can_request_changes in (True, False):
            with self.subTest(can_request_changes=can_request_changes):
                h = V6Wave2BIntegrationTests()
                try:
                    h.setUp()
                    if not can_request_changes:
                        h.pull.pop("user")
                    h.source_comment.update(id=99, body="@reviewsensei rescan")
                    context = h._fresh_context()
                    context.service.review.return_value = replace(
                        context.service.review.return_value,
                        comments=(
                            ReviewComment(
                                "src/a.py",
                                1,
                                "Check the input before using the value.",
                                severity="high",
                                blocking=True,
                                effective_blocking=True,
                            ),
                        ),
                    )
                    output = io.StringIO()
                    with (
                        patch.dict(
                            os.environ,
                            GITHUB_ACTIONS="true",
                            GITHUB_RUN_ID=str(h.pr.run_id),
                            GITHUB_RUN_ATTEMPT="1",
                        ),
                        patch(
                            "tests.github.test_v6_wave2b_integration.redirect_stdout",
                            return_value=redirect_stdout(output),
                        ),
                        patch(
                            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                            return_value=context,
                        ),
                    ):
                        rc, _ = h._invoke_cli(
                            "issue_comment", require_published_verdict=True
                        )
                    result = json.loads(output.getvalue())
                    self.assertEqual(result["check_conclusion"], "failure")
                    self.assertTrue(result["lease_released"])
                    self.assertEqual(result["coordinator_state"], "IDLE")
                    self.assertEqual(
                        policy.settled_publication(result), can_request_changes
                    )
                    self.assertFalse(policy.settled_rescan(result))
                    self.assertEqual(len(h.pr.reviews), 1)
                    if can_request_changes:
                        self.assertEqual((rc, result["status"]), (0, "completed"))
                        self.assertEqual(h.pr.reviews[0]["state"], "CHANGES_REQUESTED")
                        self.assertEqual(result["published_review_verdict"], 1)
                        self.assertIn("consumer_command_scope", result)
                        self.assertIn("consumer_marker_sha256", result)
                    else:
                        self.assertEqual((rc, result["status"]), (1, "hold"))
                        self.assertEqual(h.pr.reviews[0]["state"], "COMMENTED")
                        self.assertEqual(
                            result["diagnostic"], "v6_published_verdict_unverified"
                        )
                        self.assertNotIn("published_review_verdict", result)
                        self.assertNotIn("consumer_command_scope", result)
                        self.assertNotIn("consumer_marker_sha256", result)
                finally:
                    h.doCleanups()

    def test_same_revision_requires_a_distinct_prior_nonapproving_publication(self):
        self.provider_failure()
        other = dict(self.rescan, id=45)
        self.rescans = {"total_count": 2, "workflow_runs": [other, self.rescan]}
        self.rescan_outcome.update(generation=3, lease_epoch=3)
        self.save_rescan()
        scope = dict(policy.attestation(RID, 7, HEAD, BASE, 45), event=other["event"])
        prior = self.other_result
        del prior["consumer_rescan_intent"], prior["approval_review_id"]
        prior.update(
            consumer_command_scope=scope,
            check_conclusion="neutral",
            github_effect_id=92,
            receipt_record_id="receipt:prior",
            consumer_marker_sha256=hashlib.sha256(
                effect_tag("earlier", "b" * 64).encode()
            ).hexdigest(),
        )
        publication = dict(
            self.approval_effect,
            id=92,
            submitted_at="2026-12-15T00:03:15Z",
            body=effect_tag("earlier", "b" * 64),
        )
        self.other_publications = [publication]
        # A change request in the same second is safe only when its own
        # receipt proves that it came from an earlier generation and lease.
        with (
            patch.dict(prior, check_conclusion="failure", published_review_verdict=1),
            patch.dict(
                publication,
                state="CHANGES_REQUESTED",
                submitted_at=self.approval["submitted_at"],
            ),
            patch.dict(
                self.approval_effect,
                submitted_at=self.approval["submitted_at"],
                body=effect_tag("rescan", "a" * 64),
            ),
        ):
            for verify in (False, True):
                # Its review ID is larger than the approval ID. That cannot
                # establish event order in either direction.
                with self.subTest(verify=verify, earlier=True):
                    self.assertEqual(
                        self.probe(verify=verify),
                        "approved" if verify else "conditional",
                    )
                for obj, edit in (
                    (prior, {"generation": 3}),
                    (prior, {"lease_epoch": 3}),
                    (prior, {"github_effect_id": 93}),
                    (prior, {"consumer_marker_sha256": None}),
                    (publication, {"body": effect_tag("earlier", "c" * 64)}),
                    (self.approval_effect, {"submitted_at": "2026-12-15T00:03:59Z"}),
                    (publication, {"state": "DISMISSED"}),
                    (publication, {"submitted_at": "2026-12-15T00:04:01Z"}),
                    (self.rescans, {"total_count": 1, "workflow_runs": [self.rescan]}),
                ):
                    with (
                        self.subTest(verify=verify, edit=edit),
                        patch.dict(obj, edit),
                        self.assertRaises(policy.Ineligible),
                    ):
                        self.probe(verify=verify)
        # The same head legitimately reuses check 71, even when the two
        # publications land in one second or arrive in reverse list order.
        for check, verdict, state in (
            ("neutral", 0, "COMMENTED"),
            ("success", 0, "COMMENTED"),
            ("failure", 1, "CHANGES_REQUESTED"),
        ):
            with (
                self.subTest(check=check),
                patch.dict(
                    prior, check_conclusion=check, published_review_verdict=verdict
                ),
                patch.dict(publication, state=state),
            ):
                self.rescans["workflow_runs"].reverse()
                self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
                self.assertEqual(self.probe(verify=True), "approved")
        with (
            patch.dict(
                publication,
                submitted_at=self.approval["submitted_at"],
            ),
            patch.dict(
                self.approval_effect,
                submitted_at=self.approval["submitted_at"],
                body=effect_tag("rescan", "a" * 64),
            ),
        ):
            self.assertEqual(self.probe(verify=True), "approved")
        for obj, changes in (
            (scope, {"run_id": 41}),
            (scope, {"base": TAG}),
            (prior, {"check_run_id": 72}),
            (prior, {"approval_review_id": None}),
            (prior, {"approval_review_id": 83}),
            (prior, {"slot_key": "wrong"}),
            (prior, {"consumer_rescan_binding": None}),
            (prior, {"github_effect_id": 82}),
            (prior, {"github_effect_id": 83}),
            (prior, {"receipt_record_id": "receipt:2"}),
            (prior, {"consumer_marker_sha256": None}),
            (publication, {"body": effect_tag("substituted", "b" * 64)}),
            # The producer's _assert_no_change_request in
            # test_v6_wave2b_integration explicitly checks for a hold and
            # no published_review_verdict after failure plus COMMENTED.
            (prior, {"published_review_verdict": 1, "check_conclusion": "failure"}),
            (prior, {"generation": 3}),
            (prior, {"lease_epoch": 4}),
            (prior, {"lease_released": False}),
            (prior, {"diagnostic": "unknown"}),
            (publication, {"id": 99}),
            (publication, {"state": "CHANGES_REQUESTED"}),
            (publication, {"submitted_at": TIME}),
            (publication, {"submitted_at": "2026-12-15T00:03:59Z"}),
            (self.rescans, {"workflow_runs": [other], "total_count": 1}),
        ):
            for verify in (False, True):
                with (
                    self.subTest(changes=changes, verify=verify),
                    patch.dict(obj, changes),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)

    def test_current_native_and_app_evidence_must_still_match(self):
        for update in (
            "dismissed",
            "human",
            "stale",
            "wrong_app",
            "old",
            "no_check",
            "base",
            "draft",
            "wrong_run",
            "arbitrary_runner",
            "drift",
            "unsigned",
            "missing_method",
        ):
            with self.subTest(update=update):
                with (
                    patch.object(self, "checks", deepcopy(self.checks)),
                    patch.object(self, "live", deepcopy(self.live)),
                    patch.object(self, "tag", deepcopy(self.tag)),
                    patch.object(self, "approval", deepcopy(self.approval)),
                    patch.object(self, "current", deepcopy(self.current)),
                    patch.dict(self.job),
                    patch.object(self, "base_file", self.base_file),
                ):
                    if update == "dismissed":
                        self.approval["state"] = "DISMISSED"
                    elif update == "human":
                        self.approval["user"] = USER
                    elif update == "stale":
                        self.approval["commit_id"] = "0" * 40
                    elif update == "wrong_app":
                        self.checks["check_runs"][0]["app"]["id"] = 2
                    elif update == "old":
                        self.approval["submitted_at"] = "2026-12-10T00:00:00Z"
                    elif update == "no_check":
                        self.checks["total_count"] = 0
                    elif update == "base":
                        self.live["base"]["sha"] = "e" * 40
                    elif update == "draft":
                        self.live["draft"] = True
                    elif update == "wrong_run":
                        self.current["workflow_id"] = 987
                    elif update == "arbitrary_runner":
                        self.job["labels"] = ["self-hosted"]
                    elif update == "drift":
                        self.base_file = dict(self.file, content="aGk=")
                    elif update == "unsigned":
                        self.tag["verification"]["verified"] = False
                    elif update == "missing_method":
                        self.job["steps"] = [
                            s for s in self.job["steps"] if s["name"] != policy.MARKER
                        ]
                    with self.assertRaises(policy.Ineligible):
                        self.probe(verify=True)

    def test_unknown_automation_or_later_changes_cannot_clear(self):
        self.current["triggering_actor"] = dict(APP, id=777)
        with self.assertRaises(policy.Ineligible):
            self.probe(verify=True)
        self.current["triggering_actor"] = USER
        self.later = dict(self.approval, id=84, state="CHANGES_REQUESTED")
        with self.assertRaises(policy.Ineligible):
            self.probe(verify=True)

    def test_approval_must_be_strictly_later_than_the_failure(self):
        self.approval["submitted_at"] = self.job["completed_at"]
        for verify in (False, True):
            with self.subTest(verify=verify), self.assertRaises(policy.Ineligible):
                self.probe(verify=verify)

    def test_live_check_requires_a_positive_integer_id_even_for_deferred_recovery(self):
        for provider in (False, True):
            if provider:
                self.provider_failure()
            check = self.checks["check_runs"][0]
            for verify, value in product(
                (False, True), (None, False, True, 0, -1, "71", 71.0)
            ):
                with (
                    self.subTest(provider=provider, verify=verify, value=value),
                    patch.dict(check, id=value),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)
            with patch.dict(check, {}):
                del check["id"]
                for verify in (False, True):
                    with (
                        self.subTest(provider=provider, verify=verify, missing=True),
                        self.assertRaises(policy.Ineligible),
                    ):
                        self.probe(verify=verify, inspect=not verify)

    def test_duplicate_app_checks_are_ambiguous_even_if_both_pass(self):
        self.checks["check_runs"].append(dict(self.checks["check_runs"][0], id=999))
        self.checks["total_count"] = 2
        for verify in (False, True):
            with self.subTest(verify=verify), self.assertRaises(policy.Ineligible):
                self.probe(verify=verify)

    def test_tied_native_approval_without_a_publication_receipt_stops_recovery(self):
        self.provider_failure()
        for verify, other_id in product((False, True), (81, 84)):
            self.other_publications = [dict(self.approval, id=other_id)]
            with self.subTest(verify=verify, other=other_id):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)

    def test_command_cannot_supply_job_identity_in_place_of_independent_verification(
        self,
    ):
        self.provider_failure()
        old = deepcopy(self.rescan_outcome)
        del old["consumer_rescan_intent"]
        old["consumer_rescan_binding"] = dict(
            old["consumer_command_scope"], original_run=21, original_job=32
        )
        with patch.object(self, "rescan_log", self.rescan_bytes(old)):
            for verify in (False, True):
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=verify, inspect=not verify)

    def test_conflicting_simultaneous_verdicts_do_not_use_review_id_as_time(self):
        for state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            self.later = dict(self.approval, id=82, state=state)
            for verify in (False, True):
                with (
                    self.subTest(state=state, verify=verify),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify)
        self.later["submitted_at"] = "2026-12-15T00:03:59Z"
        self.assertEqual(self.probe(verify=True), "approved")

    def test_rescan_receipt_cannot_be_reused_after_a_live_approval_change(self):
        self.provider_failure()
        self.assertEqual(self.probe(verify=True), "approved")
        read = self.log.side_effect
        withdrawals = []

        def withdraw(repo, job):
            result = read(repo, job)
            if job["run_id"] == 41:
                withdrawals.append(self.approval["id"])
                self.approval["state"] = "DISMISSED"
            return result

        self.log.side_effect = withdraw
        with self.assertRaisesRegex(policy.Ineligible, "No current App approval"):
            self.probe(verify=True)
        self.assertEqual(withdrawals, [self.approval["id"]])
        self.assertEqual(self.approval["state"], "DISMISSED")
