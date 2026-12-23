"""The observer can hold or report independently observed gates, never write."""

import hmac
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from review_sensei_github import autofix_status_cli, cli
from review_sensei_github.autofix_status import observe_status
from review_sensei_github.autofix_status_evidence import (
    APP_ID,
    OWNER,
    REPOSITORIES,
    REVIEWER,
    Hold,
    load_status_evidence,
    read_file,
)
from review_sensei_github.http import GitHubHttp

from review_sensei.autofix.contract import canonical, digest
from review_sensei.errors import ReviewInputError
from scripts.ci import named_approval_preflight as preflight
from tests.support.autofix_status import (
    DATE,
    KEY,
    MERGE,
    NEW,
    OLD,
    PATH,
    PR,
    QUEUE,
    REPO,
    REVIEW_DATE,
    TRAILER,
    History,
    evidence_documents,
    sha,
    write_documents,
)


@unittest.skipUnless(
    os.name == "posix", "the operator's receipt key requires POSIX owner checks"
)
class StatusTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = root / "evidence"
        self.directory.mkdir()
        self.key = root / "receipt.key"
        self.key.write_bytes(KEY)
        self.key.chmod(0o600)
        self.docs = evidence_documents()
        self.history = History()
        self.enterContext(
            patch(
                "socket.create_connection",
                side_effect=AssertionError("unexpected network"),
            )
        )

    def evidence(self, documents=None, key=None):
        pinned = write_documents(self.directory, documents or self.docs)
        return load_status_evidence(
            self.directory,
            expected_sha256=pinned,
            expected_head=NEW,
            receipt_key_file=key or self.key,
        )

    def observe(self, history=None):
        result = observe_status(
            self.evidence(),
            http=GitHubHttp(opener=history or self.history),
            token="synthetic-status-reader",
        )
        self.assertFalse(result["canary_qualified"])
        self.assertEqual(result["authorized_effects"], [])
        for private in (
            "synthetic-status-reader",
            TRAILER,
            "PRIVATE_INPUT",
            "Fix the fixture",
        ):
            self.assertNotIn(private, json.dumps(result))
        return result

    def test_synthetic_preview_subject_cannot_expand_live_reader_scope(self):
        from review_sensei_github.autofix_status_evidence import _check_policy

        subject = self.docs["status"] | {
            "repository": "example/rules",
            "repository_id": 101,
        }
        _check_policy(subject)
        self.assertNotIn("example/rules", REPOSITORIES)
        for invalid in (
            {"fixture_sha256": None},
            {"fixture_sha256": ""},
            {"repository": "example/other"},
            {"repository_id": 102},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(Hold):
                _check_policy(subject | invalid)

    def test_exact_head_and_tested_merge_with_standalone_named_preflight_parity(self):
        self.assertEqual(
            (APP_ID, OWNER, REVIEWER, REPOSITORIES),
            (preflight.APP_ID, preflight.OWNER, preflight.REVIEWER, preflight.REPOS),
        )
        evidence = preflight.assess(preflight.Subject(REPO, PR, NEW), History().get)
        result = self.observe()
        self.assertEqual(
            (result["state"], result["qualification"]), ("observed", "synthetic")
        )
        gates = result["gates"]
        self.assertEqual(gates["native_review"]["review_id"], evidence.app_review_id)
        self.assertEqual(gates["owner"]["review_ids"], [evidence.owner_review_id])
        self.assertEqual(gates["app_check"]["check_id"], evidence.app_check_id)
        self.assertEqual(
            (gates["ci_0"]["tested_sha"], gates["qa_1"]["tested_sha"]), (MERGE, NEW)
        )
        self.assertEqual(self.history.pr_reads, 3)

    def test_all_three_pr_reads_must_agree_even_when_the_head_is_stable(self):
        for read, change in (
            (1, {"user": dict(self.history.pr["user"], id=112)}),
            (2, {"user": dict(self.history.pr["user"], id=112)}),
            (3, {"user": self.history.reviews[2]["user"]}),
            (3, {"user": dict(self.history.pr["user"], login="other")}),
            (3, {"user": dict(self.history.pr["user"], type="Bot")}),
            (3, {"merge_commit_sha": QUEUE}),
            (3, {"merge_commit_sha": None}),
        ):
            history = History()
            get = history.get

            def changing(path):
                result = get(path)
                if result is history.pr and history.pr_reads == read:
                    return result | change
                return result

            with (
                self.subTest(read=read, field=next(iter(change))),
                patch.object(history, "get", changing),
            ):
                report = self.observe(history)
                self.assertEqual(report["state"], "unknown")
                self.assertEqual(report["reason"], "observation_changed")
                self.assertNotIn("gates", report)

    def test_pr_display_metadata_may_change(self):
        get = self.history.get

        def changed(path):
            result = get(path)
            if result is self.history.pr:
                n = self.history.pr_reads
                return result | {
                    "title": f"edited {n}",
                    "comments": n,
                    "user": dict(result["user"], avatar_url=f"image{n}"),
                }
            return result

        with patch.object(self.history, "get", changed):
            self.assertEqual(self.observe()["state"], "observed")
            self.assertEqual(self.history.pr_reads, 3)

    def test_protection_evidence_must_agree(self):
        get = self.history.get

        def protections(path):
            result = get(path)
            if path == "/graphql" and self.history.pr_reads == 2:
                self.history.graph["reviewDecision"] = "CHANGES_REQUESTED"
            return result

        with patch.object(self.history, "get", protections):
            self.assertEqual(self.observe()["reason"], "observation_changed")

    def test_exact_authorized_trailer_must_be_in_the_final_block(self):
        for message, reason in (
            ("Fix\n" + TRAILER + "\n", "trailer_missing_or_ambiguous"),
            ("Fix\n\nBody\n\n" + TRAILER + "\n", "independent_gates_observed"),
            ("Fix\n\n" + TRAILER + "\n\nBody\n", "trailer_unverified"),
            ("Fix\n\nBody\n" + TRAILER + "\n", "trailer_unverified"),
        ):
            with self.subTest(reason=reason):
                self.history.commits[NEW]["commit"]["message"] = message
                self.assertEqual(self.observe()["reason"], reason)

    def test_approval_must_strictly_follow_the_verified_push(self):
        for timestamp in ("2026-12-22T11:59:59Z", DATE, None):
            history = History()
            if timestamp is None:
                history.events.clear()
            else:
                for approval in history.reviews[1:]:
                    approval.update(submitted_at=timestamp)
            with self.subTest(timestamp=timestamp):
                report = self.observe(history)
                self.assertEqual(report["state"], "pending")
                for gate in ("native_review", "owner", "code_owners", "last_push"):
                    self.assertEqual(report["gates"][gate]["state"], "pending")

    def test_trailer_digest_cannot_authorize_alternative_spelling(self):
        for trailer in (
            TRAILER.replace("Signed-off-by", "signed-off-by"),
            TRAILER.replace(":", " :"),
        ):
            with self.subTest(trailer=trailer):
                self.docs["status"]["signoff_sha256"] = sha(trailer.encode())
                self.history.commits[NEW]["commit"]["message"] = "Fix\n\n" + trailer
                self.assertEqual(self.observe()["reason"], "trailer_unverified")

    def test_latest_human_verdict_precedes_head_filtering(self):
        for submitted, state in (
            ("2026-12-22T12:00:06Z", "pending"),
            ("2026-12-22T12:00:04Z", "observed"),
        ):
            history = History()
            history.reviews.insert(
                0,
                dict(
                    history.reviews[-1],
                    id=86,
                    state="CHANGES_REQUESTED",
                    commit_id=OLD,
                    submitted_at=submitted,
                ),
            )
            with self.subTest(submitted=submitted):
                gates = self.observe(history)["gates"]
                self.assertEqual(gates["native_review"]["state"], "observed")
                for gate in ("owner", "code_owners", "last_push"):
                    self.assertEqual(gates[gate]["state"], state)

    def test_completed_check_needs_both_freshness_timestamps(self):
        for field in ("started_at", "completed_at"):
            history = History()
            history.app_check[field] = None
            with self.subTest(field=field):
                report = self.observe(history)
                self.assertEqual(report["state"], "unknown")
                self.assertEqual(
                    report["gates"]["app_check"]["reason"], "check_time_missing"
                )

    def test_partial_list_response_cannot_establish_a_complete_history(self):
        for suffix, status in (
            ("/events?", 204),
            ("/events?", 206),
            (f"/pulls/{PR}/reviews?", 206),
        ):
            history = History()

            def partial(request, *, timeout):
                response = history(request, timeout=timeout)
                if suffix in request.full_url:
                    response.status = status
                return response

            with self.subTest(suffix=suffix, status=status):
                report = self.observe(partial)
                self.assertEqual(report["state"], "unknown")
                self.assertEqual(report["reason"], "incomplete_inventory")

    def test_counted_checks_require_a_complete_stable_inventory(self):
        for case in ("exact_page", "hidden_tail", "changed_id", "changed_total"):
            history = History()
            get = history.get
            page = [
                *history.checks[NEW],
                *(dict(id=i, name="Other") for i in range(301, 399)),
            ]
            tail = [dict(id=400, name="Other")]

            def checks(path):
                result = get(path)
                if f"/commits/{NEW}/check-runs?" not in path:
                    return result
                rows = page.copy()
                if case == "changed_id" and history.pr_reads == 2:
                    rows[-1] = tail[0]
                added = case == "changed_total" and history.pr_reads == 2
                if path.endswith("&page=2"):
                    rows = tail if case == "hidden_tail" or added else []
                return {"total_count": 101 if added else 100, "check_runs": rows}

            with self.subTest(case=case), patch.object(history, "get", checks):
                report = self.observe(history)
                self.assertEqual(
                    report["state"], "observed" if case == "exact_page" else "unknown"
                )

    def test_shorter_review_inventory_holds_even_if_gate_results_agree(self):
        get = self.history.get

        def changed(path):
            result = get(path)
            if result is not self.history.reviews:
                return result
            if path.endswith("&page=1"):
                return [*result, *(dict(result[0], id=i) for i in range(86, 183))]
            self.assertTrue(path.endswith("&page=2"))
            return [dict(result[0], id=183)] if self.history.pr_reads == 1 else []

        with patch.object(self.history, "get", changed):
            report = self.observe()
            self.assertEqual(report["state"], "unknown")
            self.assertEqual(report["reason"], "incomplete_inventory")

    def test_returning_sha_does_not_revive_old_approvals(self):
        # The PR reads show NEW throughout. Delivery of the push back to NEW
        # may lag the outgoing branch change, or the ref may have been restored.
        for kind, ref, timestamp, expected in (
            ("PushEvent", "fix/stock", "2026-12-22T12:00:08Z", "unknown"),
            ("PushEvent", "fix/stock", DATE, "unknown"),
            ("DeleteEvent", "fix/stock", REVIEW_DATE, "unknown"),
            ("CreateEvent", "fix/stock", REVIEW_DATE, "unknown"),
            ("PushEvent", "other", REVIEW_DATE, "observed"),
            ("PushEvent", "fix/stock", "2026-12-22T11:59:59Z", "observed"),
        ):
            history = History()
            payload = (
                {"ref": "refs/heads/" + ref, "head": MERGE, "before": NEW}
                if kind == "PushEvent"
                else {"ref_type": "branch", "ref": ref}
            )
            history.events.insert(
                0, dict(id="2002", type=kind, created_at=timestamp, payload=payload)
            )
            with self.subTest(kind=kind, ref=ref, timestamp=timestamp):
                report = self.observe(history)
                self.assertEqual(report["state"], expected)
                if expected == "unknown":
                    self.assertEqual(report["reason"], "branch_or_head_changed")
                    self.assertNotEqual(
                        report["gates"]["native_review"]["state"], "observed"
                    )
        history = History()
        history.events.append(
            dict(history.events[0], id="2003", created_at=REVIEW_DATE)
        )
        report = self.observe(history)
        self.assertEqual(report["reason"], "ambiguous_push")
        self.assertNotEqual(report["gates"]["native_review"]["state"], "observed")

    def test_fresh_native_approval_requires_proven_dismissal_order(self):
        for timestamp, expected in (
            (None, "unknown"),
            (DATE, "unknown"),  # Dismissal before its review.
            ("2026-12-22T12:00:02Z", "observed"),
            (REVIEW_DATE, "unknown"),
            ("2026-12-22T12:00:08Z", "unknown"),
        ):
            history = History()
            history.reviews.append(
                dict(
                    history.reviews[1],
                    id=86,
                    submitted_at="2026-12-22T12:00:01Z",
                    state="DISMISSED",
                )
            )
            if timestamp:
                history.issue_events.append(
                    dict(
                        id=301,
                        event="review_dismissed",
                        created_at=timestamp,
                        dismissed_review={"review_id": 86},
                    )
                )
            with self.subTest(timestamp=timestamp):
                report = self.observe(history)
                self.assertEqual(report["state"], expected)
                self.assertEqual(report["gates"]["native_review"]["state"], expected)
                self.assertEqual(report["gates"]["owner"]["state"], "observed")

    def test_older_commit_dismissal_does_not_replace_current_native_review(self):
        self.history.reviews[0].update(state="DISMISSED", submitted_at=DATE)
        self.assertEqual(self.observe()["state"], "observed")
        self.assertFalse(
            any("/issues/" in request["path"] for request in self.history.captured)
        )

    def test_only_one_matching_dismissal_event_can_establish_freshness(self):
        for ids in ((999,), (86, 86), (86, 84), (86, 999), None):
            history = History()
            history.reviews.append(
                dict(history.reviews[1], id=86, state="DISMISSED", submitted_at=DATE)
            )
            if ids is None:
                history.denied = f"{PATH}/issues/{PR}/events"
            history.issue_events = [
                dict(
                    id=index,
                    event="review_dismissed",
                    created_at="2026-12-22T12:00:02Z",
                    dismissed_review={"review_id": rid},
                )
                for index, rid in enumerate(ids or (86,), start=301)
            ]
            with self.subTest(ids=ids):
                gate = self.observe(history)["gates"]["native_review"]
                self.assertEqual(
                    gate["state"], "observed" if ids == (86, 999) else "unknown"
                )
        history = History()
        history.reviews.append(
            dict(
                history.reviews[1],
                id=86,
                state="DISMISSED",
                submitted_at="2026-12-22T12:00:06Z",
            )
        )
        self.assertEqual(
            self.observe(history)["gates"]["native_review"]["reason"], "dismissed"
        )

    def test_green_job_cannot_replace_current_native_approval_or_human_gates(self):
        for state, expected in (
            ("COMMENTED", "pending"),
            ("DISMISSED", "failed"),
            ("CHANGES_REQUESTED", "failed"),
        ):
            history = History()
            history.reviews[1].update(state=state, body="APPROVED PRIVATE_INPUT")
            with self.subTest(state=state):
                report = self.observe(history)
                self.assertEqual(report["state"], expected)
                self.assertEqual(
                    report["gates"]["review_workflow"]["state"], "observed"
                )
                if state == "CHANGES_REQUESTED":
                    self.assertEqual(
                        report["gates"]["native_review"]["reason"], "changes_requested"
                    )
                with self.assertRaises(preflight.Hold):
                    preflight.assess(preflight.Subject(REPO, PR, NEW), history.get)
        self.history.reviews.pop()
        gates = self.observe()["gates"]
        self.assertEqual(gates["native_review"]["state"], "observed")
        for key in ("owner", "code_owners", "last_push"):
            self.assertEqual(gates[key]["state"], "pending")

    def test_missing_trigger_and_requested_actions_approval_are_distinct(self):
        self.history.events = []
        self.assertEqual(self.observe()["reason"], "push_event_not_observed")
        self.history.events = History().events
        run = self.history.runs[NEW].pop(0)
        self.assertEqual(self.observe()["reason"], "workflow_trigger_missing")
        run.update(status="waiting", conclusion=None)
        self.history.runs[NEW].append(run)
        report = self.observe()
        self.assertEqual(
            (report["state"], report["reason"]),
            ("pending", "actions_approval_required"),
        )

    def test_stale_shared_spoofed_or_partial_evidence_never_passes(self):
        for change in (
            lambda h: h.pr["base"].update(ref="OTHER"),
            lambda h: h.pr["head"].update(ref="OTHER"),
            lambda h: h.pr["head"]["repo"].update(id=90),
            lambda h: h.reader.update(id=111),
            lambda h: h.events[0]["actor"].update(id=222),
            lambda h: h.events[0]["payload"].update(before=NEW),
            lambda h: h.events[0].update(created_at="2025-12-22T00:00:00Z"),
            lambda h: h.commits[OLD]["commit"]["tree"].update(sha="a" * 40),
            lambda h: h.commits[NEW]["commit"]["tree"].update(sha="3" * 40),
            lambda h: h.commits[NEW]["parents"].append({"sha": NEW}),
            lambda h: h.commits[NEW]["author"].update(id=901),
            lambda h: h.commits[NEW]["committer"].update(id=901),
            lambda h: h.commits[NEW]["commit"]["verification"].update(verified=False),
            lambda h: h.commits[NEW]["commit"].update(message="PRIVATE_INPUT"),
            lambda h: h.commits[NEW]["commit"].update(
                message="X\n\n" + TRAILER + "\n" + TRAILER
            ),
            lambda h: h.commits[NEW]["commit"].update(
                message="X\n\n" + TRAILER + "\nCo-authored-by: PRIVATE_INPUT"
            ),
            lambda h: h.peers.append(
                dict(
                    h.pr,
                    id=404,
                    number=41,
                    draft=True,
                    head={"sha": NEW, "repo": {"id": 999}},
                )
            ),
            lambda h: h.reviews[0].update(commit_id=NEW),
            lambda h: h.reviews[1].update(body="PRIVATE_INPUT"),
            lambda h: h.reviews[1]["user"].update(id=91),
            lambda h: h.reviews.append(dict(h.reviews[1], id=86, state="DISMISSED")),
            lambda h: h.app_check["app"].update(id=1),
            lambda h: h.app_check["output"].update(text="wrong PR"),
            lambda h: h.app_check["output"].update(
                summary="Partial review. PRIVATE_INPUT"
            ),
            lambda h: h.checks[NEW].append(dict(h.app_check, id=666)),
            lambda h: h.checks[MERGE][0].update(head_sha=NEW),
            lambda h: h.checks[MERGE][0]["check_suite"].update(id=100),
            lambda h: h.checks[NEW][1]["pull_requests"][0].update(number=2),
            lambda h: h.runs[MERGE][0].update(created_at="2020-12-22T12:00:00Z"),
            lambda h: h.runs[NEW][0]["pull_requests"][0].update(id=9),
            lambda h: h.runs[NEW][0]["pull_requests"][0]["base"].update(sha=OLD),
            lambda h: h.commits[MERGE]["parents"][0].update(sha=OLD),
            lambda h: h.graph["potentialMergeCommit"].update(oid=NEW),
            lambda h: h.graph["reviewThreads"].update(totalCount=2),
        ):
            history = History()
            change(history)
            with self.subTest(line=change.__code__.co_firstlineno):
                self.assertEqual(self.observe(history)["state"], "unknown")

    def test_queued_single_pr_must_be_bound_to_live_base_and_head(self):
        self.docs["status"]["required_checks"][0]["target"] = "merge_queue"
        self.assertEqual(self.observe()["gates"]["ci_0"]["tested_sha"], QUEUE)
        self.history.graph["mergeQueueEntry"]["pullRequest"]["headRefOid"] = OLD
        self.assertEqual(self.observe()["state"], "unknown")

    def test_pending_failed_and_unknown_states_remain_separate(self):
        self.history.graph["reviewThreads"]["nodes"][0]["isResolved"] = False
        self.assertEqual(self.observe()["reason"], "open_review_threads")
        self.history.graph["reviewThreads"]["nodes"][0]["isResolved"] = True
        self.history.graph["mergeStateStatus"] = "BLOCKED"
        self.assertEqual(self.observe()["reason"], "repository_protections_outstanding")
        self.history.graph["mergeStateStatus"] = "CLEAN"
        self.history.checks[NEW][1]["conclusion"] = "skipped"
        self.assertEqual(self.observe()["state"], "failed")
        self.history.denied = PATH + "/events"
        self.assertEqual(self.observe()["state"], "unknown")

    def test_concurrent_push_and_lost_acknowledgement_never_start_an_effect(self):
        self.history.change_at = 3
        self.assertEqual(self.observe()["reason"], "branch_or_head_changed")
        (self.directory / "publication.json").write_bytes(b"{}")
        pending = deepcopy(self.docs)
        pending.pop("publication")
        with self.assertRaises(Hold):
            self.evidence(pending)
        good = History()
        report = self.observe(good)
        self.assertEqual(self.observe(History()), report)
        self.assertEqual(report["state"], "observed")

    def test_swapped_proof_policy_original_and_keys_cannot_authorize_reads(self):
        for file, name, value in (
            ("publication", "mac_sha256", "a" * 64),
            ("publication", "extra", "unknown"),
            ("request", "repository", "example/other"),
            ("verification", "tree_sha", "a" * 40),
            ("authorization", "mac_sha256", "e" * 64),
            ("status", "base_ref", "other"),
            ("status", "head_ref", "other"),
            ("status", "reader_id", 111),
            ("status", "fixture_sha256", None),
            ("status", "required_checks", []),
            ("status", "unknown", "PRIVATE_INPUT"),
            ("status", "require_signature", 1),
        ):
            inputs = deepcopy(self.docs)
            inputs[file][name] = value
            with (
                self.subTest(file=file, field=name),
                self.assertRaises(ReviewInputError),
            ):
                self.evidence(inputs)
        self.key.chmod(0o644)
        with self.assertRaisesRegex(Hold, "key_not_private"):
            self.evidence()
        copied = self.directory / "receipt.key"
        copied.write_bytes(KEY)
        copied.chmod(0o600)
        with self.assertRaisesRegex(Hold, "not_independent"):
            self.evidence(key=copied)

    def test_reader_rejects_both_key_length_errors_consistently(self):
        for size in (31, 65):
            self.key.write_bytes(b"x" * size)
            with (
                self.subTest(size=size),
                self.assertRaisesRegex(Hold, "^receipt_key_unavailable$"),
            ):
                self.evidence()

    def test_key_requires_a_supported_owner_check(self):
        with patch(
            "review_sensei_github.autofix_status_evidence.os", wraps=os
        ) as system:
            system.name = "nt"
            with self.assertRaisesRegex(Hold, "^receipt_key_platform_unsupported$"):
                read_file(self.key, private=True)

    def test_key_replaced_during_read_is_held(self):
        replacement = self.key.with_name("other.key")
        replacement.write_bytes(KEY)
        replacement.chmod(0o600)
        fstat = os.fstat

        def swap(fd):
            before = fstat(fd)
            if replacement.exists():
                replacement.replace(self.key)
            return before

        with (
            patch.object(os, "fstat", swap),
            self.assertRaisesRegex(Hold, "^evidence_unavailable$"),
        ):
            read_file(self.key, private=True)

    def test_invalid_cli_inputs_and_hold_details_are_not_echoed(self):
        flags = [
            "--evidence",
            "d",
            "--expect-head",
            NEW,
            "--expect-sha256",
            "a" * 64,
            "--receipt-key-file",
            "k",
        ]
        with (
            patch.object(autofix_status_cli, "load_status_evidence") as load,
            redirect_stderr(io.StringIO()),
        ):
            for args in (flags + flags[:2], flags[:2] + flags[:2] + flags[4:]):
                self.assertEqual(autofix_status_cli.run_status(args), 2)
            load.assert_not_called()
        output = io.StringIO()
        with (
            patch.object(
                autofix_status_cli,
                "load_status_evidence",
                side_effect=Hold("PRIVATE_INPUT /tmp/secret"),
            ),
            redirect_stdout(output),
        ):
            self.assertEqual(autofix_status_cli.run_status(flags), 2)
        self.assertEqual(json.loads(output.getvalue())["reason"], "evidence_unverified")

    def test_enrolled_reader_uses_the_redirect_guard_and_refuses_other_repositories(
        self,
    ):
        with patch.object(autofix_status_cli, "build_opener") as build:
            reader = autofix_status_cli._reader(REPO)
            opener = build.return_value
            with self.assertRaises(Hold):
                reader.request("GET", "/repos/other/repo/pulls/42", token="synthetic")
            opener.open.assert_not_called()
            handler = build.call_args.args[0]
            opener.open.side_effect = lambda req, **kw: handler.redirect_request(
                req, None, 302, "Found", {}, "https://example.invalid/"
            )
            with self.assertRaisesRegex(Hold, "^github_redirect_refused$"):
                reader.request("GET", "/user", token="synthetic")
            opener.open.assert_called_once()

    def test_actual_cli_synthetic_replay_is_offline_and_explicitly_unqualified(self):
        expected = self.observe()
        capture = canonical({"requests": self.history.captured})
        (self.directory / "responses.json").write_bytes(capture)
        self.docs["status"]["fixture_sha256"] = sha(capture)
        pinned = write_documents(self.directory, self.docs)
        args = [
            "autofix-status",
            "--evidence",
            str(self.directory),
            "--expect-sha256",
            pinned,
            "--expect-head",
            NEW,
            "--receipt-key-file",
            str(self.key),
        ]
        with patch(
            "review_sensei_github.autofix_status_cli._reader",
            side_effect=AssertionError("live reader not allowed"),
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(cli.main(args), 1)
            self.assertEqual(json.loads(output.getvalue()), expected)
            (self.directory / "responses.json").write_bytes(capture + b" ")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(cli.main(args), 2)
            self.assertEqual(json.loads(output.getvalue())["reason"], "fixture_changed")

    def reseal(self):
        proof = self.docs["publication"]
        body = proof["body"]
        body["authorization_sha256"] = digest(self.docs["authorization"])
        proof["receipt_digest"] = digest(body)
        proof["mac_sha256"] = hmac.digest(
            KEY, b"codesensei:autofix-publication:v1\0" + canonical(body), "sha256"
        ).hex()
        self.docs["status"].update(
            receipt_digest=proof["receipt_digest"],
            authorization_sha256=body["authorization_sha256"],
        )

    def test_delegated_authorization_remains_distinct_from_human_inspection(self):
        auth = self.docs["authorization"]["body"]
        for item in (auth, self.docs["publication"]["body"]):
            item.update(source_kind="delegated_issue_comment", source_id=338)
        self.reseal()
        with self.assertRaises(Hold):
            self.evidence()
        auth.update(
            schema="sensei.autofix-publish-delegated/1",
            delegation_sha256=digest("delegation"),
            qualification_sha256=digest("qualification"),
        )
        self.reseal()
        report = self.observe()
        self.assertEqual(
            (report["state"], report["source_kind"]),
            ("observed", "delegated_issue_comment"),
        )
        self.assertFalse(report["canary_qualified"])
        for key in ("delegation_sha256", "qualification_sha256"):
            changed = deepcopy(self.docs)
            changed["authorization"]["body"][key] = digest("different")
            with (
                self.subTest(key=key),
                self.assertRaisesRegex(Hold, "^original_evidence_mismatch$"),
            ):
                self.evidence(changed)
        auth.pop("qualification_sha256")
        self.reseal()
        with self.assertRaises(Hold):
            self.evidence()

    def test_review_or_trigger_permission_loss_never_falls_back_to_writer(self):
        self.docs["publication"]["body"]["qualification"] = "live"
        self.docs["status"]["fixture_sha256"] = None
        self.reseal()
        pinned = write_documents(self.directory, self.docs)
        args = [
            "autofix-status",
            "--evidence",
            str(self.directory),
            "--expect-sha256",
            pinned,
            "--expect-head",
            NEW,
            "--receipt-key-file",
            str(self.key),
        ]
        output = io.StringIO()
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": "not-an-observer"}, clear=True),
            redirect_stdout(output),
        ):
            self.assertEqual(cli.main(args), 2)
        self.assertEqual(
            json.loads(output.getvalue())["reason"], "independent_reader_required"
        )
        output = io.StringIO()
        with (
            patch.dict(
                os.environ,
                {"REVIEWSENSEI_AUTOFIX_STATUS_TOKEN": "synthetic-status-reader"},
                clear=True,
            ),
            patch(
                "review_sensei_github.autofix_status_cli._reader",
                return_value=GitHubHttp(opener=self.history),
            ),
            redirect_stdout(output),
        ):
            self.assertEqual(cli.main(args), 0)
        result = json.loads(output.getvalue())
        self.assertFalse(result["canary_qualified"])
        self.assertTrue(
            result["gates"]["native_review"]["review_url"].endswith("review-84")
        )

    def test_status_enrollment_cannot_be_replaced_inside_the_capture(self):
        pinned = write_documents(self.directory, self.docs)
        status = self.directory / "status.json"
        status.write_bytes(status.read_bytes() + b" ")
        with self.assertRaisesRegex(Hold, "status_enrollment_changed"):
            load_status_evidence(
                self.directory,
                expected_sha256=pinned,
                expected_head=NEW,
                receipt_key_file=self.key,
            )
        with self.assertRaisesRegex(Hold, "unexpected_published_head"):
            load_status_evidence(
                self.directory,
                expected_sha256=sha(status.read_bytes()),
                expected_head=OLD,
                receipt_key_file=self.key,
            )
