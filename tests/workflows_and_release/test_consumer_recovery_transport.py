"""Exercise request limits, archive boundaries and the recovery transport offline."""

import http.client
import io
import json
import os
import subprocess
import sys
import zipfile
from unittest.mock import MagicMock, patch

from review_sensei_github import consumer_approval as policy
from review_sensei_github import v6_pilot_runner as runner
from review_sensei_github.v6_workflow_event import WorkflowOperation

from review_sensei.errors import ReviewInputError

from .consumer_approval_fixture import (
    RID,
    SLUG,
    SUMMARY,
    TIME,
    WORKFLOW_FIXTURE,
    ConsumerApprovalFixture,
    terminal,
)
from .test_approval_retry import (
    BASE,
    BOT,
    HEAD,
    REPO,
    TAG,
)


class ConsumerRecoveryTransportTest(ConsumerApprovalFixture):
    def test_all_review_censuses_share_page_and_elapsed_time_limits(self):
        self.provider_failure()
        self.other_publications = [
            dict(self.approval_effect, id=1000 + i, commit_id=TAG) for i in range(100)
        ]
        # Three two-page searches, four tail reads and the final empty
        # position check share one page budget.
        with patch.object(policy, "REVIEW_PAGE_LIMIT", 11):
            self.assertEqual(self.probe(verify=True), "approved")
        # A later page can conflict with page one's apparent approval.
        with (
            patch.dict(self.other_publications[-1], id=83),
            self.assertRaisesRegex(policy.Ineligible, "Overlapping App review pages"),
        ):
            self.probe(verify=True)
        with (
            patch.dict(
                self.other_publications[-1],
                commit_id=HEAD,
                state="CHANGES_REQUESTED",
                submitted_at="2026-12-15T00:04:30Z",
            ),
            self.assertRaises(policy.Ineligible),
        ):
            self.probe(verify=True)
        # Page one contains the approval but is full. A census that cannot
        # fetch the final page cannot establish the current verdict.
        for verify in (False, True):
            for limit in range(3, 11):
                with (
                    self.subTest(verify=verify, limit=limit),
                    patch.object(policy, "REVIEW_PAGE_LIMIT", limit),
                    self.assertRaises(policy.Ineligible),
                ):
                    self.probe(verify=verify, inspect=not verify)

        now, timeouts = [0.0], []

        def delayed(path, *, repository=REPO, **kwargs):
            if path.startswith(self.review):
                timeouts.append(kwargs.get("timeout"))
                now[0] += 2.0
            return self.read(path, repository=repository, **kwargs)

        with (
            patch.object(policy, "REVIEW_READ_SECONDS", 7),
            patch.object(policy, "time") as clock,
            patch.object(policy, "api", delayed),
            self.assertRaises(policy.Ineligible),
        ):
            clock.monotonic.side_effect = lambda: now[0]
            self.probe(verify=True)
        self.assertEqual(timeouts, [7, 5, 3, 1])

    def test_log_deadline_kills_and_reaps_stalled_partial_downloads(self):
        self.provider_failure()
        # The child stalls until stdin closes, with a bounded fallback. Simulate
        # an interval timer firing while the monotonic clock is still one tick
        # short of the nominal deadline, as can happen on a Windows runner.
        for job in (self.rescan_jobs["jobs"][1], self.job):
            with (
                self.subTest(conclusion=job["conclusion"]),
                subprocess.Popen(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        "-c",
                        "import sys,threading,os; threading.Timer(5, os._exit, (2,)).start(); "
                        "sys.stdout.buffer.write(b'!partial'); sys.stdout.flush(); sys.stdin.buffer.read(1)",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                ) as child,
            ):
                try:
                    self.assertEqual(child.stdout.read(1), b"!")
                    with (
                        patch.object(policy, "LOG_TIMEOUT", 0.1),
                        patch.object(policy, "time") as clock,
                        patch.object(subprocess, "Popen", return_value=child),
                        self.assertRaisesRegex(policy.Ineligible, "timed out"),
                    ):
                        clock.monotonic.return_value = 42.0
                        self.read_outcome(SLUG, job)
                    self.assertIsNotNone(child.returncode)
                    self.assertNotEqual(child.returncode, 0)
                    self.assertTrue(child.stdout.closed)
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.wait()

    def test_numbered_success_step_allows_only_one_exact_runner_finish_line(self):
        self.provider_failure()
        job = self.rescan_jobs["jobs"][1]
        stamp = b"\n2026-12-15T00:04:31.1234567Z "
        finish = stamp + b"##[debug]Finishing: Run ReviewSensei v6 review"
        log = self.rescan_log
        self.rescan_log = log + finish
        self.assertEqual(self.probe(verify=True), "approved")
        self.assertEqual(self.probe(), "conditional")
        with self.assertRaises(policy.Ineligible):
            policy.review_step_outcome(
                self.attempt_archive(finish.lstrip() + b"\n" + log), job
            )
        for trailer in (
            stamp + b"##[debug]Finishing: different step",
            stamp + b"##[debug]Finishing: Run ReviewSensei v6 review extra",
            finish + finish,
            finish + stamp + b"trailing output",
            stamp + b"trailing output" + finish,
            finish.replace(b"00:04:31", b"00:06:00"),
            finish + b"\n" + log,
        ):
            with (
                self.subTest(trailer=trailer[:48]),
                self.assertRaises(policy.Ineligible),
            ):
                policy.review_step_outcome(self.attempt_archive(log + trailer), job)

    def test_whole_job_log_cannot_authenticate_an_upload_boundary(self):
        self.provider_failure()
        job = self.rescan_jobs["jobs"][1]
        job["steps"][8].update(
            status="completed",
            conclusion="success",
            started_at=job["steps"][6]["completed_at"],
        )
        header = (
            b"\n2026-12-15T00:05:00.1234567Z ##[group]Run actions/upload-artifact@"
            + b"a" * 40
        )
        for count in (1, 2):
            with self.subTest(headers=count), self.assertRaises(policy.Ineligible):
                policy.terminal_outcome(self.rescan_log + header * count, job)

    def test_original_hold_must_come_from_the_numbered_failed_step(self):
        self.provider_failure()
        hold = self.log_bytes
        unrelated = b"2026-12-15T00:00:00.1234567Z unrelated output"
        path = f"repos/{SLUG}/actions/runs/21/attempts/1/logs"

        def download(command, **kwargs):
            data = archive if command[-1] == path else combined
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = io.BytesIO(data)
            child.wait.return_value = 0
            return child

        for valid in (False, True):
            failed, adjacent = (hold, unrelated) if valid else (unrelated, hold)
            archive = self.attempt_archive(failed, adjacent)
            combined = failed + b"\n" + adjacent
            with (
                self.subTest(valid=valid),
                patch.object(subprocess, "Popen", side_effect=download) as popen,
            ):
                if valid:
                    self.assertEqual(
                        self.read_outcome(SLUG, self.job)["diagnostic"],
                        "v6_batch_partial:provider_failed",
                    )
                else:
                    with self.assertRaises(policy.Ineligible):
                        self.read_outcome(SLUG, self.job)
                self.assertEqual(popen.call_args.args[0][-1], path)

    def test_only_the_numbered_step_can_supply_the_terminal_receipt(self):
        self.provider_failure()
        job = self.rescan_jobs["jobs"][1]
        job["steps"][8].update(
            status="completed",
            conclusion="success",
            started_at=job["steps"][6]["completed_at"],
        )
        receipt = self.rescan_bytes(self.rescan_outcome, at="00:05:00")
        header = (
            b"2026-12-15T00:05:00.1234567Z ##[group]Run actions/upload-artifact@"
            + b"a" * 40
        )
        self.rescan_log = receipt
        self.post_step_log = header + b"\n" + receipt
        self.assertEqual(json.loads(self.probe(inspect=True))["rescan_run"], 41)
        self.assertEqual(self.probe(verify=True), "approved")
        valid = self.attempt_archive(receipt, self.post_step_log)
        with patch.object(subprocess, "Popen") as popen:
            process = popen.return_value.__enter__.return_value
            process.stdout = io.BytesIO(valid)
            process.wait.return_value = 0
            self.assertEqual(self.read_outcome(SLUG, job), self.rescan_outcome)
            self.assertEqual(
                popen.call_args.args[0][-1],
                f"repos/{SLUG}/actions/runs/41/attempts/1/logs",
            )
        with self.assertWarns(UserWarning):
            duplicate = self.attempt_archive(receipt, duplicate=True)
        for archive in (
            b"",
            b"not a zip",
            valid[:-16],
            duplicate,
            self.attempt_archive(receipt, index=9),
            self.attempt_archive(b"other output", receipt),
            self.attempt_archive(receipt + b"\n" + header, header),
            self.attempt_archive(receipt + b"\nnot timestamped"),
            self.attempt_archive(
                receipt + b"\n2026-12-15T00:05:01.0000000Z later output"
            ),
            self.attempt_archive(receipt + b"\n" + receipt),
        ):
            with self.subTest(size=len(archive)), self.assertRaises(policy.Ineligible):
                policy.review_step_outcome(archive, job)
        for limit in ("MAX_ATTEMPT_ARCHIVE", "MAX_REVIEW_STEP"):
            with patch.object(policy, limit, 32), self.assertRaises(policy.Ineligible):
                policy.review_step_outcome(valid, job)
        for changes in ({"number": False}, {"number": 1}, {"status": "in_progress"}):
            with (
                patch.dict(job["steps"][6], changes),
                self.assertRaises(policy.Ineligible),
            ):
                policy.review_step_outcome(valid, job)
        with (
            patch.dict(job["steps"][8], number=8),
            self.assertRaises(policy.Ineligible),
        ):
            policy.review_step_outcome(valid, job)

    def test_one_request_limit_covers_every_search_archive_and_closing_read(self):
        self.provider_failure()
        for verify in (False, True):
            self.reads.clear()
            self.log.reset_mock()
            self.probe(verify=verify, inspect=not verify)
            self.assertEqual(self.log.call_count, 2)
            # Each log endpoint returns a redirect to the download.
            cost = len(self.reads) + 2 * self.log.call_count
            for limit in (1, cost // 2, cost - 1, cost):
                with self.subTest(verify=verify, limit=limit):
                    self.reads.clear()
                    self.log.reset_mock()
                    if limit == cost:
                        self.probe(
                            verify=verify, inspect=not verify, request_limit=limit
                        )
                    else:
                        with self.assertRaisesRegex(policy.Ineligible, "request limit"):
                            self.probe(
                                verify=verify, inspect=not verify, request_limit=limit
                            )
                    self.assertLessEqual(
                        len(self.reads) + 2 * self.log.call_count, limit
                    )
        for bad in (True, 0, -1, None, 5.5):
            self.reads.clear()
            with self.subTest(bad=bad), self.assertRaises(policy.Ineligible):
                self.probe(verify=True, request_limit=bad)
            self.assertFalse(self.reads)

    def seed_parent_environment(self):
        self.parent_only = {
            "OPENAI_API_KEY": "fixture-provider",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture-oidc",
            "GH_DEBUG": "api",
        }
        self.enterContext(patch.dict(os.environ, self.parent_only))

    def assert_download_environment(self, env):
        for name, value in self.parent_only.items():
            self.assertEqual(os.environ[name], value)
            self.assertNotIn(name, env)
        self.assertEqual(env["GH_TOKEN"], os.environ["GITHUB_TOKEN"])
        self.assertLessEqual(set(env), {"PATH", "SYSTEMROOT", "GH_TOKEN"})

    def test_installed_metadata_uses_one_get_and_refuses_redirects(self):
        self.seed_parent_environment()
        sent = []

        def connect(connection):
            sock = connection.sock = MagicMock()
            sock.sendall.side_effect = lambda data: sent.append((connection.host, data))
            sock.makefile.return_value = io.BytesIO(response)

        def download(command, **kwargs):
            self.assert_download_environment(kwargs["env"])
            self.assertEqual(
                command[:5], [sys.executable, "-I", "-B", policy.__file__, "--metadata"]
            )
            self.assertEqual(command[-1], f"repos/{SLUG}")
            sink = io.BytesIO()
            code = 0
            try:
                with patch.dict(os.environ, kwargs["env"], clear=True):
                    policy.download_metadata(command[-1], sink)
            except policy.Ineligible:
                code = 1
            if response.endswith(b"\r\n\r\n{}"):
                # Valid JSON is still a partial response when the child rejects
                # the declared length. The parent must check the exit code.
                self.assertEqual(sink.getvalue(), b"{}")
                self.assertEqual(code, 1)
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = io.BytesIO(sink.getvalue())
            child.wait.return_value = code
            return child

        for response, ok in (
            (
                b"HTTP/1.1 301 Moved\r\nLocation: https://api.github.com/repos/other/name\r\n\r\n",
                False,
            ),
            (b"HTTP/1.1 503 Busy\r\n\r\n", False),
            (b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{"id":1} ', False),
            (b'HTTP/1.1 200 OK\r\n\r\n{"id":1} ', False),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n{}", False),
            (
                b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{"id":1}\r\n1\r\n \r\n0\r\n\r\n',
                False,
            ),
            (b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n{"id":1}', True),
        ):
            sent.clear()
            requests = policy.RecoveryRequests(1)
            with (
                self.subTest(status=response[:12]),
                patch.dict(os.environ, GITHUB_TOKEN="fixture-only"),
                patch.object(policy, "api", self.live_api),
                patch.object(policy, "MAX_METADATA_BYTES", 8),
                patch.object(policy, "CHUNK_BYTES", 4),
                patch.object(subprocess, "Popen", side_effect=download),
                patch.object(http.client.HTTPSConnection, "connect", connect),
            ):
                if ok:
                    self.assertEqual(requests.read("", repository=SLUG), {"id": 1})
                else:
                    with self.assertRaisesRegex(
                        policy.Ineligible, "Metadata could not be read"
                    ):
                        requests.read("", repository=SLUG)
                with self.assertRaisesRegex(policy.Ineligible, "request limit"):
                    requests.read("", repository=SLUG)
                self.assertEqual(requests.spent, 1)
                self.assertEqual([host for host, _ in sent], ["api.github.com"])
                self.assertTrue(
                    sent[0][1].startswith(f"GET /repos/{SLUG} HTTP/1.1".encode())
                )

    def test_inspection_without_a_bounded_transport_stops_before_dispatch(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(subprocess, "Popen") as child,
        ):
            with self.assertRaisesRegex(policy.Ineligible, "bounded"):
                self.live_api("", repository=SLUG)
            with self.assertRaisesRegex(policy.Ineligible, "bounded"):
                self.read_outcome(SLUG, self.job)
            child.assert_not_called()

    def test_metadata_pipe_is_bounded_before_decoding_in_both_modes(self):
        for env in ({"GH_TOKEN": WORKFLOW_FIXTURE}, {"GITHUB_TOKEN": WORKFLOW_FIXTURE}):
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout.read.side_effect = io.BytesIO(b'{"id":1}' + b" " * 50).read
            child.poll.return_value = None
            with (
                self.subTest(installed=bool(env)),
                patch.dict(os.environ, env, clear=True),
                patch.object(policy, "MAX_METADATA_BYTES", 8),
                patch.object(subprocess, "Popen", return_value=child) as start,
                patch.object(
                    policy.json, "loads", side_effect=AssertionError("oversized JSON")
                ),
                self.assertRaisesRegex(policy.Ineligible, "size limit"),
            ):
                self.live_api("", repository=SLUG)
            self.assertEqual(start.call_args.args[0][0], sys.executable)
            child.stdout.read.assert_called_once_with(9)
            child.kill.assert_called_once()
            child.wait.assert_called_once()

    def test_archive_transport_cannot_spend_a_third_request_on_retry(self):
        self.seed_parent_environment()
        self.provider_failure()
        operation = WorkflowOperation(HEAD, "review", lambda: None, base_sha=BASE)
        config = self.t / ".reviewsensei.yml"
        sent, connections = [], []
        location = b"https://logs.blob.core.windows.net/run/archive?fixture=only"
        redirect = b"HTTP/1.1 302 Found\r\nLocation: " + location + b"\r\n\r\n"

        def connect(connection):
            # Count even a connection whose response fixture is exhausted.
            connections.append(connection.host)
            sock = connection.sock = MagicMock()
            sock.sendall.side_effect = lambda data: sent.append((connection.host, data))
            sock.makefile.return_value = io.BytesIO(responses.pop(0))

        def download(command, **kwargs):
            self.assert_download_environment(kwargs["env"])
            self.assertEqual(command[:4], [sys.executable, "-I", "-B", policy.__file__])
            self.assertEqual(
                command[-1], f"repos/{SLUG}/actions/runs/21/attempts/1/logs"
            )
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = io.BytesIO()
            with patch.dict(os.environ, kwargs["env"], clear=True):
                try:
                    policy.download_log(command[-1], child.stdout)
                except policy.Ineligible:
                    child.wait.return_value = 1
                else:
                    child.wait.return_value = 0
            child.stdout.seek(0)
            return child

        # Find the exact share required to reach the first archive.
        before = []

        def stop(*_):
            before.append(len(self.reads))
            raise policy.Ineligible("boundary")

        with (
            patch.object(policy, "read_job_outcome", stop),
            self.assertRaisesRegex(ReviewInputError, "boundary"),
        ):
            self.cli("pull_request", operation)
        reserved = 2 * runner.EVENT_READ_ATTEMPTS + before[0]
        for extra, response in (
            (1, redirect),
            (2, redirect),
            (2, b"HTTP/1.1 503 Busy\r\n\r\n"),
        ):
            responses = [redirect, response]
            sent.clear()
            connections.clear()
            self.reads.clear()
            config.write_text(f"schema: 1\napi_request_limit: {reserved + extra}\n")
            with (
                self.subTest(extra=extra, response=response[:12]),
                patch.object(policy, "read_job_outcome", self.read_outcome),
                patch.object(subprocess, "Popen", side_effect=download),
                patch.object(http.client.HTTPSConnection, "connect", connect),
                patch.object(
                    runner, "run_v6_pilot", side_effect=AssertionError("model")
                ),
                patch.object(
                    runner, "V6CoordinatorClient", side_effect=AssertionError("lease")
                ),
                self.assertRaises(ReviewInputError),
            ):
                self.cli("pull_request", operation)
            self.assertEqual(len(self.reads), before[0])
            self.assertEqual(
                connections,
                [] if extra == 1 else ["api.github.com", "logs.blob.core.windows.net"],
            )
            if extra == 1:
                self.assertEqual(sent, [])
                continue
            self.assertEqual(
                [host for host, _ in sent],
                ["api.github.com", "logs.blob.core.windows.net"],
            )
            self.assertIn(
                b"Authorization: Bearer " + WORKFLOW_FIXTURE.encode(), sent[0][1]
            )
            self.assertNotIn(b"Authorization:", sent[1][1])
            self.assertTrue(
                sent[1][1].startswith(b"GET /run/archive?fixture=only HTTP/1.1")
            )
            self.assertFalse((self.t / "cli.json").exists())

        # A successful pair returns exactly the archived review step. The
        # same path rejects an incomplete stream or an unrelated destination.
        archive = self.attempt_archive(self.log_bytes)
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            self.assertIsNone(zf.testzip())
        body = (
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(archive)}\r\n\r\n".encode()
            + archive
        )
        short = (
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(archive) + 1}\r\n\r\n".encode()
            + archive
        )
        exits = []

        def tracked_download(command, **kwargs):
            child = download(command, **kwargs)
            exits.append(child.wait.return_value)
            return child

        with (
            patch.dict(os.environ, GITHUB_TOKEN="fixture-only"),
            patch.object(subprocess, "Popen", side_effect=tracked_download),
            patch.object(http.client.HTTPSConnection, "connect", connect),
        ):
            for first, second, count, expected_exit in (
                (redirect, body, 2, [0]),
                (redirect, body[:-1], 2, [1]),
                (redirect, short, 2, [1]),
                (
                    redirect.replace(b".windows.net/", b".windows.net.invalid/"),
                    body,
                    1,
                    [1],
                ),
            ):
                responses = [first, second]
                sent.clear()
                connections.clear()
                exits.clear()
                if first == redirect and second == body:
                    self.assertEqual(
                        self.read_outcome(SLUG, self.job), self.original_outcome
                    )
                else:
                    with self.assertRaises(policy.Ineligible):
                        self.read_outcome(SLUG, self.job)
                self.assertEqual(exits, expected_exit)
                self.assertEqual(len(sent), count)
                self.assertEqual(len(connections), count)

    def test_historical_step_text_is_not_proof(self):
        self.legacy()
        for evidence in (
            b"v6_published_verdict_unverified",
            terminal(dict(self.history, lease_released=False)),
            terminal(self.history) + b"\n" + terminal(self.history),
            terminal(self.history).replace(b"{\n", b"garbage\n"),
            terminal(self.history).replace(b".1234567Z ", b".1234567Z bogus "),
        ):
            self.log_bytes = evidence
            with (
                self.subTest(case=evidence),
                self.assertRaises((policy.Ineligible, ValueError)),
            ):
                self.probe(verify=True)

    def test_terminal_recorder_boundaries_nested_json_and_ambiguous_roots(self):
        nested = dict(self.history, details=[{"a": [1, {"b": 2}]}])
        self.assertEqual(
            policy.terminal_outcome(terminal(nested), self.job, step_scoped=True),
            nested,
        )
        for label, raw, job in (
            ("oversize", terminal(dict(self.history, details="x" * 17000)), self.job),
            (
                "trailing garbage",
                terminal(nested).replace(
                    b"##[error]", b"more\n" + SUMMARY.encode() + b"##[error]"
                ),
                self.job,
            ),
            ("missing step", terminal(nested), {"steps": [{"name": "_input"}]}),
        ):
            with (
                self.subTest(case=label),
                self.assertRaises((policy.Ineligible, ValueError)),
            ):
                policy.terminal_outcome(raw, job, step_scoped=True)

    def test_parser_requires_one_complete_v6_result_immediately_adjacent_to_exit(self):
        exit_line = (SUMMARY + "##[error]Process completed with exit code 1.").encode()
        unrelated = terminal(
            {"fixture": "old or stray JSON, not the terminal result"}
        ).removesuffix(exit_line)
        valid = terminal(self.history)
        for prefix in (unrelated, (SUMMARY + "{\n").encode()):
            self.assertEqual(
                policy.terminal_outcome(prefix + valid, self.job, step_scoped=True),
                self.history,
            )
        with self.assertRaises(policy.Ineligible):
            policy.terminal_outcome(
                valid.removesuffix(exit_line) + valid, self.job, step_scoped=True
            )

    def test_unrelated_long_log_and_long_post_job_cleanup_do_not_hide_verdict(self):
        import itertools

        outside = b"2026-12-15T01:00:00.1234567Z "
        large = outside + b"x" * (9 * 1024 * 1024) + b"\n"
        lines = itertools.chain(
            policy.job_lines(io.BytesIO(large)),
            policy.job_lines(io.BytesIO(terminal(self.history) + b"\n")),
            policy.job_lines(io.BytesIO(large)),
        )
        self.assertEqual(
            policy.terminal_outcome(lines, self.job, step_scoped=True), self.history
        )
        raw = (
            terminal(dict(self.history, details="x" * (2 * policy.CHUNK_BYTES))) + b"\n"
        )
        with self.assertRaises((policy.Ineligible, ValueError)):
            policy.terminal_outcome(
                policy.job_lines(io.BytesIO(raw)), self.job, step_scoped=True
            )

    def test_expanded_step_limit_also_preserves_only_a_bound_ordinary_retry(self):
        self._large_log_human_retry(expanded=True)

    def test_large_archive_only_allows_a_bound_ordinary_human_retry(self):
        self._large_log_human_retry(expanded=False)

    def _large_log_human_retry(self, *, expanded):
        archive_path = f"repos/{SLUG}/actions/runs/21/attempts/1/logs"
        job_path = f"repos/{SLUG}/actions/jobs/32/logs"
        earlier = "2026-12-14T23:59:59Z"
        for step in self.job["steps"][:6]:
            step.update(started_at=earlier, completed_at=earlier, status="completed")
        binding = policy.attestation(RID, 7, HEAD, BASE, 21)
        ordinary = self.ordinary_failure()
        paths = []

        job_exit = 0

        def download(command, **kwargs):
            paths.append(command[-1])
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = io.BytesIO(
                archive if command[-1] == archive_path else job_log
            )
            child.wait.return_value = job_exit if command[-1] == job_path else 0
            return child

        limit = len(self.attempt_archive(terminal(ordinary)))
        prefix = b"unrelated output\n" * 2048
        if expanded:
            job_log = prefix + terminal(ordinary)
            archive = self.attempt_archive(job_log)
            limit_name = "MAX_REVIEW_STEP"
            self.assertLess(len(archive), policy.MAX_ATTEMPT_ARCHIVE)
            self.assertGreater(len(job_log), limit)
        else:
            job_log = terminal(ordinary)
            archive = self.attempt_archive(job_log, prefix)
            limit_name = "MAX_ATTEMPT_ARCHIVE"
            self.assertGreater(len(archive), limit)
        with (
            patch.object(policy, limit_name, limit),
            patch.object(policy, "read_job_outcome", self.read_outcome),
            patch.object(subprocess, "Popen", side_effect=download),
        ):
            self.reads.clear()
            self.assertEqual(self.probe(verify=True), "review")
            self.assertEqual(paths, [archive_path, job_path])
            full_cost = len(self.reads) + 4
            paths.clear()
            # One request short prevents the final live attempt and actor
            # check. Two short cannot reserve the whole-job download pair.
            with self.assertRaisesRegex(policy.Ineligible, "request limit"):
                self.probe(verify=True, request_limit=full_cost - 1)
            self.assertEqual(paths, [archive_path, job_path])
            paths.clear()
            with self.assertRaisesRegex(policy.Ineligible, "request limit"):
                self.probe(verify=True, request_limit=full_cost - 2)
            self.assertEqual(paths, [archive_path])
            job_exit = 1
            with self.assertRaisesRegex(policy.Ineligible, "could not be read"):
                self.probe(verify=True)
            self.assertEqual(paths[-2:], [archive_path, job_path])
            job_exit = 0
            # A complete record from an earlier step cannot classify this
            # review. The review interval itself has no terminal record.
            job_log = (
                terminal(ordinary).replace(
                    SUMMARY.encode(), b"2026-12-14T23:59:59.1234567Z "
                )
                + b"\n"
                + SUMMARY.encode()
                + b"review step has no result"
            )
            with self.assertRaises(policy.Ineligible):
                self.probe(verify=True)
            self.assertEqual(paths[-2:], [archive_path, job_path])
            for rejected in (
                dict(self.history, consumer_retry_binding=binding),
                dict(ordinary, diagnostic="provider_failed"),
                dict(ordinary, blocker="v6_batch_unverified:provider_failed"),
                dict(ordinary, coordinator_state="RECONCILING", lease_released=False),
                dict(ordinary, approval_review_id=83),
                dict(ordinary, github_effect_id=42),
                dict(ordinary, receipt_record_id="receipt:1"),
                dict(ordinary, post_delivery_diagnostics=["write_unconfirmed"]),
                dict(ordinary, operation_model_calls_total=1),
                dict(ordinary, diagnostic=""),
                dict(ordinary, consumer_retry_binding=dict(binding, pr=99)),
                dict(ordinary, consumer_provider_retry_version=1),
            ):
                job_log = terminal(rejected)
                with self.assertRaises(policy.Ineligible):
                    self.probe(verify=True)
            job_log = terminal(ordinary)
            with (
                patch.dict(self.job["steps"][5], status="in_progress"),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=True)
            with (
                patch.dict(self.job["steps"][5], completed_at=TIME),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=True)
            paths.clear()
            with self.assertRaises(policy.Ineligible):
                self.probe(inspect=True)
            with (
                patch.dict(self.current, triggering_actor=BOT),
                patch.dict(os.environ, TRIGGERING_ACTOR=BOT["login"]),
                self.assertRaises(policy.Ineligible),
            ):
                self.probe(verify=True)
            self.assertEqual(paths, [archive_path, archive_path])

    def test_gh_subprocess_does_not_receive_provider_or_oidc_credentials(self):
        with patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "test-read",
                "OPENAI_API_KEY": "not-forwarded",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "not-forwarded",
                "GH_DEBUG": "api",
            },
        ):
            env = policy.gh_env()
            self.assertEqual(env["GH_TOKEN"], "test-read")
            self.assertFalse(
                set(env)
                & {"OPENAI_API_KEY", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GH_DEBUG"}
            )
