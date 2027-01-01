"""Synthetic review-input transport contracts for the installed v6 runner."""

from __future__ import annotations

import gc
import hashlib
import io
import json
import tempfile
import unittest
from unittest.mock import Mock, patch

import ijson
from review_sensei_github.errors import (
    GitHubHTTPRateLimitError,
    GitHubResponseTooLargeError,
)
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_pagination import (
    NoProgressGuard,
    StabilityVerifiedPaginator,
)
from review_sensei_github.v6_pilot_runner import UrllibGitHubTransport
from review_sensei_github.v6_recovery_ledger import canonical_sha256
from review_sensei_github.v6_review_reads import (
    CHUNK_BYTES,
    RAW_BLOB_MEDIA,
    ReviewJSONReader,
    complete_tree_entries,
    read_git_blob,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.errors import ReviewInputError


class FragmentedBody(io.BytesIO):
    status = 200

    def __init__(self, data: bytes, **headers: str) -> None:
        super().__init__(data)
        self.headers = headers

    def read(self, size: int = -1) -> bytes:
        if not 0 <= size <= CHUNK_BYTES:
            raise AssertionError(f"unbounded read of {size} bytes")
        return super().read(min(size, 997))


class ReviewReadTests(unittest.TestCase):
    def test_nested_evidence_is_isolated_and_scratch_lives_with_its_records(
        self,
    ) -> None:
        rows = [
            {"user": {"login": "fixture"}, "labels": [{"name": "ready"}]},
            {"id": 2},
        ]
        reader = ReviewJSONReader()
        with (
            tempfile.TemporaryFile() as scratch,
            patch("tempfile.TemporaryFile", return_value=scratch),
        ):
            records = reader.read(FragmentedBody(json.dumps(rows).encode()), None)
            first = records[0]
            first["user"]["login"] = "changed"
            first["labels"][0]["name"] = "changed"
            self.assertEqual(canonical_sha256(first), canonical_sha256(rows[0]))
            self.assertEqual(records[1]["id"], 2)
            del records
            self.assertFalse(scratch.closed)
            self.assertEqual(dict(first), rows[0])
            del first
            gc.collect()
            self.assertTrue(scratch.closed)

    def test_whole_records_survive_chunk_and_page_boundaries(self) -> None:
        rows = [{"id": n, "body": "β" * 6000} for n in range(1, 53)]
        wire = json.dumps(rows, ensure_ascii=False).encode()
        self.assertGreater(len(wire), 512 * 1024)
        reader = ReviewJSONReader()
        records = reader.read(FragmentedBody(wire), str(len(wire)))
        # A later page can share scratch space without changing earlier evidence.
        self.assertEqual(records[0]["id"], 1)
        next_page = reader.read(FragmentedBody(b'[{"id":53}]'), None)
        self.assertEqual(dict(next_page[0]), {"id": 53})
        self.assertEqual(
            [canonical_sha256(row) for row in records],
            [canonical_sha256(row) for row in rows],
        )

    def test_incomplete_and_malformed_streams_yield_no_page(self) -> None:
        valid = b'[{"id":1}]'
        for wire, length in (
            (valid[:-1], None),
            (valid + b"null", None),
            (valid, "12"),
            (b'[{"id":"\xff"}]', None),
            (b"", None),
        ):
            with (
                self.subTest(length=length, wire=wire),
                self.assertRaises(ReviewInputError) as raised,
            ):
                ReviewJSONReader().read(FragmentedBody(wire), length)
            self.assertEqual(
                raised.exception.diagnostic, "v6_github_response_incomplete"
            )

    def test_missing_array_end_is_detected_even_with_exact_http_length(self) -> None:
        valid = b'[{"id":1}]'
        reader = ReviewJSONReader()
        self.assertEqual(
            reader.read(FragmentedBody(valid), str(len(valid)))[0]["id"], 1
        )
        unfinished = valid[:-1]
        with self.assertRaises(ReviewInputError) as invalid_json:
            reader.read(FragmentedBody(unfinished), str(len(unfinished)))
        self.assertIsInstance(invalid_json.exception.__cause__, ijson.JSONError)
        # A valid document with a short HTTP body fails the separate framing check.
        with self.assertRaises(ReviewInputError) as short_body:
            reader.read(FragmentedBody(valid), str(len(valid) + 1))
        self.assertIsNone(short_body.exception.__cause__)

    def test_raw_blobs_verify_exact_bytes_with_or_without_a_length(self) -> None:
        raw = ("a" * (512 * 1024) + "変更\n").encode()
        for content, expected in (
            (b"", ""),
            (raw, raw.decode()),
            (raw + b"\0", None),
            (raw + b"\xe2\x82", None),
        ):
            sha = hashlib.sha1(
                f"blob {len(content)}\0".encode() + content, usedforsecurity=False
            ).hexdigest()
            for length in (str(len(content)), None):
                result = read_git_blob(FragmentedBody(content), length, sha)
                self.assertEqual(result.text, expected)
                with self.assertRaises(ReviewInputError):
                    read_git_blob(FragmentedBody(content), length, "0" * 40)
            with self.assertRaises(ReviewInputError):
                read_git_blob(FragmentedBody(content), str(len(content) + 1), sha)

    def test_declared_truncation_or_incomplete_tree_entry_cannot_be_used(self) -> None:
        item = {"path": "file", "type": "blob", "mode": "100644", "sha": "a" * 40}
        self.assertEqual(
            list(complete_tree_entries({"truncated": False, "tree": [item]})),
            [("file", "a" * 40, "100644", "blob")],
        )
        for body in (
            {"truncated": True, "tree": [item]},
            {"truncated": None, "tree": [item]},
            {"tree": [item]},
            {"truncated": False, "tree": [item, {}]},
            {
                "truncated": False,
                "tree": [{k: v for k, v in item.items() if k != "mode"}],
            },
        ):
            with self.subTest(body=body), self.assertRaises(ReviewInputError):
                list(complete_tree_entries(body))

    def test_app_responses_writes_and_optional_diff_stay_bounded(self) -> None:
        for endpoint, method, accept in (
            ("broker_pr_binding_fence", "GET", "application/json"),
            ("pr_review_publish", "POST", "application/json"),
            ("pr_compare", "GET", "application/vnd.github.v3.diff"),
        ):
            with self.subTest(endpoint=endpoint):
                response = io.BytesIO(b"x" * (512 * 1024 + 1))
                response.headers = {}  # type: ignore[attr-defined]
                transport = UrllibGitHubTransport(
                    token="fixture", opener=lambda *a, **kw: response
                )
                client = DualCredentialGitHubClient(
                    workflow_token_transport=transport, broker_app_transport=transport
                )
                with self.assertRaises(GitHubResponseTooLargeError):
                    client.execute(
                        endpoint,
                        method=method,
                        path="/repos/o/r/pulls/1",
                        headers={"Accept": accept},
                        event=GitHubEventKind.PULL_REQUEST,
                        visibility=RepositoryVisibility.PUBLIC,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES
                        | {"pull-requests: write"},
                    )

    def test_large_graphql_data_cannot_hide_a_late_rate_limit(self) -> None:
        wire = json.dumps(
            {
                "data": {
                    "connection": {"nodes": [{"id": "n", "body": "x" * (520 * 1024)}]}
                },
                "errors": [
                    {"type": "RATE_LIMITED", "message": "API rate limit exceeded"}
                ],
            }
        ).encode()
        response = FragmentedBody(
            wire,
            **{
                "Content-Length": str(len(wire)),
                "Content-Type": "application/graphql-response+json",
            },
        )
        transport = UrllibGitHubTransport(
            token="fixture", opener=lambda *a, **kw: response
        )
        client = DualCredentialGitHubClient(
            workflow_token_transport=transport, broker_app_transport=transport
        )
        with self.assertRaises(GitHubHTTPRateLimitError):
            client.execute(
                "graphql_review_threads",
                method="POST",
                path="/graphql",
                is_graphql=True,
                body={"query": "query { viewer { login } }"},
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            )
        self.assertEqual(
            client.total_requests_for(CredentialKind.WORKFLOW_GITHUB_TOKEN), 1
        )

    def test_streamed_reads_check_the_negotiated_representation(self) -> None:
        raw = "line with CRLF\r\n変更".encode()
        sha = hashlib.sha1(
            f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
        ).hexdigest()
        path = f"/repos/o/r/git/blobs/{sha}?example=1"
        for header in (
            "application/octet-stream",
            "text/plain; charset=utf-8",
            RAW_BLOB_MEDIA,
        ):
            opener = Mock(return_value=FragmentedBody(raw, **{"Content-Type": header}))
            transport = UrllibGitHubTransport(token="fixture", opener=opener)
            client = DualCredentialGitHubClient(
                workflow_token_transport=transport, broker_app_transport=transport
            )
            response = client.execute(
                "git_blob",
                method="GET",
                path=path,
                headers={"accept": RAW_BLOB_MEDIA},
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                timeout_seconds=3,
            )
            self.assertEqual(response.body.text, raw.decode())
            request = opener.call_args.args[0]
            self.assertEqual((request.method, request.selector), ("GET", path))
            self.assertEqual(request.get_header("Accept"), RAW_BLOB_MEDIA)
            self.assertEqual(request.get_header("Accept-encoding"), "identity")
            self.assertEqual(opener.call_args.kwargs["timeout"], 3)

        for endpoint, target, headers, diagnostic in (
            (
                "pr_issue_comments",
                "/comments",
                {"content-type": "text/html"},
                "v6_github_response_media_type",
            ),
            ("pr_issue_comments", "/comments", {}, "v6_github_response_media_type"),
            (
                "git_blob",
                path,
                {
                    "content-type": "application/octet-stream",
                    "content-encoding": "gzip",
                },
                "v6_github_response_encoding",
            ),
            ("git_blob", "/repos/o/r/git/blobs/latest", {}, "v6_invalid_blob_sha"),
        ):
            with self.subTest(endpoint=endpoint, diagnostic=diagnostic):
                opener = Mock(return_value=FragmentedBody(b"[]", **headers))
                transport = UrllibGitHubTransport(token="fixture", opener=opener)
                with self.assertRaises(ReviewInputError) as raised:
                    transport.request_review_input(
                        endpoint,
                        "GET",
                        target,
                        headers={"Accept": RAW_BLOB_MEDIA}
                        if endpoint == "git_blob"
                        else {},
                    )
                self.assertEqual(raised.exception.diagnostic, diagnostic)
                if diagnostic == "v6_invalid_blob_sha":
                    opener.assert_not_called()

    def test_failed_pages_keep_their_http_status_and_cannot_supply_records(
        self,
    ) -> None:
        for status in (202, 204, 206):
            body = FragmentedBody(b"" if status == 204 else b"pending")
            body.status = status
            transport = UrllibGitHubTransport(
                token="fixture", opener=Mock(return_value=body)
            )
            self.assertEqual(
                transport.request_review_input("pr_issue_comments", "GET", "/comments"),
                (status, {}, None),
            )

        for scan in ("REST", "GraphQL"):
            server = Mock()
            server.request_review_input = None
            server.request.return_value = (502, {}, [])
            paginator = StabilityVerifiedPaginator(
                DualCredentialGitHubClient(
                    workflow_token_transport=server, broker_app_transport=server
                )
            )
            context = dict(
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                progress_guard=NoProgressGuard(
                    operation_id="fixture", recovery_phase="read"
                ),
            )
            with (
                self.subTest(scan=scan),
                self.assertRaisesRegex(ReviewInputError, "502") as failed,
            ):
                if scan == "REST":
                    paginator.scan_rest(
                        endpoint_id="pr_issue_comments", path="/comments", **context
                    )
                else:
                    paginator.scan_graphql(
                        query="query { viewer { login } }", **context
                    )
            self.assertEqual(failed.exception.diagnostic, "v6_github_response_status")
            server.request.assert_called_once()

    def test_server_refusal_shrinks_page_and_quota_stops_the_next_read(self) -> None:
        class Server:
            def __init__(self) -> None:
                self.paths: list[str] = []

            def request(self, method, path, **kwargs):
                self.paths.append(path)
                if len(self.paths) == 1:
                    return 413, {}, {"message": "Page too large"}
                return 429, {"Retry-After": "60"}, {"message": "Rate limit exceeded"}

        server = Server()
        client = DualCredentialGitHubClient(
            workflow_token_transport=server, broker_app_transport=server
        )
        with self.assertRaises(GitHubHTTPRateLimitError) as raised:
            StabilityVerifiedPaginator(client).scan_rest(
                endpoint_id="pr_issue_comments",
                path="/repos/o/r/issues/1/comments?per_page=100",
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                progress_guard=NoProgressGuard(
                    operation_id="fixture", recovery_phase="read"
                ),
            )
        self.assertEqual(raised.exception.retry_after_seconds, 60)
        self.assertEqual(len(server.paths), 2)
        self.assertIn("per_page=12", server.paths[1])
        self.assertEqual(
            client.total_requests_for(CredentialKind.WORKFLOW_GITHUB_TOKEN), 2
        )
        self.assertEqual(client.total_requests_for(CredentialKind.APP_BROKER), 0)

    def test_git_inventory_retries_transient_reads_but_not_rate_limits(self) -> None:
        from review_sensei_github.errors import GitHubHTTPTransientError
        from review_sensei_github.v6_fresh_analysis.git_inventory import (
            _execute_read_with_transient_retry,
        )
        from review_sensei_github.v6_fresh_analysis.models import (
            _ReadOnlyAppTransport,
        )

        class FlakyTransport:
            def __init__(self, outcomes):
                self._outcomes = list(outcomes)
                self.calls = 0

            def request(self, method, path, **kwargs):
                self.calls += 1
                outcome = self._outcomes.pop(0)
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome

        sleeps: list[float] = []
        sha = "a" * 40
        transport = FlakyTransport(
            [
                GitHubHTTPTransientError("GitHub HTTP request failed (URLError)"),
                GitHubHTTPTransientError("GitHub HTTP request failed (TimeoutError)"),
                (200, {}, {"content": "", "encoding": "utf-8"}),
            ]
        )
        client = DualCredentialGitHubClient(
            workflow_token_transport=transport,
            broker_app_transport=_ReadOnlyAppTransport(),
        )
        resp = _execute_read_with_transient_retry(
            client,
            "git_blob",
            path=f"/repos/o/r/git/blobs/{sha}",
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            clock=lambda: 100.0,
            sleep_fn=sleeps.append,
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(transport.calls, 3)
        self.assertEqual(sleeps, [0.25, 0.5])

        # Rate limits subclass GitHubHTTPTransientError and must never be retried here.
        rl_sleeps: list[float] = []
        rl_transport = FlakyTransport(
            [
                GitHubHTTPRateLimitError(
                    "rate limited",
                    credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN.value,
                    rate_limit_kind="secondary",
                    remaining=0,
                    reset_epoch=200,
                    resource="core",
                    http_status=429,
                    endpoint_id="git_blob",
                )
            ]
        )
        rl_client = DualCredentialGitHubClient(
            workflow_token_transport=rl_transport,
            broker_app_transport=_ReadOnlyAppTransport(),
        )
        with self.assertRaises(GitHubHTTPRateLimitError):
            _execute_read_with_transient_retry(
                rl_client,
                "git_blob",
                path=f"/repos/o/r/git/blobs/{sha}",
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                clock=lambda: 100.0,
                sleep_fn=rl_sleeps.append,
            )
        self.assertEqual(rl_transport.calls, 1)
        self.assertEqual(rl_sleeps, [])

        # Exhausting all 4 attempts re-raises GitHubHTTPTransientError.
        ex_sleeps: list[float] = []
        ex_transport = FlakyTransport(
            [
                GitHubHTTPTransientError("GitHub HTTP request failed (URLError)")
                for _ in range(4)
            ]
        )
        ex_client = DualCredentialGitHubClient(
            workflow_token_transport=ex_transport,
            broker_app_transport=_ReadOnlyAppTransport(),
        )
        with self.assertRaises(GitHubHTTPTransientError):
            _execute_read_with_transient_retry(
                ex_client,
                "git_blob",
                path=f"/repos/o/r/git/blobs/{sha}",
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                clock=lambda: 100.0,
                sleep_fn=ex_sleeps.append,
            )
        self.assertEqual(ex_transport.calls, 4)
        self.assertEqual(ex_sleeps, [0.25, 0.5, 1.0])

    def test_merge_base_fetch_cap_charges_transient_retry_attempts(self) -> None:
        from unittest.mock import patch

        from review_sensei_github.errors import GitHubHTTPTransientError
        from review_sensei_github.v6_fresh_analysis import git_inventory
        from review_sensei_github.v6_fresh_analysis.models import (
            V6FreshAnalysisError,
            _ReadOnlyAppTransport,
        )

        class FlakyTransport:
            def __init__(self) -> None:
                self.calls = 0

            def request(self, method, path, **kwargs):
                self.calls += 1
                if self.calls <= 2:
                    raise GitHubHTTPTransientError(
                        "GitHub HTTP request failed (URLError)"
                    )
                return (
                    200,
                    {},
                    {"parents": [], "committer": {"date": "2027-01-01T00:00:00Z"}},
                )

        transport = FlakyTransport()
        client = DualCredentialGitHubClient(
            workflow_token_transport=transport,
            broker_app_transport=_ReadOnlyAppTransport(),
        )
        with (
            patch.object(git_inventory, "_MAX_LCA_COMMIT_FETCHES", 2),
            patch.object(git_inventory.time, "sleep"),
            self.assertRaises(V6FreshAnalysisError) as raised,
        ):
            git_inventory._resolve_merge_base_via_git_commits(
                read_client=client,
                owner="o",
                repo="r",
                base_sha="a" * 40,
                head_sha="b" * 40,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                clock=lambda: 100.0,
            )
        self.assertEqual(
            raised.exception.diagnostic, "v6_merge_base_ancestry_incomplete"
        )
        self.assertEqual(transport.calls, 2)

    def test_finding_history_reads_retry_transient_errors_not_rate_limits(self) -> None:
        from unittest.mock import patch

        from review_sensei_github import v6_finding_history
        from review_sensei_github.errors import GitHubHTTPTransientError
        from review_sensei_github.v6_fresh_analysis.models import (
            _ReadOnlyAppTransport,
        )

        class FlakyTransport:
            def __init__(self, outcomes) -> None:
                self._outcomes = list(outcomes)
                self.calls = 0

            def request(self, method, path, **kwargs):
                self.calls += 1
                outcome = self._outcomes.pop(0)
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome

        # _scan_history_collection retries transient errors up to 3 times.
        scan_transport = FlakyTransport(
            [
                GitHubHTTPTransientError("URLError"),
                GitHubHTTPTransientError("TimeoutError"),
                (200, {}, [{"id": 1, "body": "ok"}]),
            ]
        )
        scan_client = DualCredentialGitHubClient(
            workflow_token_transport=scan_transport,
            broker_app_transport=_ReadOnlyAppTransport(),
        )
        with patch.object(v6_finding_history.time, "sleep") as sleep_mock:
            records = v6_finding_history._scan_history_collection(
                StabilityVerifiedPaginator(scan_client),
                endpoint_id="pr_issue_comments",
                path="/repos/o/r/issues/1/comments?per_page=100",
                operation_id="op-1",
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                now_epoch=100.0,
            )
        self.assertEqual(len(records), 1)
        self.assertEqual(scan_transport.calls, 3)
        self.assertEqual([c.args[0] for c in sleep_mock.call_args_list], [0.25, 0.5])

        # Rate limits must never be retried inside _execute_history_read_with_retry.
        rl_transport = FlakyTransport(
            [
                GitHubHTTPRateLimitError(
                    "rate limited",
                    credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN.value,
                    rate_limit_kind="secondary",
                    remaining=0,
                    reset_epoch=200,
                    resource="core",
                    http_status=429,
                    endpoint_id="git_blob",
                )
            ]
        )
        rl_client = DualCredentialGitHubClient(
            workflow_token_transport=rl_transport,
            broker_app_transport=_ReadOnlyAppTransport(),
        )
        with (
            patch.object(v6_finding_history.time, "sleep") as sleep_mock,
            self.assertRaises(GitHubHTTPRateLimitError),
        ):
            v6_finding_history._execute_history_read_with_retry(
                rl_client.execute,
                "git_blob",
                method="GET",
                path=f"/repos/o/r/git/blobs/{'a' * 40}",
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
                now_epoch=100.0,
            )
        self.assertEqual(rl_transport.calls, 1)
        sleep_mock.assert_not_called()

        # Exhausting all 4 attempts raises GitHubHTTPTransientError.
        ex_transport = FlakyTransport(
            [GitHubHTTPTransientError("URLError") for _ in range(4)]
        )
        ex_client = DualCredentialGitHubClient(
            workflow_token_transport=ex_transport,
            broker_app_transport=_ReadOnlyAppTransport(),
        )
        with (
            patch.object(v6_finding_history.time, "sleep"),
            self.assertRaises(GitHubHTTPTransientError),
        ):
            v6_finding_history._scan_history_collection(
                StabilityVerifiedPaginator(ex_client),
                endpoint_id="pr_issue_comments",
                path="/repos/o/r/issues/1/comments?per_page=100",
                operation_id="op-2",
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                now_epoch=100.0,
            )
        self.assertEqual(ex_transport.calls, 4)

        # _fetch_tree_blobs and _fetch_blob_text retry transient failures.
        tree_transport = FlakyTransport(
            [
                GitHubHTTPTransientError("URLError"),
                (
                    200,
                    {},
                    {
                        "truncated": False,
                        "tree": [
                            {
                                "path": "a.py",
                                "sha": "b" * 40,
                                "mode": "100644",
                                "type": "blob",
                            }
                        ],
                    },
                ),
            ]
        )
        tree_client = DualCredentialGitHubClient(
            workflow_token_transport=tree_transport,
            broker_app_transport=_ReadOnlyAppTransport(),
        )
        with patch.object(v6_finding_history.time, "sleep"):
            blobs = v6_finding_history._fetch_tree_blobs(
                read_client=tree_client,
                owner="o",
                repo="r",
                tree_ref="a" * 40,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                clock=lambda: 100.0,
            )
        self.assertEqual(blobs, {"a.py": ("b" * 40, "100644", "blob")})
        self.assertEqual(tree_transport.calls, 2)

        blob_transport = FlakyTransport(
            [
                GitHubHTTPTransientError("URLError"),
                (200, {}, {"content": "hello", "encoding": "utf-8"}),
            ]
        )
        blob_client = DualCredentialGitHubClient(
            workflow_token_transport=blob_transport,
            broker_app_transport=_ReadOnlyAppTransport(),
        )
        with patch.object(v6_finding_history.time, "sleep"):
            text = v6_finding_history._fetch_blob_text(
                read_client=blob_client,
                owner="o",
                repo="r",
                blob_sha="b" * 40,
                event=GitHubEventKind.PULL_REQUEST,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                clock=lambda: 100.0,
            )
        self.assertEqual(text, "hello")
        self.assertEqual(blob_transport.calls, 2)
