"""Synthetic review-input transport contracts for the installed v6 runner."""

from __future__ import annotations

import hashlib
import io
import json
import unittest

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
    ReviewJSONReader,
    complete_tree_entries,
    read_git_blob,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.errors import ReviewInputError


class FragmentedBody(io.BytesIO):
    def read(self, size: int = -1) -> bytes:
        if not 0 <= size <= CHUNK_BYTES:
            raise AssertionError(f"unbounded read of {size} bytes")
        return super().read(min(size, 997))


class ReviewReadTests(unittest.TestCase):
    def test_whole_records_survive_chunk_and_page_boundaries(self) -> None:
        rows = [{"id": n, "body": "β" * 6000} for n in range(1, 53)]
        wire = json.dumps(rows, ensure_ascii=False).encode()
        self.assertGreater(len(wire), 512 * 1024)
        reader = ReviewJSONReader()
        records = reader.read(FragmentedBody(wire), str(len(wire)))
        # A later page can share scratch space without changing earlier evidence.
        reader.read(FragmentedBody(b'[{"id":53}]'), None)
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

    def test_large_raw_object_without_length_verifies_bytes_at_eof(self) -> None:
        raw = ("a" * (512 * 1024) + "変更\n").encode()
        for content in (raw, raw + b"\0"):
            sha = hashlib.sha1(
                f"blob {len(content)}\0".encode() + content, usedforsecurity=False
            ).hexdigest()
            result = read_git_blob(FragmentedBody(content), None, sha)
            self.assertEqual(
                result.text, None if b"\0" in content else content.decode()
            )
            with self.assertRaises(ReviewInputError):
                read_git_blob(FragmentedBody(content[:-1]), None, sha)
            with self.assertRaises(ReviewInputError):
                read_git_blob(FragmentedBody(content), str(len(content) + 1), sha)

    def test_declared_truncation_or_incomplete_tree_entry_cannot_be_used(self) -> None:
        item = {"path": "file", "type": "blob", "mode": "100644", "sha": "a" * 40}
        for body in (
            {"truncated": True, "tree": [item]},
            {"tree": [item]},
            {"truncated": False, "tree": [item, {}]},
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
        response = FragmentedBody(wire)
        response.headers = {"Content-Length": str(len(wire))}  # type: ignore[attr-defined]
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
