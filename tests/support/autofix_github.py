"""Synthetic PR with native v6 records. All IDs and routes are test values."""

from __future__ import annotations

import base64
import hashlib
from copy import deepcopy

from review_sensei_github.autofix_evidence import ReviewApp
from review_sensei_github.autofix_intake import CommentSource, GitHubReader
from review_sensei_github.v6_fresh_analysis import _review_result_to_unresolved_payload
from review_sensei_github.v6_recovery_engine import _effect_tag
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    format_v6_record_marker,
)

from review_sensei.autofix.admission import CodeIdentity, RepairScope
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult

API = "/repos/example/rules"
PR = API + "/pulls/42"
APP = ReviewApp(891, 617, "reviewsensei[bot]")
BOT = {
    "user": {"type": "Bot", "login": APP.login, "id": APP.bot_id},
    "performed_via_github_app": {"id": APP.app_id},
}
HUMAN = {"id": 99, "login": "human", "type": "User"}
ROUTE = CodeIdentity("codex", "synthetic-model", "f" * 64)
DATE = "2026-12-22T21:00:00Z"
CONFIG = b"schema: 1\nintegrations:\n  autofix:\n    enabled: true\n    mode: propose\n"


class History:
    def __init__(
        self,
        *,
        inline=True,
        status="complete",
        head="2" * 40,
        base="1" * 40,
        tree="3" * 40,
        blob="4" * 40,
        oracle="3" * 64,
        diff="4" * 64,
        policy=CONFIG,
        needs_human=False,
    ):
        self.calls = []
        self.head = head
        self.base = base
        comment = ReviewComment(
            path="rules.json",
            line=2 if inline else None,
            side="RIGHT" if inline else "FILE",
            body="The rule allows too few attempts.",
            blocking=True,
            needs_human=needs_human,
        )
        self.finding = finding_instance_fingerprint(comment)
        self.label = "RS-" + self.finding[:6].upper()
        result = ReviewResult(
            summary="Check the rule",
            comments=(comment,),
            provider="fixture",
            model="synthetic-model",
            review_status=status,
        )
        payload, tags = _review_result_to_unresolved_payload(
            result,
            diff_sha256="d" * 64,
            publication_scope=(101, 42, head, base),
            binding_metadata={
                "base_sha": base,
                "merge_base_sha": base,
                "policy_digest": "a" * 64,
                "configuration_digest": "b" * 64,
            },
        )
        self.op = f"v6:101:42:{head[:12]}:pr_review_publish"
        sha = canonical_sha256(payload)
        self.scope = RepairScope(
            repository="example/rules",
            repository_id=101,
            pull_request=42,
            head_sha=head,
            review_id=83,
            result_sha256=sha,
            finding_id=self.finding,
            path="rules.json",
            reads=(),
            behavior="Allow exactly two attempts.",
            oracle_sha256=oracle,
            expires_at=4102444800,
            diff_sha256=diff,
            policy_commit_sha=base,
            policy_file_sha256=hashlib.sha256(policy).hexdigest(),
            review_policy_sha256="a" * 64,
            review_configuration_sha256="b" * 64,
            enabled=True,
        )
        native = {
            "commit_id": head,
            "event": "COMMENT",
            "body": payload[0]["review_body"].rstrip()
            + "\n\n"
            + _effect_tag(self.op, sha),
            "comments": payload[0]["comments"],
        }
        self.records = [
            UnresolvedResultRecord(
                record_id="result",
                operation_id=self.op,
                pr_head_sha=head,
                payload_sha256=sha,
                findings_payload=tuple(payload),
                required_evidence_digests=tuple(tags),
            ),
            WriteIntentRecord(
                record_id="intent",
                operation_id=self.op,
                writer_epoch=1,
                pr_head_sha=head,
                effect_kind="pr_review_publish",
                payload_sha256=sha,
                target_digest=canonical_sha256(native),
                target_location=PR + "/reviews",
            ),
            CompletionReceiptRecord(
                record_id="receipt",
                operation_id=self.op,
                writer_epoch=1,
                github_effect_id=83,
                payload_sha256=sha,
                completed_at=DATE,
            ),
        ]
        self.comments = [
            {"id": index, "body": format_v6_record_marker(record), **deepcopy(BOT)}
            for index, record in enumerate(self.records, 1)
        ]
        self.reviews = [
            {
                "id": 83,
                "state": "COMMENTED",
                "commit_id": head,
                "body": native["body"],
                **deepcopy(BOT),
            }
        ]
        self.inline = [
            {
                "id": 777,
                "pull_request_review_id": 83,
                "original_commit_id": head,
                "commit_id": head,
                **deepcopy(BOT),
                **row,
            }
            for row in native["comments"]
        ]
        self.thread = {
            "id": "thread",
            "isResolved": False,
            "path": "rules.json",
            "comments": {
                "nodes": [
                    {
                        "databaseId": 777,
                        "originalCommit": {"oid": head},
                        "author": {"login": "reviewsensei", "__typename": "Bot"},
                        "pullRequestReview": {
                            "databaseId": 83,
                            "commit": {"oid": head},
                        },
                    }
                ]
            },
        }
        self.repository = {
            "id": 101,
            "full_name": "example/rules",
            "default_branch": "main",
            "fork": False,
            "archived": False,
        }
        self.pr = {
            "number": 42,
            "state": "open",
            "draft": False,
            "merged": False,
            "head": {
                "sha": head,
                "ref": "feature/rules",
                "repo": dict(self.repository),
            },
            "base": {"sha": base, "ref": "main", "repo": dict(self.repository)},
        }
        self.comment = {
            "id": 805,
            "issue_url": "https://api.github.com" + API + "/issues/42",
            "user": dict(HUMAN),
            "created_at": DATE,
            "updated_at": DATE,
            "body": "@reviewsensei autofix propose " + self.label,
        }
        self.event = {
            "action": "created",
            "issue": {"number": 42, "pull_request": {}},
            "repository": dict(self.repository),
            "comment": deepcopy(self.comment),
            "sender": dict(HUMAN),
        }
        self.source = CommentSource.verified_event(self.event, self.scope)
        self.permission = {"permission": "write", "user": dict(HUMAN)}
        self.tree = {
            "sha": tree,
            "truncated": False,
            "tree": [
                {"path": "rules.json", "mode": "100644", "type": "blob", "sha": blob}
            ],
        }
        self.checks = {
            "total_count": 1,
            "check_runs": [
                {
                    "id": 72,
                    "app": {"id": APP.app_id},
                    "head_sha": head,
                    "status": "completed",
                }
            ],
        }
        self.policy = {
            "type": "file",
            "path": ".reviewsensei.yml",
            "encoding": "base64",
            "content": base64.b64encode(policy).decode(),
        }
        self.routes = {
            "/user": dict(HUMAN),
            API: self.repository,
            PR: self.pr,
            API + "/collaborators/human/permission": self.permission,
            API + "/issues/comments/805": self.comment,
            API + "/issues/42/comments": self.comments,
            PR + "/reviews": self.reviews,
            PR + "/comments": self.inline,
            API + "/branches/main": {"name": "main", "commit": {"sha": base}},
            API + "/contents/.reviewsensei.yml?ref=" + base: self.policy,
            API + f"/compare/{base}...{head}?per_page=1": {
                "base_commit": {"sha": base},
                "merge_base_commit": {"sha": base},
            },
            API + "/git/commits/" + head: {"sha": head, "tree": {"sha": tree}},
            API + "/git/trees/" + tree: self.tree,
            API
            + f"/commits/{head}/check-runs?filter=all&per_page=100&page=1": self.checks,
            "/graphql": {
                "data": {
                    "repository": {
                        "pullRequest": {
                            "headRefOid": head,
                            "baseRefOid": base,
                            "reviewThreads": {
                                "nodes": [self.thread],
                                "pageInfo": {"hasNextPage": False},
                            },
                        }
                    }
                }
            },
        }
        self.reader = GitHubReader(self, "synthetic-reader")

    def request(self, method, path, *, body=None, token, **kwargs):
        assert token == "synthetic-reader"
        self.calls.append((method, path))
        if method == "POST":
            assert (
                path == "/graphql"
                and body["query"].startswith("query ")
                and "mutation" not in body["query"]
            )
        else:
            assert method == "GET" and body is None
        return (
            (200, deepcopy(self.routes[path])) if path in self.routes else (404, None)
        )

    def paginate(self, *, path, token):
        status, data = self.request("GET", path, token=token)
        assert status == 200
        return data

    def admit(self, *, hosted=False, **overrides):
        options = dict(
            scope=self.scope,
            app=APP,
            label=self.label,
            expected_head=self.head,
            now=1800000000,
            source=self.source if hosted else None,
        )
        return self.reader.admit(**(options | overrides))
