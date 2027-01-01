"""Read-only contract tests for selected feedback on the real v6 event route."""

from __future__ import annotations

import hashlib
import io
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request

from review_sensei_github.http import GitHubHttp
from review_sensei_github.human_assessment import FeedbackBudgetHttp
from review_sensei_github.v6_credential_matrix import GitHubEventKind
from review_sensei_github.v6_feedback_sources import V6FeedbackSourceReader
from review_sensei_github.v6_workflow_event import (
    WorkflowOperation,
    resolve_workflow_event,
)

from review_sensei.feedback import (
    FeedbackAdmissionError,
    FeedbackReference,
    FeedbackSelection,
    FeedbackSelector,
)

REPOSITORY = "owner/repo"
REPOSITORY_ID = 451
PULL = 12
HEAD = "a" * 40
BASE = "b" * 40
TIME = "2026-11-30T00:00:00Z"
API = "https://api.github.test"
PREFIX = f"/repos/{REPOSITORY}"
ALICE = {"type": "User", "login": "alice", "id": 31}
BOB = {"type": "User", "login": "bob", "id": 32}


def _repo() -> dict[str, Any]:
    return {"id": REPOSITORY_ID, "full_name": REPOSITORY, "fork": False}


def _comment_path(kind: str, comment_id: int) -> str:
    return f"/{'issues' if kind == 'issue' else 'pulls'}/comments/{comment_id}"


def _comment(
    identifier: int, body: str, *, inline: bool = False, parent: int | None = None
) -> dict[str, Any]:
    author = BOB if inline else ALICE
    row = {
        "id": identifier,
        "body": body,
        "updated_at": TIME,
        "created_at": TIME,
        "user": dict(author),
        "author_association": "MEMBER",
    }
    if inline:
        row["in_reply_to_id"] = parent
        row["pull_request_url"] = f"{API}{PREFIX}/pulls/{PULL}"
    else:
        row["issue_url"] = f"{API}{PREFIX}/issues/{PULL}"
    return row


class _Response(io.BytesIO):
    def __init__(self, status: int, data: Any) -> None:
        super().__init__(json.dumps(data).encode("utf-8"))
        self.status = status


class _GitHub:
    def __init__(self) -> None:
        self.pr = {
            "state": "open",
            "draft": False,
            "number": PULL,
            "title": "Correct report rounding",
            "body": "",
            "head": {"repo": _repo(), "sha": HEAD, "ref": "patch"},
            "base": {"repo": _repo(), "sha": BASE, "ref": "main"},
        }
        self.rows: dict[str, Any] = {
            f"/pulls/{PULL}": self.pr,
            "/issues/comments/10": _comment(10, "@reviewsensei Reassess the rounding."),
            "/pulls/comments/20": _comment(
                20, "Earlier rounding discussion.", inline=True
            ),
            "/pulls/comments/21": _comment(
                21, "The units are whole cents.\n", inline=True, parent=20
            ),
            "/collaborators/alice/permission": {
                "permission": "write",
                "user": dict(ALICE),
            },
            "/collaborators/bob/permission": {"permission": "write", "user": dict(BOB)},
        }
        self.requests: list[str] = []
        self.charged = 0
        self.remaining = 128
        self.after_read: Any = None
        self.http = GitHubHttp(api_url=API, opener=self.open)
        self.reader = V6FeedbackSourceReader(
            http=FeedbackBudgetHttp(http=self.http, before_read=self.charge)
        )

    def open(self, request: Request, *, timeout: float) -> _Response:
        path = urlsplit(request.full_url)
        assert request.get_method() == "GET"
        assert not path.query and path.netloc == "api.github.test"
        key = path.path.removeprefix(PREFIX)
        assert key != path.path
        self.requests.append(key)
        item = self.rows.get(key)
        response = _Response(200, item) if item is not None else _Response(404, {})
        if self.after_read is not None:
            self.after_read(key)
        return response

    def charge(self) -> float:
        if not self.remaining:
            raise FeedbackAdmissionError("feedback_read_budget_exhausted")
        self.remaining -= 1
        self.charged += 1
        return 30.0

    def operation(
        self, *, kind: str = "issue", identifier: int = 10
    ) -> WorkflowOperation:
        comment = deepcopy(self.rows[_comment_path(kind, identifier)])
        payload = {
            "repository": {**_repo(), "default_branch": "main"},
            "action": "created",
            "comment": comment,
            "sender": comment["user"],
            "issue": {"number": PULL, "pull_request": {}},
            "pull_request": {"number": PULL, "head": self.pr["head"]},
        }
        op = resolve_workflow_event(
            event=GitHubEventKind.ISSUE_COMMENT
            if kind == "issue"
            else GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT,
            payload=payload,
            repository=REPOSITORY,
            repository_id=REPOSITORY_ID,
            pull_request=PULL,
            expected_head=HEAD,
            ref="refs/heads/main" if kind == "issue" else f"refs/pull/{PULL}/merge",
            http=self.http,
            token="synthetic-reader",
        )
        self.requests.clear()
        return op


SOURCE = FeedbackReference("issue", 10, TIME)
INLINE = FeedbackReference("inline", 21, TIME)


def _selector(
    *references: FeedbackReference, trigger: FeedbackReference = SOURCE
) -> FeedbackSelector:
    return FeedbackSelector(
        repository=REPOSITORY,
        pull_request=PULL,
        base_sha=BASE,
        head_sha=HEAD,
        trigger=trigger,
        references=references or (trigger, INLINE),
        target_ids=("f" * 64,),
    )


class V6FeedbackSourcesTests(unittest.TestCase):
    def load(
        self, github: _GitHub, operation: WorkflowOperation, selector: FeedbackSelector
    ) -> FeedbackSelection:
        return github.reader.load(
            token="synthetic-reader",
            repository_id=REPOSITORY_ID,
            operation=operation,
            selector=selector,
        )

    def recheck(
        self,
        github: _GitHub,
        operation: WorkflowOperation,
        selector: FeedbackSelector,
        feedback: FeedbackSelection,
    ) -> None:
        github.reader.revalidate(
            token="synthetic-reader",
            repository_id=REPOSITORY_ID,
            operation=operation,
            selector=selector,
            feedback=feedback,
        )

    def test_complete_ordered_sources_keep_early_and_unicode_text(self) -> None:
        github = _GitHub()
        bodies = tuple(
            "x" * (size - 11) + f"\nfact {size}\n" for size in (4095, 4096, 4097)
        )
        for identifier, body in enumerate(bodies, 40):
            github.rows[_comment_path("issue", identifier)] = _comment(identifier, body)
        for identifier in range(43, 61):
            github.rows[_comment_path("issue", identifier)] = _comment(
                identifier, f"fact {identifier}: 界🙂 e\u0301é\r\n"
            )
        github.rows["/pulls/comments/21"]["body"] = (
            "File explains rounding. Reference: https://example.invalid/readme\r\n"
            + "界🙂e\u0301é" * 1300
            + "\n"
        )
        op = github.operation()
        refs = (INLINE, FeedbackReference("issue", 40, TIME), SOURCE) + tuple(
            FeedbackReference("issue", i, TIME) for i in range(41, 61)
        )
        selector = _selector(*refs)
        feedback = self.load(github, op, selector)
        self.assertEqual(len(feedback.sources), 23)
        self.assertEqual(tuple(s.reference for s in feedback.sources), refs)
        self.assertEqual([s.author_id for s in feedback.sources[:3]], [32, 31, 31])
        self.assertEqual(feedback.sources[0].root_comment_id, 20)
        for item in feedback.sources:
            expected = github.rows[
                _comment_path(item.reference.kind, item.reference.comment_id)
            ]["body"]
            self.assertEqual(item.body, expected)
            self.assertEqual(
                item.body_sha256, hashlib.sha256(expected.encode()).hexdigest()
            )
        self.assertEqual(
            tuple(
                s.body_bytes
                for s in feedback.sources
                if s.reference.comment_id in (40, 41, 42)
            ),
            (4095, 4096, 4097),
        )
        self.assertTrue(feedback.contains_excerpt("fact 4095"))
        self.assertTrue(feedback.contains_excerpt("界🙂e\u0301é"))
        self.assertFalse(feedback.contains_excerpt("fact 4095\n@reviewsensei"))
        rendered = feedback.render_prompt(
            prefix="Evidence\n", suffix="", max_prompt_bytes=48 * 1024
        )
        self.assertEqual(json.loads(rendered.partition("\n")[2]), feedback.to_dict())
        with self.assertRaises(FeedbackAdmissionError) as exc:
            feedback.render_prompt(prefix="", suffix="", max_prompt_bytes=1024)
        self.assertEqual(exc.exception.diagnostic, "feedback_prompt_oversized")
        self.assertEqual(
            github.requests,
            [
                f"/pulls/{PULL}",
                *(_comment_path(r.kind, r.comment_id) for r in refs),
                "/pulls/comments/20",
                "/collaborators/bob/permission",
                "/collaborators/alice/permission",
                f"/pulls/{PULL}",
            ],
        )
        self.assertEqual(github.charged, len(github.requests))
        self.recheck(github, op, selector, feedback)
        self.assertEqual(github.charged, 2 * (len(refs) + 5))

    def test_ambiguous_or_incomplete_selector_has_no_read_fallback(self) -> None:
        github = _GitHub()
        op = github.operation()
        for kind, refs, diagnostic in (
            ("duplicate", (SOURCE, SOURCE), "feedback_selection_invalid"),
            ("missing trigger", (INLINE,), "feedback_trigger_missing"),
        ):
            with (
                self.subTest(kind=kind),
                self.assertRaises(FeedbackAdmissionError) as exc,
            ):
                _selector(*refs)
            self.assertEqual(exc.exception.diagnostic, diagnostic)
        self.assertEqual(github.requests, [])
        with self.assertRaises(FeedbackAdmissionError) as exc:
            self.load(
                github, op, _selector(SOURCE, FeedbackReference("issue", 99, TIME))
            )
        self.assertEqual(exc.exception.diagnostic, "feedback_source_missing")
        self.assertEqual(
            github.requests,
            [f"/pulls/{PULL}", "/issues/comments/10", "/issues/comments/99"],
        )

    def test_trigger_must_match_original_event_even_at_same_timestamp(self) -> None:
        for field, value, diagnostic in (
            (
                "body",
                "@reviewsensei A different complete explanation.",
                "feedback_source_changed",
            ),
            ("user", dict(BOB), "feedback_source_changed"),
            ("id", 77, "feedback_source_identity_invalid"),
        ):
            with self.subTest(field=field):
                github = _GitHub()
                op = github.operation()
                github.rows["/issues/comments/10"][field] = value
                with self.assertRaises(FeedbackAdmissionError) as exc:
                    self.load(github, op, _selector())
                self.assertEqual(exc.exception.diagnostic, diagnostic)
        github = _GitHub()
        op = github.operation()
        stale = replace(_selector(), head_sha="c" * 40)
        with self.assertRaises(FeedbackAdmissionError) as exc:
            self.load(github, op, stale)
        self.assertEqual(exc.exception.diagnostic, "feedback_snapshot_invalid")
        self.assertEqual(github.requests, [])

    def test_new_head_or_base_during_read_withholds_entire_selection(self) -> None:
        for field in ("head", "base"):
            with self.subTest(field=field):
                github = _GitHub()
                op = github.operation()

                def change_snapshot(path: str) -> None:
                    if path == "/collaborators/bob/permission":
                        github.pr[field]["sha"] = "c" * 40

                github.after_read = change_snapshot
                with self.assertRaises(FeedbackAdmissionError) as exc:
                    self.load(github, op, _selector())
                self.assertEqual(exc.exception.diagnostic, "feedback_snapshot_invalid")
                self.assertEqual(github.requests[-1], f"/pulls/{PULL}")

    def test_revalidation_rejects_changed_deleted_moved_or_revoked_sources(
        self,
    ) -> None:
        for case, path, update, reason in (
            (
                "body",
                "/pulls/comments/21",
                {"body": "Corrected text"},
                "feedback_source_changed",
            ),
            (
                "timestamp",
                "/pulls/comments/21",
                {"updated_at": "2026-12-01T00:00:00Z"},
                "feedback_source_changed",
            ),
            ("deletion", "/pulls/comments/21", None, "feedback_source_missing"),
            (
                "parent deletion",
                "/pulls/comments/20",
                None,
                "feedback_source_association_invalid",
            ),
            (
                "moved to existing thread",
                "/pulls/comments/21",
                {"in_reply_to_id": 22},
                "feedback_source_changed",
            ),
            (
                "moved to different PR",
                "/pulls/comments/21",
                {"pull_request_url": f"{API}{PREFIX}/pulls/99"},
                "feedback_source_association_invalid",
            ),
            (
                "membership",
                "/pulls/comments/21",
                {"author_association": "NONE"},
                "feedback_source_unauthorized",
            ),
            (
                "no write access",
                "/collaborators/bob/permission",
                {"permission": "read"},
                "feedback_source_unauthorized",
            ),
            (
                "changed numeric actor",
                "/collaborators/bob/permission",
                {"user": {**BOB, "id": 99}},
                "feedback_source_unauthorized",
            ),
        ):
            with self.subTest(case=case):
                github = _GitHub()
                github.rows["/pulls/comments/22"] = _comment(
                    22, "Another root.", inline=True
                )
                op = github.operation()
                selector = _selector()
                feedback = self.load(github, op, selector)
                if update is None:
                    del github.rows[path]
                else:
                    github.rows[path].update(update)
                with self.assertRaises(FeedbackAdmissionError) as exc:
                    self.recheck(github, op, selector, feedback)
                self.assertEqual(exc.exception.diagnostic, reason)
                self.assertEqual(github.charged, len(github.requests))

    def test_inline_trigger_uses_current_root_and_budget_is_not_replenished(
        self,
    ) -> None:
        github = _GitHub()
        github.rows["/pulls/comments/21"]["body"] = "@sensei The units are whole cents."
        op = github.operation(kind="inline", identifier=21)
        selector = _selector(INLINE, SOURCE, trigger=INLINE)
        github.remaining = 7
        feedback = self.load(github, op, selector)
        self.assertEqual(feedback.sources[0].root_comment_id, op.root_id)
        self.assertEqual(github.charged, 7)
        with self.assertRaises(FeedbackAdmissionError) as exc:
            self.recheck(github, op, selector, feedback)
        self.assertEqual(exc.exception.diagnostic, "feedback_read_budget_exhausted")
        self.assertEqual(len(github.requests), 7)

        # GitHub may omit a root's parent or return explicit null; both mean
        # the triggering comment is itself the root, not an unknown parent.
        github.rows["/pulls/comments/20"]["body"] = (
            "@sensei A root can also be a source."
        )
        root = FeedbackReference("inline", 20, TIME)
        root_operation = github.operation(kind="inline", identifier=20)
        github.remaining = 7
        feedback = self.load(
            github, root_operation, _selector(root, SOURCE, trigger=root)
        )
        self.assertEqual(feedback.sources[0].root_comment_id, root_operation.root_id)

    def test_allow_fork_head_only_permits_issue_trigger_with_valid_head_repo(
        self,
    ) -> None:
        github = _GitHub()
        github.pr["head"]["repo"] = {
            "id": 999,
            "full_name": "external/repo",
            "fork": True,
        }
        github.rows["/collaborators/alice/permission"] = {
            "permission": "write",
            "user": dict(ALICE),
        }
        import os
        from unittest.mock import patch

        with patch.dict(
            os.environ,
            {
                "GITHUB_ACTOR": "alice",
                "GITHUB_ACTOR_ID": str(ALICE["id"]),
                "GITHUB_TRIGGERING_ACTOR": "alice",
            },
        ):
            op = github.operation(kind="issue", identifier=10)
        selector = _selector()
        with self.assertRaises(FeedbackAdmissionError) as exc:
            github.reader.load(
                token="synthetic-reader",
                repository_id=REPOSITORY_ID,
                operation=op,
                selector=selector,
            )
        self.assertEqual(exc.exception.diagnostic, "feedback_snapshot_invalid")
        feedback = github.reader.load(
            token="synthetic-reader",
            repository_id=REPOSITORY_ID,
            operation=op,
            selector=selector,
            allow_fork_head=True,
        )
        self.assertEqual(len(feedback.sources), 2)
        github.pr["head"]["repo"] = None
        with self.assertRaises(FeedbackAdmissionError) as exc:
            github.reader.load(
                token="synthetic-reader",
                repository_id=REPOSITORY_ID,
                operation=op,
                selector=selector,
                allow_fork_head=True,
            )
        self.assertEqual(exc.exception.diagnostic, "feedback_snapshot_invalid")
        inline_github = _GitHub()
        inline_github.rows["/pulls/comments/21"]["body"] = (
            "@sensei The units are whole cents."
        )
        inline_op = inline_github.operation(kind="inline", identifier=21)
        inline_github.pr["head"]["repo"] = {
            "id": 999,
            "full_name": "external/repo",
            "fork": True,
        }
        with self.assertRaises(FeedbackAdmissionError) as exc:
            inline_github.reader.load(
                token="synthetic-reader",
                repository_id=REPOSITORY_ID,
                operation=inline_op,
                selector=_selector(INLINE, SOURCE, trigger=INLINE),
                allow_fork_head=True,
            )
        self.assertEqual(exc.exception.diagnostic, "feedback_snapshot_invalid")
