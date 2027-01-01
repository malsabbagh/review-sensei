"""Read-only admission from the pinned GitHub API, shared by CLI and v6."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from review_sensei.autofix.admission import (
    Admission,
    RepairScope,
    finding_prefix,
    refuse,
)
from review_sensei.autofix.contract import (
    Document,
    _validate_files,
    _validate_ref,
    digest,
)
from review_sensei.configuration import parse_configuration_text
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.role_routing import AutofixConfiguration

from .autofix_evidence import ReviewApp, prove_finding
from .http import MAX_PAGINATION_ITEMS, MAX_PAGINATION_PAGES, GitHubHttp
from .v6_post_delivery import _THREADS_QUERY
from .v6_workflow_event import _NoRedirect

_ORIGIN = "https://api.github.com"
_MAX_TREE_READS = 64


def checked_policy(
    raw: bytes, scope: RepairScope, *, root: Path | None = None
) -> AutofixConfiguration:
    """Require the same policy bytes and mode for enrollment and live intake."""
    if hashlib.sha256(raw).hexdigest() != scope.policy_file_sha256:
        refuse("policy_changed")
    try:
        selected = parse_configuration_text(raw.decode("utf-8"), root=root).autofix
    except (UnicodeDecodeError, ReviewInputError):
        # ConfigurationError is a ReviewInputError. Refuse outside the handler
        # to keep policy text and parser details out of the exception chain.
        selected = None
    if selected is None:
        refuse("policy_parse_failed")
    if selected.enabled is not True or selected.mode != scope.mode:
        refuse("disabled")
    return selected


def _obj(value: Any) -> Document:
    if type(value) is not dict:
        refuse("github_read_incomplete")
    return value


def _rows(value: Any) -> list[Document]:
    if type(value) is not list or not all(type(r) is dict for r in value):
        refuse("github_read_incomplete")
    return value


def _sha(value: Any) -> str:
    if type(value) is not str or not re.fullmatch("[a-f0-9]{40}", value):
        refuse("github_read_incomplete")
    return value


def _id(value: Any) -> int:
    if type(value) is not int or value < 1:
        refuse("github_read_incomplete")
    return value


@dataclass(frozen=True)
class CommentSource:
    """From a trusted issue_comment.created event, never a local CLI flag."""

    actor_id: int
    actor_login: str
    comment_id: int
    body: str
    created_at: str

    @classmethod
    def verified_event(cls, payload: Document, scope: RepairScope) -> CommentSource:
        issue = _obj(payload.get("issue"))
        repo = _obj(payload.get("repository"))
        comment = _obj(payload.get("comment"))
        sender = _obj(payload.get("sender"))
        author = _obj(comment.get("user"))
        created = comment.get("created_at")
        body = comment.get("body")
        if (
            payload.get("action") != "created"
            or type(issue.get("pull_request")) is not dict
            or _id(issue.get("number")) != scope.pull_request
            or _id(repo.get("id")) != scope.repository_id
            or repo.get("full_name") != scope.repository
            or sender.get("type") != "User"
            or author.get("type") != "User"
            or _id(sender.get("id")) != _id(author.get("id"))
            or type(sender.get("login")) is not str
            or sender["login"] != author.get("login")
            or type(created) is not str
            or not created
            or comment.get("updated_at") != created
            or type(body) is not str
            or not body
        ):
            refuse("comment_event_invalid")
        return cls(sender["id"], sender["login"], _id(comment.get("id")), body, created)


@dataclass(frozen=True)
class GitHubReader:
    http: GitHubHttp = field(repr=False)
    token: str = field(repr=False)

    @classmethod
    def authenticated(cls, token: str) -> GitHubReader:
        from urllib.request import Request, build_opener

        opener = build_opener(_NoRedirect())

        def open_github(request: Request, *, timeout: float) -> Any:
            if request.type != "https" or request.host != "api.github.com":
                refuse("invalid_read")
            return opener.open(request, timeout=timeout)

        return cls(GitHubHttp(api_url=_ORIGIN, opener=open_github), token)

    def _read(self, path: str, *, variables: Document | None = None) -> Document:
        # The only POST is the existing static read-only review-thread query.
        method = "GET" if variables is None else "POST"
        if variables is not None and path != "/graphql":
            refuse("invalid_read")
        status, body = self.http.request(
            method,
            path,
            token=self.token,
            body={"query": _THREADS_QUERY, "variables": variables}
            if variables is not None
            else None,
        )
        if status != 200 or (variables is not None and _obj(body).get("errors")):
            refuse("github_read_failed")
        return _obj(body)

    def _list(self, path: str) -> list[Document]:
        rows = _rows(self.http.paginate(path=path, token=self.token))
        if len({_id(row.get("id")) for row in rows}) != len(rows):
            refuse("unstable_collection")
        return rows

    def _user(
        self,
        path: str,
        source: CommentSource | None,
        scope: RepairScope,
        proposal_digest: str | None,
    ) -> tuple[int, str]:
        if source is None:
            actor = self._read("/user")
            source_digest = digest(
                {
                    "kind": "cli",
                    "actor": _id(actor.get("id")),
                    "pr": scope.pull_request,
                    "repository": scope.repository_id,
                    "head": scope.head_sha,
                    "finding": scope.finding_id,
                    "intent": "apply" if proposal_digest is not None else "propose",
                    **(
                        {"proposal_digest": proposal_digest, "push": True}
                        if proposal_digest is not None
                        else {}
                    ),
                }
            )
        else:
            live = self._read(f"{path}/issues/comments/{_id(source.comment_id)}")
            actor = _obj(live.get("user"))
            if (
                _id(live.get("id")) != source.comment_id
                or live.get("issue_url")
                != f"{_ORIGIN}{path}/issues/{scope.pull_request}"
                or live.get("created_at") != source.created_at
                or live.get("updated_at") != source.created_at
                or live.get("body") != source.body
                or actor.get("login") != source.actor_login
                or _id(actor.get("id")) != source.actor_id
                or live.get("performed_via_github_app") is not None
            ):
                refuse("comment_changed")
            source_digest = digest(
                {
                    "id": source.comment_id,
                    "actor": source.actor_id,
                    "body": source.body,
                    "created": source.created_at,
                    "issue": live["issue_url"],
                }
            )
        login = actor.get("login")
        if (
            actor.get("type") != "User"
            or type(login) is not str
            or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", login)
        ):
            refuse("human_required")
        permission = self._read(f"{path}/collaborators/{login}/permission")
        user = _obj(permission.get("user"))
        if (
            permission.get("permission") not in {"write", "maintain", "admin"}
            or _id(user.get("id")) != _id(actor.get("id"))
            or user.get("login") != login
            or user.get("type") != "User"
        ):
            refuse("permission_denied")
        return actor["id"], source_digest

    def _policy(self, path: str, scope: RepairScope) -> str:
        repo = self._read(path)
        default = repo.get("default_branch")
        if (
            type(default) is not str
            or repo.get("full_name") != scope.repository
            or _id(repo.get("id")) != scope.repository_id
            or repo.get("fork") is not False
            or repo.get("archived") is not False
        ):
            refuse("repository_ineligible")
        _validate_ref(default)
        branch = self._read(f"{path}/branches/{quote(default, safe='')}")
        if (
            branch.get("name") != default
            or _obj(branch.get("commit")).get("sha") != scope.policy_commit_sha
        ):
            refuse("policy_changed")
        config = self._read(
            f"{path}/contents/.reviewsensei.yml?ref={scope.policy_commit_sha}"
        )
        if (
            config.get("path") != ".reviewsensei.yml"
            or config.get("type") != "file"
            or config.get("encoding") != "base64"
            or type(config.get("content")) is not str
        ):
            refuse("policy_changed")
        raw = base64.b64decode(config["content"].replace("\n", ""), validate=True)
        checked_policy(raw, scope)
        return default

    def _files(
        self, path: str, scope: RepairScope
    ) -> tuple[str, tuple[tuple[str, str, str], ...]]:
        head = self._read(f"{path}/git/commits/{scope.head_sha}")
        if head.get("sha") != scope.head_sha:
            refuse("head_changed")
        tree = _sha(_obj(head.get("tree")).get("sha"))
        cache: dict[str, dict[str, Document]] = {}
        selected = []
        for file in sorted((scope.path, *scope.reads)):
            current = tree
            parts = file.split("/")
            if len(parts) > _MAX_TREE_READS:
                refuse("tree_incomplete")
            for index, name in enumerate(parts):
                if current not in cache:
                    if len(cache) >= _MAX_TREE_READS:
                        refuse("tree_incomplete")
                    node = self._read(f"{path}/git/trees/{current}")
                    if node.get("sha") != current or node.get("truncated") is not False:
                        refuse("tree_incomplete")
                    entries = _rows(node.get("tree"))
                    cache[current] = {e["path"]: e for e in entries}
                    if len(cache[current]) != len(entries):
                        refuse("tree_ambiguous")
                entry = cache[current].get(name)
                if entry is None:
                    refuse("scope_missing")
                current = _sha(entry.get("sha"))
                if index + 1 < len(parts):
                    if entry.get("type") != "tree" or entry.get("mode") != "040000":
                        refuse("scope_not_regular")
                elif entry.get("type") != "blob" or entry.get("mode") not in {
                    "100644",
                    "100755",
                }:
                    refuse("scope_not_regular")
                else:
                    selected.append((file, entry["mode"], current))
        return tree, tuple(selected)

    def _unresolved(
        self, scope: RepairScope, base: str, inline_id: int, app: ReviewApp
    ) -> str:
        owner, name = scope.repository.split("/")
        cursor = None
        seen: set[str] = set()
        found = []
        while True:
            if len(seen) >= MAX_PAGINATION_PAGES:
                refuse("thread_unverified")
            result = self._read(
                "/graphql",
                variables={
                    "owner": owner,
                    "name": name,
                    "number": scope.pull_request,
                    "first": 100,
                    "after": cursor,
                },
            )
            pr = _obj(result["data"]["repository"]["pullRequest"])
            if pr.get("headRefOid") != scope.head_sha or pr.get("baseRefOid") != base:
                refuse("pr_changed")
            connection = _obj(pr["reviewThreads"])
            nodes = _rows(connection["nodes"])
            if len(nodes) > 100:
                refuse("thread_unverified")
            for thread in nodes:
                roots = _rows(thread["comments"]["nodes"])
                if len(roots) != 1:
                    refuse("thread_unverified")
                root = roots[0]
                if root.get("databaseId") == inline_id:
                    author = _obj(root.get("author"))
                    if (
                        thread.get("isResolved") is not False
                        or thread.get("path") != scope.path
                        or root["pullRequestReview"]["databaseId"] != scope.review_id
                        or root["pullRequestReview"]["commit"]["oid"] != scope.head_sha
                        or root["originalCommit"]["oid"] != scope.head_sha
                        or author.get("__typename") != "Bot"
                        or author.get("login") != app.login.removesuffix("[bot]")
                    ):
                        refuse("thread_resolved_or_stale")
                    found.append(thread["id"])
            page = _obj(connection["pageInfo"])
            if page.get("hasNextPage") is False:
                break
            cursor = page.get("endCursor")
            if (
                page.get("hasNextPage") is not True
                or type(cursor) is not str
                or not cursor
                or cursor in seen
            ):
                refuse("thread_unverified")
            seen.add(cursor)
        if len(found) != 1 or type(found[0]) is not str or not found[0]:
            refuse("thread_unverified")
        return str(found[0])

    def _idle(self, path: str, scope: RepairScope, app: ReviewApp) -> None:
        page = 1
        seen: set[int] = set()
        expected_total = None
        while True:
            if page > MAX_PAGINATION_PAGES:
                refuse("check_state_unknown")
            checks = self._read(
                f"{path}/commits/{scope.head_sha}/check-runs?filter=all&per_page=100&page={page}"
            )
            rows = _rows(checks.get("check_runs"))
            total = checks.get("total_count")
            if (
                type(total) is not int
                or not 0 <= total <= MAX_PAGINATION_ITEMS
                or len(rows) > 100
                or (expected_total is not None and total != expected_total)
            ):
                refuse("check_state_unknown")
            expected_total = total
            for check in rows:
                cid = _id(check.get("id"))
                if cid in seen or check.get("head_sha") != scope.head_sha:
                    refuse("check_state_unknown")
                seen.add(cid)
                if (
                    _id(_obj(check.get("app")).get("id")) == app.app_id
                    and check.get("status") != "completed"
                ):
                    refuse("review_active")
            if len(seen) == total:
                return
            if not rows or len(seen) > total:
                refuse("check_state_unknown")
            page += 1

    def admit(
        self,
        *,
        scope: RepairScope,
        app: ReviewApp,
        expected_head: str,
        label: str,
        now: int,
        source: CommentSource | None = None,
        expected: Admission | None = None,
        action: str = "propose",
        proposal_digest: str | None = None,
    ) -> Admission:
        try:
            result = self._admit(
                scope, app, expected_head, label, now, source, action, proposal_digest
            )
        except ReviewInputError as exc:
            if (exc.diagnostic or "").startswith("autofix_"):
                raise
            refuse("invalid_input")
        except (
            ReviewSenseiError,
            ValueError,
            KeyError,
            IndexError,
            TypeError,
            AttributeError,
            OSError,
        ):
            refuse("github_read_incomplete")
        if expected is not None and result != expected:
            refuse("admission_changed")
        return result

    def _admit(
        self,
        scope: RepairScope,
        app: ReviewApp,
        expected_head: str,
        label: str,
        now: int,
        source: CommentSource | None,
        action: str,
        proposal_digest: str | None,
    ) -> Admission:
        scope.validate(now=now)
        app.validate()
        finding_prefix(label)
        if expected_head != scope.head_sha:
            refuse("head_changed")
        if action == "apply":
            if (
                scope.mode not in ("explicit", "apply")
                or type(proposal_digest) is not str
                or not re.fullmatch("[a-f0-9]{64}", proposal_digest)
            ):
                refuse("publisher_confirmation_mismatch")
            expected_body = f"@reviewsensei autofix apply {proposal_digest}"
        elif action == "direct" and proposal_digest is None:
            if source is None or scope.mode != "apply":
                refuse("delegation_disabled")
            expected_body = f"@reviewsensei autofix {label}"
        elif action == "propose" and proposal_digest is None:
            expected_body = f"@reviewsensei autofix propose {label}"
        else:
            refuse("comment_command_invalid")
        if source is not None and source.body != expected_body:
            refuse("comment_command_invalid")
        files = sorted((scope.path, *scope.reads))
        _validate_files(
            [
                {"path": p, "access": "write" if p == scope.path else "read"}
                for p in files
            ]
        )
        path = f"/repos/{scope.repository}"
        pr_path = f"{path}/pulls/{scope.pull_request}"
        pr = self._read(pr_path)
        head, base = _obj(pr.get("head")), _obj(pr.get("base"))
        if (
            pr.get("state") != "open"
            or pr.get("draft") is not False
            or pr.get("merged") is not False
            or _id(pr.get("number")) != scope.pull_request
            or head.get("sha") != expected_head
            or any(
                _id(part["repo"]["id"]) != scope.repository_id
                or part["repo"].get("full_name") != scope.repository
                for part in (head, base)
            )
        ):
            refuse("pr_ineligible_or_changed")
        _validate_ref(head["ref"])
        _validate_ref(base["ref"])
        base_sha = _sha(base["sha"])
        actor, source_hash = self._user(path, source, scope, proposal_digest)
        default = self._policy(path, scope)
        if head["ref"] in {default, base["ref"]}:
            refuse("protected_target")
        comparison = self._read(
            f"{path}/compare/{base_sha}...{expected_head}?per_page=1"
        )
        if comparison["base_commit"]["sha"] != base_sha:
            refuse("base_changed")
        merge_base = _sha(comparison["merge_base_commit"]["sha"])
        comments = self._list(f"{path}/issues/{scope.pull_request}/comments")
        reviews = self._list(pr_path + "/reviews")
        # The per-review endpoint omits line, side and reply identity.
        # Read the complete PR collection, then restore the exact native rows.
        inline = [
            row
            for row in self._list(pr_path + "/comments")
            if row.get("pull_request_review_id") == scope.review_id
        ]
        proof = prove_finding(
            scope=scope,
            app=app,
            label=label,
            base=base_sha,
            merge_base=merge_base,
            comments=comments,
            reviews=reviews,
            inline=inline,
            now=now,
        )
        thread = (
            self._unresolved(scope, base_sha, proof.inline_id, app)
            if proof.inline_id is not None
            else None
        )
        tree, entries = self._files(path, scope)
        self._idle(path, scope, app)
        evidence = digest(
            {
                "review": proof.digest,
                "thread": thread,
                "default_branch": default,
                "base_ref": base["ref"],
            }
        )
        return Admission(
            scope,
            head["ref"],
            base_sha,
            merge_base,
            tree,
            evidence,
            actor,
            None if source is None else source.comment_id,
            source_hash,
            entries,
        )
