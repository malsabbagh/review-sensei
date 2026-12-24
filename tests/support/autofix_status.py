"""Synthetic publication and ordered read-only API history for #823."""

import hashlib
import hmac
import io
import json
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from review_sensei_github.autofix_status import _QUERY
from review_sensei_github.autofix_status_evidence import (
    APP_ID,
    OWNER,
    REPOSITORIES,
    REVIEWER,
)
from review_sensei_github.v6_post_delivery import _approval_payload
from review_sensei_github.v6_recovery_ledger import effect_tag

from review_sensei.autofix.contract import canonical, digest, operation_key

REPO = "malsabbagh/review-sensei-stable-canary"
RID = REPOSITORIES[REPO]
PATH = "/repos/" + REPO
PR = 42
OLD, NEW, BASE, MERGE, QUEUE = (x * 40 for x in "2abce")
KEY = bytes(range(32))
DATE = "2026-12-22T12:00:00Z"
REVIEW_DATE = "2026-12-22T12:00:05Z"
NOW = int(datetime.fromisoformat(DATE).timestamp())
TRAILER = "Signed-off-by: Synthetic Example <fixture@example.invalid>"


def sha(value):
    return hashlib.sha256(value).hexdigest()


def actor(who):
    return dict(zip(("id", "login", "type"), who, strict=True))


def original():
    request = {
        "schema": "sensei.autofix-request/1",
        "repository": REPO,
        "repository_id": RID,
        "head_repository_id": RID,
        "pull_request": PR,
        "head_ref": "fix/stock",
        "base_sha": BASE,
        "merge_base_sha": BASE,
        "head_sha": OLD,
        "tree_sha": "3" * 40,
        "review_id": 83,
        "result_sha256": digest("result"),
        "finding_id": digest("finding"),
        "evidence_sha256": digest("evidence"),
        "diff_sha256": digest("diff"),
        "actor_id": 111,
        "source_kind": "cli",
        "source_id": None,
        "source_sha256": digest("preview"),
        "policy_sha256": digest("policy"),
        "oracle_sha256": digest("oracle"),
        "behavior": "Reject the synthetic invalid amount.",
        "files": [
            {
                "path": "src/stock.py",
                "access": "write",
                "mode": "100644",
                "blob_sha": "4" * 40,
            }
        ],
        "provider": "codex",
        "model": "synthetic-model",
        "configuration_sha256": digest("configuration"),
        "effects": ["propose"],
        "expires_at": NOW + 900,
    }
    request["operation_key"] = operation_key(request)
    verification = {
        "schema": "sensei.autofix-verification/1",
        "request_sha256": digest(request),
        "operation_key": request["operation_key"],
        "run_id": "af1887a6-6142-4c6e-9f75-e2584b52f111",
        "patch_sha256": digest("patch"),
        "oracle_sha256": request["oracle_sha256"],
        "environment_sha256": digest("environment"),
        "head_sha": OLD,
        "tree_sha": "5" * 40,
        "diff_sha256": digest("diff"),
        "candidate_files": [
            {"path": "src/stock.py", "mode": "100644", "blob_sha": "6" * 40}
        ],
        "baseline": {
            "expected": "failure",
            "verdict": "failure",
            "reason": "expected_failure",
            "observation_sha256": digest("before"),
        },
        "candidate": {
            "expected": "pass",
            "verdict": "pass",
            "reason": "expected_behavior",
            "observation_sha256": digest("after"),
        },
        "status": "verified",
        "evidence": "matched",
        "publication": None,
        "independently_accepted": False,
    }
    verification["digest"] = digest(verification)
    return request, verification


def evidence_documents():
    request, verification = original()
    proposal = digest("proposal")
    common = {
        "operation_key": digest(
            {"schema": "sensei.autofix-publish/1", "proposal_digest": proposal}
        ),
        "request_sha256": digest(request),
        "verification_digest": verification["digest"],
        "proposal_digest": proposal,
        "repository": REPO,
        "repository_id": RID,
        "pull_request": PR,
        "head_ref": request["head_ref"],
        "expected_head_sha": OLD,
        "tree_sha": verification["tree_sha"],
        "policy_sha256": request["policy_sha256"],
        "actor_id": 111,
        "source_kind": "cli",
        "source_id": None,
        "source_sha256": digest("confirm"),
        "route": "local",
    }
    confirmation = dict(
        common,
        schema="sensei.autofix-publish/1",
        push=True,
        confirmed_at=NOW - 10,
        expires_at=NOW + 300,
        changed_paths=["src/stock.py"],
    )
    authorization = {
        "body": confirmation,
        "mac_sha256": digest("synthetic-authorization-mac"),
    }
    publication = dict(
        common,
        schema="sensei.autofix-publication/1",
        authorization_sha256=digest(authorization),
        qualification="synthetic",
        publisher_id=111,
        author_id=111,
        committer_id=112,
        commit_sha=NEW,
        signature="verified",
        dco="authorized",
        coauthor_id=None,
        code_role="implementation",
        recorded_at=NOW + 1,
    )
    proof = {
        "body": publication,
        "receipt_digest": digest(publication),
        "mac_sha256": hmac.digest(
            KEY,
            b"codesensei:autofix-publication:v1\x00" + canonical(publication),
            "sha256",
        ).hex(),
    }
    policy = {
        "schema": "reviewsensei.autofix-status/1",
        "base_ref": "main",
        "base_sha": BASE,
        "receipt_digest": proof["receipt_digest"],
        "pull_request_id": 147,
        "reader_id": 999,
        "review_workflow_id": 7,
        "require_signature": True,
        "require_dco": True,
        "signoff_sha256": sha(TRAILER.encode()),
        "coauthor_sha256": None,
        "code_owner_ids": [OWNER[0]],
        "require_last_push_approval": True,
        "fixture_sha256": digest("fixture"),
        "required_checks": [
            {
                "kind": "ci",
                "name": "Unit",
                "app_id": 555,
                "workflow_id": 8,
                "target": "test_merge",
            },
            {
                "kind": "qa",
                "name": "QA",
                "app_id": 555,
                "workflow_id": 9,
                "target": "head",
            },
        ],
    }
    for name in (
        "commit_sha",
        "repository",
        "repository_id",
        "pull_request",
        "head_ref",
        "expected_head_sha",
        "proposal_digest",
        "request_sha256",
        "verification_digest",
        "authorization_sha256",
    ):
        policy[name] = publication[name]
    return {
        "status": policy,
        "publication": proof,
        "request": request,
        "verification": verification,
        "authorization": authorization,
    }


def write_documents(root: Path, documents):
    for name, value in documents.items():
        (root / (name + ".json")).write_bytes(canonical(value))
    return sha((root / "status.json").read_bytes())


class History:
    def __init__(self):
        self.captured = []
        self.pr_reads = 0
        self.change_at = None
        self.denied = None
        self.reader = {"id": 999, "type": "User"}
        repo = {"id": RID, "full_name": REPO, "owner": actor(OWNER)}
        self.pr = {
            "id": 147,
            "number": PR,
            "state": "open",
            "draft": False,
            "user": actor((111, "fixture", "User")),
            "base": {"sha": BASE, "ref": "main", "repo": repo},
            "head": {"sha": NEW, "ref": "fix/stock", "repo": repo},
            "merge_commit_sha": MERGE,
        }
        self.peers = [deepcopy(self.pr)]
        self.issue_events = []
        self.events = [
            {
                "id": "2001",
                "type": "PushEvent",
                "created_at": DATE,
                "actor": {"id": 111},
                "repo": {"name": REPO, "id": RID},
                "payload": {
                    "repository_id": RID,
                    "push_id": 555,
                    "before": OLD,
                    "head": NEW,
                    "ref": "refs/heads/fix/stock",
                },
            }
        ]
        self.commits = {
            OLD: {"sha": OLD, "commit": {"tree": {"sha": "3" * 40}}},
            NEW: {
                "sha": NEW,
                "parents": [{"sha": OLD}],
                "author": {"id": 111},
                "committer": {"id": 112},
                "commit": {
                    "tree": {"sha": "5" * 40},
                    "message": "Fix the fixture\n\n" + TRAILER,
                    "verification": {"verified": True, "reason": "valid"},
                },
            },
        }
        for commit in (MERGE, QUEUE):
            self.commits[commit] = {
                "sha": commit,
                "parents": [{"sha": BASE}, {"sha": NEW}],
            }
        self.graph = {
            "fullDatabaseId": "147",
            "number": PR,
            "headRefOid": NEW,
            "baseRefOid": BASE,
            "reviewDecision": "APPROVED",
            "mergeStateStatus": "CLEAN",
            "potentialMergeCommit": {"oid": MERGE},
            "mergeQueueEntry": {
                "id": "entry",
                "headCommit": {"oid": QUEUE},
                "pullRequest": {"number": PR, "headRefOid": NEW, "baseRefOid": BASE},
            },
            "reviewThreads": {
                "totalCount": 1,
                "nodes": [{"id": "T1", "isResolved": True}],
                "pageInfo": {"hasNextPage": False, "endCursor": None},
            },
        }
        op = f"v6:{RID}:{PR}:{NEW}"
        self.reviews = [
            {"id": 83, "user": actor(REVIEWER), "state": "COMMENTED", "commit_id": OLD},
            {
                "id": 84,
                "user": actor(REVIEWER),
                "state": "APPROVED",
                "commit_id": NEW,
                "submitted_at": REVIEW_DATE,
                "body": _approval_payload(NEW, op + ":approval")[1]["body"],
            },
            {
                "id": 85,
                "user": actor(OWNER),
                "state": "APPROVED",
                "commit_id": NEW,
                "submitted_at": REVIEW_DATE,
            },
        ]
        identity = {
            "head_sha": NEW,
            "name": "ReviewSensei",
            "external_id": "reviewsensei-review-v1",
        }
        tag = effect_tag(
            op + ":check", digest({"resource": identity, "operation_id": op + ":check"})
        )
        self.app_check = dict(
            identity,
            id=100,
            app={"id": APP_ID},
            status="completed",
            conclusion="success",
            started_at=DATE,
            completed_at=DATE,
            output={
                "text": tag,
                "title": "No required fixes",
                "summary": "The completed review reported no required fixes for this head.",
            },
        )
        self.checks = {NEW: [self.app_check], MERGE: [], QUEUE: []}
        self.runs = {NEW: [], MERGE: [], QUEUE: []}
        for workflow, commit, name in (
            (7, NEW, None),
            (8, MERGE, "Unit"),
            (9, NEW, "QA"),
            (8, QUEUE, "Unit"),
        ):
            run = {
                "id": 1000 + workflow,
                "workflow_id": workflow,
                "repository": repo,
                "head_repository": repo,
                "head_sha": commit,
                "created_at": DATE,
                "event": "merge_group" if commit == QUEUE else "pull_request",
                "status": "completed",
                "conclusion": "success",
                "check_suite_id": 200 + workflow,
                "pull_requests": [deepcopy(self.pr)],
            }
            self.runs[commit].append(run)
            if name:
                self.checks[commit].append(
                    {
                        "id": 500 + workflow,
                        "name": name,
                        "head_sha": commit,
                        "app": {"id": 555},
                        "status": "completed",
                        "conclusion": "success",
                        "started_at": DATE,
                        "completed_at": DATE,
                        "check_suite": {"id": 200 + workflow},
                        "pull_requests": [deepcopy(self.pr)],
                    }
                )

    def get(self, url):
        path = urlsplit(url)
        params = parse_qs(path.query)
        suffix = path.path.removeprefix(PATH)
        if suffix == "/user":
            return self.reader
        if suffix == "/graphql":
            return {
                "data": {"repository": {"databaseId": RID, "pullRequest": self.graph}}
            }
        if suffix == f"/pulls/{PR}":
            self.pr_reads += 1
            if self.pr_reads == self.change_at:
                return dict(self.pr, head=dict(self.pr["head"], sha="d" * 40))
            return self.pr
        if suffix == "/pulls":
            return self.peers
        if suffix == "/events":
            return self.events
        if suffix == f"/issues/{PR}/events":
            return self.issue_events
        if suffix == f"/pulls/{PR}/reviews":
            return self.reviews
        if suffix == "/actions/runs":
            rows = self.runs[params["head_sha"][0]]
            return {"total_count": len(rows), "workflow_runs": rows}
        if suffix.endswith("/check-runs"):
            rows = self.checks[suffix.split("/")[2]]
            if "check_name" in params:
                rows = [r for r in rows if r["name"] == params["check_name"][0]]
            return {"total_count": len(rows), "check_runs": rows}
        if suffix.startswith("/commits/"):
            return self.commits[suffix.split("/")[2]]
        raise AssertionError("unexpected GitHub path")

    def __call__(self, request, *, timeout):
        method = request.get_method()
        path = request.full_url.removeprefix("https://api.github.com")
        assert request.get_header("Authorization") == "Bearer synthetic-status-reader"
        if path == "/graphql":
            assert (
                method == "POST"
                and json.loads(request.data)["query"] == _QUERY
                and "mutation" not in _QUERY
            )
        else:
            assert method == "GET" and not request.data
        response = deepcopy(self.get(path))
        status = 403 if urlsplit(path).path == self.denied else 200
        self.captured.append(
            {
                "method": method,
                "path": path,
                "status": status,
                "body_sha256": sha(request.data or b""),
                "response": response,
            }
        )
        result = io.BytesIO(json.dumps(response).encode())
        result.status = status
        return result
