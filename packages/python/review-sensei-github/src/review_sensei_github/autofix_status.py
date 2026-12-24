"""Read-only observation of one corrective commit. No retries or publication."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime
from typing import Any

from review_sensei.autofix.contract import Document
from review_sensei.errors import ReviewSenseiError

from .autofix_status_evidence import (
    APP_ID,
    OWNER,
    REVIEWER,
    Hold,
    StatusEvidence,
    identity,
    positive,
    require,
    sha,
)
from .checks import REVIEW_CHECK_EXTERNAL_ID, REVIEW_CHECK_NAME, review_check_outcome
from .errors import GitHubHTTPError
from .http import GitHubHttp
from .v6_post_delivery import _approval_payload
from .v6_recovery_ledger import canonical_sha256, effect_tag

_QUERY = """query AutofixStatus($owner: String!, $name: String!, $pr: Int!, $after: String) {
 repository(owner: $owner, name: $name) {
  databaseId
  pullRequest(number: $pr) {
   fullDatabaseId number headRefOid baseRefOid reviewDecision mergeStateStatus
   potentialMergeCommit { oid }
   mergeQueueEntry { id headCommit { oid } pullRequest { number headRefOid baseRefOid } }
   reviewThreads(first: 100, after: $after) {
    totalCount nodes { id isResolved } pageInfo { hasNextPage endCursor }
   }
  }
 }
}"""
_INCOMPLETE = (
    ReviewSenseiError,
    OSError,
    KeyError,
    TypeError,
    ValueError,
    OverflowError,
    AttributeError,
)


def _time(value: str) -> float:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.utcoffset() is not None)
    return parsed.timestamp()


def _gate(state: str, reason: str, **metadata: Any) -> Document:
    return {"state": state, "reason": reason, **metadata}


def _observe_gate(check: Callable[[], Document]) -> Document:
    try:
        return check()
    except Hold as exc:
        return _gate("unknown", str(exc))
    except _INCOMPLETE:
        return _gate("unknown", "github_evidence_unreadable")


def _same(value: object, expected: int) -> bool:
    return positive(value) and value == expected


def _actor(user: Document) -> tuple[int, str, str]:
    require(positive(user["id"]) and user["type"] in ("Bot", "User"))
    login = user["login"]
    require(type(login) is str and login != "")
    actor = user["id"], login.lower(), user["type"]
    for target in (OWNER, REVIEWER):
        if actor[0] == target[0] or actor[1] == target[1]:
            require(actor == target, "reviewer_identity_changed")
    return actor


def _trailers(message: str, name: str, expected: str | None) -> None:
    # Require exactly the independently authorized trailer in the final block.
    lines = message.rstrip("\n").split("\n")
    matches = [
        i for i, row in enumerate(lines) if re.match(rf"(?i)^\s*{name}\s*:", row)
    ]
    if expected is None:
        require(not matches, "unexpected_attribution")
        return
    boundary = max((i for i, row in enumerate(lines) if not row), default=-1)
    require(len(matches) == 1 and boundary >= 0, "trailer_missing_or_ambiguous")
    block = lines[boundary + 1 :]
    require(
        matches[0] > boundary
        and all(re.fullmatch(r"[A-Za-z0-9-]+: [^\r\n]+", row) for row in block)
        and lines[matches[0]].startswith(name + ": ")
        and sha(lines[matches[0]].encode()) == expected,
        "trailer_unverified",
    )


class _Reader:
    def __init__(self, evidence: StatusEvidence, http: GitHubHttp, token: str):
        self.policy = evidence.policy
        self.original = evidence.request
        self.confirmation = evidence.confirmation
        self.receipt = evidence.publication
        self.head = self.receipt["commit_sha"]
        self.repo = self.receipt["repository"]
        self.number = self.receipt["pull_request"]
        self.path = http.repository_path(self.repo)
        self.pr_path = f"{self.path}/pulls/{self.number}"
        self.http = http
        self.token = token
        self.row_ids: dict[str, set[int | str]] = {}

    def get(self, path: str, *, variables: Document | None = None) -> Document:
        body: Document | None = (
            None if variables is None else {"query": _QUERY, "variables": variables}
        )
        status, result = self.http.request(
            "GET" if body is None else "POST", path, token=self.token, body=body
        )
        require(
            status == 200 and type(result) is dict and not result.get("errors"),
            "github_evidence_unreadable",
        )
        assert isinstance(result, dict)
        return result

    def rows(self, path: str) -> list[Document]:
        # These endpoints return bare arrays without total_count. Require a
        # complete response on every page and the same IDs on both walks.
        try:
            rows = self.http.paginate(
                path=path, token=self.token, require_http_200=True
            )
        except GitHubHTTPError as exc:
            if exc.http_status is not None and 200 < exc.http_status < 300:
                raise Hold("incomplete_inventory") from exc
            raise
        require(all(type(row) is dict for row in rows))
        ids = {row["id"] for row in rows}
        require(len(rows) == len(ids), "ambiguous_inventory")
        require(self.row_ids.setdefault(path, ids) == ids, "incomplete_inventory")
        return rows

    def inventory(self, path: str, name: str) -> list[Document]:
        rows: list[Document] = []
        total = None
        # At most ten pages of records. A full final page needs one more
        # read to establish EOF, even when it exactly matches total_count.
        for page in range(1, 12):
            data = self.get(f"{self.path}{path}&per_page=100&page={page}")
            count = data["total_count"]
            require(
                type(count) is int and 0 <= count <= 1000 and total in (None, count),
                "incomplete_inventory",
            )
            total = count
            batch = data[name]
            require(
                type(batch) is list
                and len(batch) <= 100
                and len(rows) + len(batch) <= total,
                "incomplete_inventory",
            )
            rows.extend(batch)
            if len(batch) < 100:
                require(len(rows) == total, "incomplete_inventory")
                ids = {row["id"] for row in rows}
                require(all(map(positive, ids)) and len(ids) == total)
                require(
                    self.row_ids.setdefault(path, ids) == ids, "incomplete_inventory"
                )
                return rows
        raise Hold("incomplete_inventory")

    def pr(self) -> tuple[Document, str]:
        pr = self.get(self.pr_path)
        require(
            _same(pr["id"], self.policy["pull_request_id"])
            and _same(pr["number"], self.number)
            and pr["state"] == "open"
            and pr["draft"] is False,
            "pull_request_changed",
        )
        for side, commit in (("base", self.policy["base_sha"]), ("head", self.head)):
            branch = pr[side]
            repo = branch["repo"]
            require(
                branch["ref"] == self.policy[f"{side}_ref"]
                and branch["sha"] == commit
                and repo["full_name"] == self.repo
                and _same(repo["id"], self.policy["repository_id"])
                and _same(repo["owner"]["id"], OWNER[0]),
                "branch_or_head_changed",
            )
        # Each read checks both branches and the PR against enrollment.
        # Bind the observed author and tested merge too, excluding display
        # fields such as title, comment counts and avatar URLs.
        subject: Document = {
            "id": pr["id"],
            "head": pr["head"]["sha"],
            "base": pr["base"]["sha"],
            "author": _actor(pr["user"]),
        }
        if any(
            item["target"] == "test_merge" for item in self.policy["required_checks"]
        ):
            subject["merge_commit_sha"] = pr["merge_commit_sha"]
        return pr, canonical_sha256(subject)

    def peers(self) -> list[tuple[int, int, str]]:
        peers = self.rows(f"{self.path}/pulls?state=open&sort=created&direction=asc")
        result = []
        for row in peers:
            require(
                _same(row["base"]["repo"]["id"], self.policy["repository_id"])
                and positive(row["number"])
                and positive(row["id"])
                and identity(row["head"]["sha"], 40)
            )
            result.append((row["id"], row["number"], row["head"]["sha"]))
        require(
            [r for r in result if r[2] == self.head]
            == [(self.policy["pull_request_id"], self.number, self.head)],
            "missing_or_shared_head",
        )
        return sorted(result)

    def publication(self) -> Document:
        old = self.get(f"{self.path}/commits/{self.original['head_sha']}")
        new = self.get(f"{self.path}/commits/{self.head}")
        proof = self.receipt
        require(
            old["sha"] == proof["expected_head_sha"]
            and old["commit"]["tree"]["sha"] == self.original["tree_sha"]
            and new["sha"] == self.head
            and [parent["sha"] for parent in new["parents"]] == [old["sha"]]
            and new["commit"]["tree"]["sha"] == proof["tree_sha"]
            and _same(new["author"]["id"], proof["author_id"])
            and _same(new["committer"]["id"], proof["committer_id"]),
            "published_commit_mismatch",
        )
        signature = new["commit"]["verification"]
        valid = proof["signature"] == "verified"
        require(
            signature["verified"] is valid
            and signature["reason"] == ("valid" if valid else "unsigned"),
            "signature_mismatch",
        )
        message = new["commit"]["message"]
        _trailers(message, "Signed-off-by", self.policy["signoff_sha256"])
        _trailers(message, "Co-authored-by", self.policy["coauthor_sha256"])
        return _gate(
            "observed",
            "commit_verified",
            **{
                name: proof[name]
                for name in (
                    "publisher_id",
                    "author_id",
                    "committer_id",
                    "tree_sha",
                    "signature",
                    "dco",
                    "coauthor_id",
                )
            },
        )

    def push(self) -> Document:
        events = self.rows(f"{self.path}/events")
        matches = [
            e
            for e in events
            if e["type"] == "PushEvent" and e["payload"]["head"] == self.head
        ]
        if not matches:
            return _gate("pending", "push_event_not_observed")
        require(len(matches) == 1, "ambiguous_push")
        item = matches[0]
        payload = item["payload"]
        pushed = _time(item["created_at"])
        require(
            type(item["id"]) is str
            and re.fullmatch("[1-9][0-9]{0,24}", item["id"])
            and positive(payload["push_id"])
            and _same(item["actor"]["id"], self.receipt["publisher_id"])
            and item["repo"]["name"] == self.repo
            and _same(item["repo"]["id"], self.policy["repository_id"])
            and _same(payload["repository_id"], self.policy["repository_id"])
            and payload["before"] == self.original["head_sha"]
            and payload["ref"] == "refs/heads/" + self.original["head_ref"]
            and self.confirmation["confirmed_at"]
            <= pushed
            < self.confirmation["expires_at"],
            "push_event_mismatch",
        )
        # The same commit can become current again. The return event might
        # not have arrived yet, even when all three PR reads show this SHA.
        for event in events:
            if event is item:
                continue
            if event["type"] == "PushEvent":
                same_ref = event["payload"]["ref"] == payload["ref"]
            elif event["type"] in ("CreateEvent", "DeleteEvent"):
                same_ref = (
                    event["payload"]["ref_type"] == "branch"
                    and event["payload"]["ref"] == self.original["head_ref"]
                )
            else:
                continue
            if same_ref:
                require(_time(event["created_at"]) < pushed, "branch_or_head_changed")
        return _gate(
            "observed",
            "push_verified",
            event_id=item["id"],
            push_id=payload["push_id"],
            pushed_at=item["created_at"],
        )

    def native_approval(
        self, review: Document, submitted: float, dismissed: dict[int, float]
    ) -> Document:
        op = f"v6:{self.policy['repository_id']}:{self.number}:{self.head}:approval"
        require(
            review["body"] == _approval_payload(self.head, op)[1]["body"],
            "app_approval_unverified",
        )
        if dismissed:
            # A DISMISSED review retains its original submission time. Only
            # the PR's matching dismissal event establishes when it was revoked.
            seen: set[int] = set()
            for event in self.rows(f"{self.path}/issues/{self.number}/events"):
                if event["event"] != "review_dismissed":
                    continue
                rid = event["dismissed_review"]["review_id"]
                require(positive(rid) and rid != review["id"], "dismissal_unverified")
                if rid in dismissed:
                    when = _time(event["created_at"])
                    require(
                        rid not in seen and dismissed[rid] <= when < submitted,
                        "dismissal_unverified",
                    )
                    seen.add(rid)
            require(seen == dismissed.keys(), "dismissal_unverified")
        return _gate("observed", "approved", review_id=review["id"])

    def reviews(self, pr: Document, after: float | None) -> Document:
        reviews = self.rows(f"{self.pr_path}/reviews")
        latest: dict[int, tuple[float, Document]] = {}
        dismissed: dict[int, float] = {}
        original = False
        app_approvals = 0
        for review in reviews:
            who = _actor(review["user"])
            require(positive(review["id"]))
            if review["id"] == self.original["review_id"]:
                require(
                    who == REVIEWER
                    and review["commit_id"] == self.original["head_sha"],
                    "original_review_mismatch",
                )
                original = True
            if review["state"] in ("COMMENTED", "PENDING"):
                continue
            require(
                review["state"] in ("APPROVED", "DISMISSED", "CHANGES_REQUESTED")
                and identity(review["commit_id"], 40)
            )
            when = _time(review["submitted_at"])
            if who == REVIEWER and review["commit_id"] == self.head:
                if review["state"] == "APPROVED":
                    app_approvals += 1
                elif review["state"] == "DISMISSED":
                    dismissed[review["id"]] = when
            previous = latest.get(who[0])
            require(previous is None or previous[0] != when, "ambiguous_latest_review")
            if previous is None or previous[0] < when:
                latest[who[0]] = when, review
        require(original, "original_review_missing")
        require(app_approvals <= 1, "ambiguous_app_approval")
        # Choose each reviewer's latest verdict across the PR before filtering
        # by head. A later verdict on another commit supersedes a head approval.
        valid: dict[int, int] = {}
        app = _gate("pending", "native_approval_missing")
        for uid, (submitted, review) in latest.items():
            if review["commit_id"] != self.head:
                continue
            if after is not None and submitted < after:
                continue
            # Neither a confirmation nor an equal-second timestamp proves
            # that an approval was submitted after the observed push.
            if review["state"] == "APPROVED" and (after is None or submitted == after):
                continue
            if uid == REVIEWER[0]:
                state = review["state"]
                if state == "APPROVED":
                    app = _observe_gate(
                        lambda: self.native_approval(review, submitted, dismissed)
                    )
                else:
                    app = _gate("failed", state.lower(), review_id=review["id"])
            elif (
                review["state"] == "APPROVED"
                and review["user"]["type"] == "User"
                and uid != pr["user"]["id"]
            ):
                if uid == OWNER[0]:
                    valid[uid] = review["id"]
                elif (
                    uid in self.policy["code_owner_ids"]
                    or self.policy["require_last_push_approval"]
                ):
                    login = review["user"]["login"]
                    require(re.fullmatch(r"[A-Za-z0-9-]{1,39}", login))
                    permission = self.get(
                        f"{self.path}/collaborators/{login}/permission"
                    )
                    require(
                        _same(permission["user"]["id"], uid),
                        "reviewer_identity_changed",
                    )
                    if permission["permission"] in ("write", "maintain", "admin"):
                        valid[uid] = review["id"]

        def human(needed: bool, ids: list[int], reason: str) -> Document:
            if not needed:
                return _gate("not_required", "not_required")
            if not ids or any(uid not in valid for uid in ids):
                return _gate("pending", reason)
            return _gate(
                "observed", "approved", review_ids=sorted(valid[uid] for uid in ids)
            )

        owners = self.policy["code_owner_ids"]
        independent = sorted(
            uid for uid in valid if uid != self.receipt["publisher_id"]
        )
        return {
            "native_review": app,
            "owner": human(
                _actor(pr["user"]) != OWNER, [OWNER[0]], "owner_review_required"
            ),
            "code_owners": human(bool(owners), owners, "code_owner_review_required"),
            "last_push": human(
                self.policy["require_last_push_approval"],
                independent,
                "independent_review_required",
            ),
        }

    def threads(self) -> tuple[Document, Document]:
        owner, name = self.repo.split("/")
        variables: Document = {
            "owner": owner,
            "name": name,
            "pr": self.number,
            "after": None,
        }
        previous, total = None, None
        observed: dict[str, bool] = {}
        cursors = set()
        for _ in range(10):
            data = self.get("/graphql", variables=variables)["data"]["repository"]
            require(_same(data["databaseId"], self.policy["repository_id"]))
            pr = data["pullRequest"]
            connection = pr.pop("reviewThreads")
            require(
                str(pr["fullDatabaseId"]) == str(self.policy["pull_request_id"])
                and _same(pr["number"], self.number)
                and pr["headRefOid"] == self.head
                and pr["baseRefOid"] == self.policy["base_sha"]
                and previous in (None, pr),
                "review_subject_changed",
            )
            previous = pr
            count = connection["totalCount"]
            require(type(count) is int and count >= 0 and total in (None, count))
            total = count
            require(
                type(connection["nodes"]) is list and len(connection["nodes"]) <= 100
            )
            for thread in connection["nodes"]:
                key = thread["id"]
                require(
                    type(key) is str
                    and key
                    and key not in observed
                    and type(thread["isResolved"]) is bool
                )
                observed[key] = thread["isResolved"]
            info = connection["pageInfo"]
            if info["hasNextPage"] is False:
                require(len(observed) == count, "thread_inventory_incomplete")
                unresolved = sum(not done for done in observed.values())
                return pr, _gate(
                    "pending" if unresolved else "observed",
                    "open_review_threads" if unresolved else "threads_resolved",
                    open_count=unresolved,
                    total=count,
                    inventory_sha256=canonical_sha256(observed),
                )
            cursor = info["endCursor"]
            require(
                info["hasNextPage"] is True
                and type(cursor) is str
                and cursor
                and cursor not in cursors
            )
            cursors.add(cursor)
            variables["after"] = cursor
        raise Hold("thread_inventory_incomplete")

    def tested_commit(self, target: str, pr: Document, graph: Document) -> str:
        if target == "head":
            return self.head
        if target == "test_merge":
            commit = graph["potentialMergeCommit"]["oid"]
            require(pr["merge_commit_sha"] == commit, "merge_candidate_mismatch")
        else:
            entry = graph["mergeQueueEntry"]
            linked = entry["pullRequest"]
            require(
                entry["id"]
                and _same(linked["number"], self.number)
                and linked["headRefOid"] == self.head
                and linked["baseRefOid"] == self.policy["base_sha"],
                "merge_queue_mismatch",
            )
            commit = entry["headCommit"]["oid"]
        require(identity(commit, 40) and commit != self.head, "merge_candidate_unknown")
        evidence = self.get(f"{self.path}/commits/{commit}")
        require(
            evidence["sha"] == commit
            and [p["sha"] for p in evidence["parents"]]
            == [self.policy["base_sha"], self.head],
            "merge_candidate_mismatch",
        )
        return str(commit)

    def _pr_link(self, row: Document) -> None:
        links = row["pull_requests"]
        require(type(links) is list and len(links) == 1, "ambiguous_run_subject")
        linked = links[0]
        require(
            _same(linked["number"], self.number)
            and _same(linked["id"], self.policy["pull_request_id"])
        )
        for side, expected in (("base", self.policy["base_sha"]), ("head", self.head)):
            ref = linked[side]
            require(
                ref["sha"] == expected
                and ref["ref"] == self.policy[side + "_ref"]
                and _same(ref["repo"]["id"], self.policy["repository_id"]),
                "run_subject_mismatch",
            )

    def workflow(
        self,
        runs: list[Document],
        workflow_id: int,
        commit: str,
        after: float,
        *,
        queued: bool = False,
    ) -> Document:
        selected = [r for r in runs if _same(r["workflow_id"], workflow_id)]
        if not selected:
            return _gate("pending", "workflow_trigger_missing", workflow_id=workflow_id)
        require(len(selected) == 1, "ambiguous_workflow_run")
        run = selected[0]
        self._pr_link(run)
        require(
            run["head_sha"] == commit
            and run["event"] == ("merge_group" if queued else "pull_request")
            and _same(run["repository"]["id"], self.policy["repository_id"])
            and _same(run["head_repository"]["id"], self.policy["repository_id"])
            and _time(run["created_at"]) >= after
            and positive(run["check_suite_id"]),
            "workflow_run_mismatch",
        )
        return _completion(
            run,
            "workflow",
            run_id=run["id"],
            workflow_id=workflow_id,
            suite_id=run["check_suite_id"],
        )

    def check(
        self,
        checks: list[Document],
        requirement: Document,
        commit: str,
        after: float,
        *,
        workflow: Document | None = None,
    ) -> Document:
        name = requirement["name"]
        selected = [r for r in checks if r["name"] == name]
        if not selected:
            return _gate("pending", "check_missing")
        require(len(selected) == 1, "ambiguous_check")
        check = selected[0]
        require(
            check["head_sha"] == commit
            and _same(check["app"]["id"], requirement["app_id"]),
            "check_subject_mismatch",
        )
        if workflow is not None:
            self._pr_link(check)
            require(
                _same(check["check_suite"]["id"], workflow["suite_id"]),
                "check_run_mismatch",
            )
        else:
            op = f"v6:{self.policy['repository_id']}:{self.number}:{self.head}:check"
            resource = {
                "head_sha": self.head,
                "name": REVIEW_CHECK_NAME,
                "external_id": REVIEW_CHECK_EXTERNAL_ID,
            }
            marker = effect_tag(
                op, canonical_sha256({"resource": resource, "operation_id": op})
            )
            require(
                check["external_id"] == REVIEW_CHECK_EXTERNAL_ID
                and check["output"]["text"] == marker,
                "app_check_unverified",
            )
        result = _completion(check, "check", check_id=check["id"])
        if check["status"] == "completed":
            require(
                check.get("started_at") is not None
                and check.get("completed_at") is not None,
                "check_time_missing",
            )
            require(
                after <= _time(check["started_at"]) <= _time(check["completed_at"]),
                "stale_check",
            )
        if workflow is None and result["state"] == "observed":
            expected = review_check_outcome(
                policy="auto-approve", review_status="complete", required_fixes=False
            )
            output = check["output"]
            require(
                output["title"] == expected.title
                and output["summary"] == expected.summary,
                "partial_or_unknown_review",
            )
        return result

    def snapshot(self) -> tuple[Document, list[tuple[int, int, str]], str]:
        pr, pr_digest = self.pr()
        peers = self.peers()
        gates = {"publication": self.publication(), "trigger": _observe_gate(self.push)}
        start = gates["trigger"].get("pushed_at")
        pushed = _time(start) if start else None
        gates.update(self.reviews(pr, pushed))
        after = pushed if pushed is not None else self.confirmation["confirmed_at"]
        graph, gates["threads"] = self.threads()
        gates["protections"] = (
            _gate("observed", "github_reports_clean")
            if graph["reviewDecision"] == "APPROVED"
            and graph["mergeStateStatus"] == "CLEAN"
            else _gate("pending", "repository_protections_outstanding")
            if graph["reviewDecision"] in ("REVIEW_REQUIRED", "CHANGES_REQUESTED")
            or graph["mergeStateStatus"]
            in ("BLOCKED", "BEHIND", "DIRTY", "UNSTABLE", "DRAFT")
            else _gate("unknown", "repository_protections_unverified")
        )
        targets: dict[str, tuple[str, list[Document], list[Document]]] = {}
        unavailable: dict[str, Document] = {}
        for target in dict.fromkeys(
            ["head"] + [item["target"] for item in self.policy["required_checks"]]
        ):
            try:
                commit = self.tested_commit(target, pr, graph)
                runs = self.inventory(
                    f"/actions/runs?head_sha={commit}", "workflow_runs"
                )
                checks = self.inventory(
                    f"/commits/{commit}/check-runs?filter=all", "check_runs"
                )
                targets[target] = commit, runs, checks
            except Hold as exc:
                unavailable[target] = _gate("unknown", str(exc))
            except _INCOMPLETE:
                unavailable[target] = _gate("unknown", "github_evidence_unreadable")
        if "head" in unavailable:
            gates["review_workflow"] = gates["app_check"] = unavailable["head"]
        else:
            _, runs, checks = targets["head"]
            gates["review_workflow"] = _observe_gate(
                lambda: self.workflow(
                    runs, self.policy["review_workflow_id"], self.head, after
                )
            )
            gates["app_check"] = _observe_gate(
                lambda: self.check(
                    checks,
                    {"name": REVIEW_CHECK_NAME, "app_id": APP_ID},
                    self.head,
                    after,
                )
            )

        def required_check(item: Document) -> Document:
            target = item["target"]
            if target in unavailable:
                return unavailable[target]
            commit, runs, checks = targets[target]
            workflow = self.workflow(
                runs, item["workflow_id"], commit, after, queued=target == "merge_queue"
            )
            if workflow["state"] == "observed":
                workflow.update(
                    self.check(checks, item, commit, after, workflow=workflow)
                )
            return dict(workflow, tested_sha=commit)

        for index, item in enumerate(self.policy["required_checks"]):
            result = _observe_gate(lambda: required_check(item))
            gates[f"{item['kind']}_{index}"] = dict(
                result, name=item["name"], target=item["target"]
            )
        return gates, peers, pr_digest


def _completion(row: Document, label: str, **ids: int) -> Document:
    status, result = row["status"], row["conclusion"]
    if status == "waiting" or result == "action_required":
        return _gate("pending", "actions_approval_required", **ids)
    if status in ("queued", "pending", "requested", "in_progress") and result is None:
        return _gate("pending", label + "_pending", **ids)
    require(
        status == "completed"
        and result
        in (
            "success",
            "failure",
            "neutral",
            "cancelled",
            "timed_out",
            "skipped",
            "stale",
            "startup_failure",
        ),
        "unrecognized_check_state",
    )
    return _gate(
        "observed" if result == "success" else "failed", label + "_" + result, **ids
    )


def _observe(evidence: StatusEvidence, *, http: GitHubHttp, token: str) -> Document:
    """Compare two independent snapshots and finish with a fresh PR read."""
    policy = evidence.policy
    report: Document = {
        "schema": "reviewsensei.autofix-observation/1",
        "qualification": evidence.publication["qualification"],
        "receipt_digest": policy["receipt_digest"],
        "source_kind": evidence.confirmation["source_kind"],
        "source_id": evidence.confirmation["source_id"],
        "confirmation_actor_id": evidence.confirmation["actor_id"],
        "reader_id": policy["reader_id"],
        "original_review_id": evidence.request["review_id"],
        "proposal_digest": policy["proposal_digest"],
        "repository": policy["repository"],
        "pull_request": policy["pull_request"],
        "original_head": policy["expected_head_sha"],
        "head": policy["commit_sha"],
        "base": policy["base_sha"],
        "authorized_effects": [],
        "canary_qualified": False,
    }
    try:
        require(
            http.api_url == "https://api.github.com" and token.strip(),
            "independent_reader_required",
        )
        reader = _Reader(evidence, http, token)
        user = reader.get("/user")
        require(
            _same(user["id"], policy["reader_id"]) and user["type"] == "User",
            "independent_reader_mismatch",
        )
        first = reader.snapshot()
        gates, peers, pr_digest = reader.snapshot()
        require(first == (gates, peers, pr_digest), "observation_changed")
        _, final_digest = reader.pr()
        require(final_digest == pr_digest, "observation_changed")
        report["gates"] = gates
        for state in ("unknown", "failed", "pending"):
            blocked = [
                item["reason"] for item in gates.values() if item["state"] == state
            ]
            if blocked:
                return dict(report, state=state, reason=blocked[0])
        return dict(report, state="observed", reason="independent_gates_observed")
    except Hold as exc:
        return dict(report, state="unknown", reason=str(exc))
    except _INCOMPLETE:
        return dict(report, state="unknown", reason="github_evidence_unreadable")


_NEXT = {
    "workflow_trigger_missing": "Check the original push trigger and workflow filters.",
    "push_event_not_observed": "Confirm delivery of the original push event before treating later checks as fresh.",
    "actions_approval_required": "Inspect the pending approval in GitHub Actions.",
    "native_approval_missing": "Check the current native ReviewSensei review and any withheld finalization.",
    "changes_requested": "Inspect the native change request on this commit.",
    "open_review_threads": "Inspect the unresolved review threads.",
    "branch_or_head_changed": "Reconcile the changed branch against the original publication.",
    "independent_reader_mismatch": "Use the independently enrolled read identity.",
}


def observe_status(
    evidence: StatusEvidence, *, http: GitHubHttp, token: str
) -> Document:
    """Return a snapshot only. Never use this result as permission to merge."""
    report = _observe(evidence, http=http, token=token)
    default = {
        "unknown": "Reconcile the original evidence and repeat this read-only observation.",
        "pending": "Wait for the outstanding gates and repeat this read-only observation.",
        "failed": "Inspect the failed gates on the published commit.",
        "observed": "Verify all current GitHub protections separately before any decision.",
    }
    report["next_action"] = _NEXT.get(report["reason"], default[report["state"]])
    if report["qualification"] == "live":
        root = "https://github.com/" + report["repository"]
        pr = f"{root}/pull/{report['pull_request']}"
        report["links"] = {
            "pull_request": pr,
            "commit": root + "/commit/" + report["head"],
            "event_inventory": "https://api.github.com/repos/"
            + report["repository"]
            + "/events",
        }
        for gate in report.get("gates", {}).values():
            if "review_id" in gate:
                gate["review_url"] = f"{pr}#pullrequestreview-{gate['review_id']}"
            if "run_id" in gate:
                gate["run_url"] = f"{root}/actions/runs/{gate['run_id']}"
            if "check_id" in gate:
                gate["check_url"] = f"{root}/runs/{gate['check_id']}"
    return report
