"""Read a single PR's native approval evidence. This never publishes a check."""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPOS = {
    "malsabbagh/review-sensei": 1336322077,
    "malsabbagh/code-sensei": 1430446779,
    "malsabbagh/qa-sensei": 1451025368,
    "malsabbagh/manager-sensei": 1451025198,
    "malsabbagh/review-sensei-stable-canary": 1492927857,
}
OWNER = (13791232, "malsabbagh", "User")
REVIEWER = (317764649, "reviewsensei[bot]", "Bot")
APP_ID = 4619866
SHA = re.compile(r"[a-f0-9]{40}")
MAX_PAGES = 20
MAX_BYTES = 8 * 1024 * 1024


class Hold(ValueError):
    """Fixed, local diagnostic for a fail-closed preflight."""


def require(ok, reason):
    if not ok:
        raise Hold(reason)


def id_ok(value):
    return type(value) is int and value > 0


@dataclass(frozen=True)
class Subject:
    repo: str
    pr: int
    head: str

    def validate(self):
        require(self.repo in REPOS, "repository_not_allowlisted")
        require(id_ok(self.pr), "invalid_pr_number")
        require(
            isinstance(self.head, str) and SHA.fullmatch(self.head),
            "invalid_expected_head",
        )


@dataclass(frozen=True)
class Evidence:
    subject: Subject
    author_id: int
    app_check_id: int
    app_review_id: int
    owner_review_id: int | None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Hold("unexpected_api_redirect")


def github_get(path):
    # The caller constructs every path. Do not follow redirects or accept URLs
    # from a PR, an event, an artifact or a pagination response.
    headers = {
        "Accept": "application/vnd.github+json",
        "Cache-Control": "no-cache",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ReviewSensei-named-approval-preflight",
    }
    if token := os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    request = Request(f"https://api.github.com{path}", headers=headers)
    try:
        with build_opener(NoRedirect()).open(request, timeout=15) as res:
            require(res.status == 200, "github_read_failed")
            raw = res.read(MAX_BYTES + 1)
    except HTTPError as exc:
        exc.close()
        raise Hold("github_read_failed") from None
    require(len(raw) <= MAX_BYTES, "response_size_limit")
    return json.loads(raw)


def scan(get, path, *, params=None, key=None):
    rows = []
    seen = set()
    total = None
    for index in range(1, MAX_PAGES + 1):
        query = urlencode({**(params or {}), "page": index, "per_page": 100})
        page = get(f"{path}?{query}")
        if key:
            count = page["total_count"]
            require(type(count) is int and count >= 0, "invalid_page_total")
            require(total in (None, count), "changing_page_total")
            total = count
            page = page[key]
        require(isinstance(page, list) and len(page) <= 100, "invalid_page")
        for row in page:
            rid = row["id"]
            require(id_ok(rid) and rid not in seen, "ambiguous_page")
            seen.add(rid)
            rows.append(row)
        if len(page) < 100:
            require(total in (None, len(rows)), "incomplete_page_total")
            return rows
    raise Hold("page_limit")


def actor(user):
    uid, login, kind = user["id"], user["login"], user["type"]
    require(id_ok(uid) and isinstance(login, str) and login, "invalid_actor")
    require(kind in {"User", "Bot", "Organization"}, "invalid_actor_type")
    return uid, login.lower(), kind


def latest(reviews, identity, head, missing):
    decisions = []
    for review in reviews:
        who = actor(review["user"])
        if who[0] != identity[0] and who[1] != identity[1]:
            continue
        require(who == identity, "reviewer_identity_changed")
        state = review["state"]
        if state in {"PENDING", "COMMENTED"}:
            continue  # neither is a verdict
        require(
            state in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}, "unknown_verdict"
        )
        require(
            isinstance(review["commit_id"], str) and SHA.fullmatch(review["commit_id"]),
            "invalid_review_subject",
        )
        submitted = datetime.fromisoformat(
            review["submitted_at"].replace("Z", "+00:00")
        )
        require(submitted.utcoffset() is not None, "invalid_submission_time")
        decisions.append((submitted, review["id"], state, review["commit_id"]))
    require(decisions, missing)
    last, rid, state, commit = max(decisions)
    require(
        len({(row[2], row[3]) for row in decisions if row[0] == last}) == 1,
        "ambiguous_latest_review",
    )
    require(state == "APPROVED" and commit == head, missing)
    return rid


def snapshot(get, subject):
    prefix = f"/repos/{subject.repo}"
    pr_path = f"{prefix}/pulls/{subject.pr}"
    pr = get(pr_path)
    require(pr["number"] == subject.pr and pr["state"] == "open", "pr_not_open")
    require(pr["draft"] is False, "pr_is_draft")
    require(pr["head"]["sha"] == subject.head, "pr_head_changed")
    base = pr["base"]["repo"]
    require(
        id_ok(base["id"])
        and base["id"] == REPOS[subject.repo]
        and base["full_name"] == subject.repo
        and base["owner"]["id"] == OWNER[0]
        and pr["base"]["ref"] == "main",
        "pr_base_mismatch",
    )
    author = actor(pr["user"])
    require(
        (author[0] != OWNER[0] and author[1] != OWNER[1]) or author == OWNER,
        "author_identity_changed",
    )
    # A named status check is indexed by commit, not PR. Do not project an
    # author-specific decision if another open PR, even on another base,
    # shares this head. Include drafts; do not trust check_runs.pull_requests.
    peers = scan(
        get,
        f"{prefix}/pulls",
        params={"state": "open", "sort": "created", "direction": "asc"},
    )
    # GitHub attaches checks to (BASE repository, commit). Branches from
    # different forks can carry exactly the same commit; that is a collision
    # for this projection too. ANY open peer with this SHA holds BOTH PRs,
    # regardless of the source/head repository. See the shared commit rule in
    # docs/named-approval-preflight.md; filtering by head.repo is incorrect.
    require(
        all(
            id_ok(p["base"]["repo"]["id"])
            and p["base"]["repo"]["id"] == REPOS[subject.repo]
            for p in peers
        ),
        "peer_base_mismatch",
    )
    require(
        all(
            id_ok(p["number"])
            and isinstance(p["head"]["sha"], str)
            and SHA.fullmatch(p["head"]["sha"])
            for p in peers
        ),
        "invalid_peer_subject",
    )
    peer_heads = tuple(sorted((p["id"], p["number"], p["head"]["sha"]) for p in peers))
    matches = [number for _, number, head in peer_heads if head == subject.head]
    require(matches == [subject.pr], "missing_or_shared_head")
    reviews = scan(get, f"{pr_path}/reviews")
    app_review = latest(reviews, REVIEWER, subject.head, "needs_reviewsensei_approval")
    owner_review = None
    if author != OWNER:
        owner_review = latest(reviews, OWNER, subject.head, "needs_owner_approval")
    checks = scan(
        get,
        f"{prefix}/commits/{subject.head}/check-runs",
        params={"filter": "all", "app_id": APP_ID, "check_name": "ReviewSensei"},
        key="check_runs",
    )
    require(len(checks) == 1, "missing_or_ambiguous_app_check")
    check = checks[0]
    require(
        check["name"] == "ReviewSensei"
        and check["app"]["id"] == APP_ID
        and check["head_sha"] == subject.head
        and check["status"] == "completed"
        and check["conclusion"] == "success",
        "app_check_not_successful",
    )
    return Evidence(
        subject, author[0], check["id"], app_review, owner_review
    ), peer_heads


def assess(subject, get=github_get):
    subject.validate()
    try:
        before, first_peers = snapshot(get, subject)
        after, last_peers = snapshot(get, subject)
        require(first_peers == last_peers, "peer_listing_changed")
        require(before == after, "approval_evidence_changed")
        # Bookend the last scan: a synchronize/close while reading the final
        # review or check page must not return evidence for an obsolete head.
        end = get(f"/repos/{subject.repo}/pulls/{subject.pr}")
        require(
            end["head"]["sha"] == subject.head
            and end["state"] == "open"
            and end["draft"] is False
            and end["base"]["ref"] == "main",
            "pr_changed_during_read",
        )
        return after
    except Hold:
        raise
    except (
        OSError,
        HTTPException,
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
        OverflowError,
    ):
        raise Hold("incomplete_github_evidence") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", choices=REPOS)
    parser.add_argument("pr", type=int)
    parser.add_argument("head")
    args = parser.parse_args()
    try:
        evidence = assess(Subject(args.repo, args.pr, args.head))
    except Hold as exc:
        print(json.dumps({"review_policy": "hold", "reason": str(exc)}))
        return 1
    print(json.dumps({"review_policy": "observed", "evidence": asdict(evidence)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
