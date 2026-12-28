"""Verify later native App approval without inference or any GitHub mutation.

This module only supports GitHub-hosted/approved hosted runner records for
canonical same-repository PRs. Raw historical logs never leave the process.
"""

import base64
import hashlib
import http.client
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import zipfile
import zlib
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlencode, urlsplit

REPO = "malsabbagh/review-sensei"
REPO_ID = 1336322077
CALLER = ".github/workflows/review-sensei-review.yml"
REUSABLE_PATH = f"{REPO}/.github/workflows/review-sensei-v6.yml"
MARKER = "Route ReviewSensei approval-only retry v1"
REVIEW = "Run ReviewSensei v6 review"
EFFECT_TRAILER = re.compile(
    r"(?:^|\n)<!-- reviewsensei:v6:effect op=\S+ sha256=[0-9a-f]{64} -->\Z"
)
PROVIDER_FAILURES = frozenset(
    {
        "provider_failed",
        "v6_batch_partial:provider_failed",
        "v6_batch_unverified:provider_failed",
    }
)
RESCAN_EVENTS = frozenset({"issue_comment", "workflow_dispatch"})
REVIEW_PAGE_LIMIT = 20
REVIEW_READ_SECONDS = 60.0
DISCOVERY_SECONDS = 60.0
# The standalone inspector runs without the product package or a policy checkout.
# An installed retry can only reduce this independent verifier ceiling.
MAX_RECOVERY_REQUESTS = 512
# This immutable runner emitted its serialized final outcome immediately before exit 1.
# No other pre-marker format is admitted without independent qualification.
LEGACY_DEFERRED_SOURCES = {
    # Peeled source -> immutable, verified annotated v6 tag object that shipped it.
    "64a44a7e185f66177e58b7f0e1f06b06a27c03c2": "99d9e45da7b8d0558bb60c5a79711f1c1b2d70b9",
}
# GitHub adds its own setup and teardown steps around the declared v1 steps.
PLAN_STEPS = (
    "Resolve hosted runner label",
    "Check out the reusable workflow source",
    "Check out trusted default-branch policy",
    "Set up Python",
    "Bind the event and choose the configured analysis runner",
)
DECLARED_STEPS = (
    "Validate trusted v6 inputs and reject fork head execution",
    "Load the pinned approval-only retry verifier",
    MARKER,
    "Check out the same trusted policy as the planner",
    "Set up Python",
    "Install ReviewSensei v6 runner",
    REVIEW,
    "Retain canary package receipt",
    "Upload diagnostics artifact",
)
HOSTED_SWITCH = b"      hosted_runner: ${{ toJSON(github.event.repository.private) == 'false' && 'ubuntu-latest' || 'ubicloud-standard-2' }}\n"
APP = ("reviewsensei[bot]", 317764649, "Bot")
APP_ID = 4619866
ACTIONS = ("github-actions[bot]", 41898282, "Bot")


class Ineligible(Exception):
    """An ordinary no-op for the listener, a hard stop on an actual retry."""


def require(condition, reason):
    if not condition:
        raise Ineligible(reason)


def number(value):
    require(re.fullmatch(r"[1-9][0-9]*", str(value)), "Invalid GitHub ID.")
    return int(value)


def timestamp(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.utcoffset() is not None, "Missing GitHub timestamp offset.")
    return result


def actor(user):
    return user["login"], user["id"], user["type"]


def gh_env():
    # A CLI subprocess can follow redirects outside the shared request
    # allowance. Use only the bounded downloader, including for inspection.
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token or not token.strip():
        raise Ineligible("A bounded GitHub read requires GITHUB_TOKEN or GH_TOKEN.")
    env["GH_TOKEN"] = token
    return env


def api(path, *, repository=REPO, timeout=30):
    endpoint = f"repos/{repository}/{path}".rstrip("/")
    env = gh_env()
    command = [sys.executable, "-I", "-B", __file__, "--metadata", endpoint]

    def read_metadata(stream):
        data = stream.read(MAX_METADATA_BYTES + 1)
        require(len(data) <= MAX_METADATA_BYTES, "Metadata exceeds the size limit.")
        return data

    # Never parse a successful-looking prefix from a failed downloader.
    return json.loads(_read_child(command, env, read_metadata, timeout, "Metadata"))


class RecoveryRequests:
    """One allowance across all metadata reads and redirected log downloads."""

    def __init__(self, limit):
        require(type(limit) is int and limit > 0, "Invalid recovery request limit.")
        self.remaining = min(limit, MAX_RECOVERY_REQUESTS)
        self.spent = 0

    def reserve(self, count):
        require(self.remaining >= count, "Recovery request limit exhausted.")
        self.remaining -= count
        self.spent += count

    def read(self, path, *, repository=REPO, timeout=30):
        self.reserve(1)
        return api(path, repository=repository, timeout=timeout)

    def outcome(self, repository, job):
        # Reserve the Actions endpoint and signed download before either I/O.
        self.reserve(2)
        return read_job_outcome(repository, job)


class Context(NamedTuple):
    repository: str
    repository_id: int
    default_branch: str
    workflow_id: int
    requests: RecoveryRequests


def consumer_context(slug, rid, requests):
    # Ignore workflow inputs: only GitHub's built-ins and independent API metadata.
    require(
        re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", slug)
        and not {".", ".."}.intersection(slug.split("/")),
        "Invalid repository.",
    )
    meta = requests.read("", repository=slug)
    default = meta.get("default_branch")
    require(
        meta["full_name"].casefold() == slug.casefold()
        and number(meta["id"]) == number(rid)
        and isinstance(default, str)
        and bool(default),
        "Unbound repository.",
    )
    workflow = requests.read(
        "actions/workflows/review-sensei-review.yml", repository=slug
    )
    require(workflow["path"] == CALLER, "Unbound consumer workflow.")
    return Context(slug, number(meta["id"]), default, number(workflow["id"]), requests)


def binding(pr, ctx, *, selected_pr=None):
    head, base = pr["head"], pr["base"]
    pr_number = number(pr["number"])
    # Only workflow listing can exclude an authenticated sibling PR.
    # Its parent may be a stack branch, even for an identical head SHA.
    other_pr = selected_pr is not None and pr_number != selected_pr
    require(
        number(head["repo"]["id"]) == number(base["repo"]["id"]) == ctx.repository_id
        and isinstance(base["ref"], str)
        and bool(base["ref"].strip())
        and (other_pr or base["ref"] == ctx.default_branch)
        and all(re.fullmatch(r"[0-9a-f]{40}", item["sha"]) for item in (head, base)),
        "Untrusted PR repositories, base or commits.",
    )
    return pr_number, head["sha"], base["sha"]


def run_binding(run, *, ctx, selected_pr=None):
    path, workflow_id, event = CALLER, ctx.workflow_id, "pull_request"
    require(
        run["path"] == path
        and number(run["workflow_id"]) == workflow_id
        and run["event"] == event
        and number(run["repository"]["id"])
        == number(run["head_repository"]["id"])
        == ctx.repository_id
        and len(run["pull_requests"]) == 1,
        "Unexpected workflow, repository or PR association.",
    )
    target = binding(run["pull_requests"][0], ctx, selected_pr=selected_pr)
    require(run["head_sha"] == target[1], "Run SHA differs from PR.")
    return target


def discovery_reader(ctx):
    """Bound a whole workflow search, including nested attempt and job reads."""
    deadline = time.monotonic() + DISCOVERY_SECONDS

    def read(path, *, repository=ctx.repository):
        remaining = deadline - time.monotonic()
        require(remaining > 0, "Workflow discovery timed out.")
        try:
            result = ctx.requests.read(
                path, repository=repository, timeout=min(30, remaining)
            )
        except subprocess.TimeoutExpired:
            raise Ineligible("Workflow discovery timed out.") from None
        require(time.monotonic() < deadline, "Workflow discovery timed out.")
        return result

    return read


def pr_run_listing(ctx, pr, head, read):
    """Capture immutable identities and attempt states before nested job reads."""
    data = read(
        f"actions/workflows/{ctx.workflow_id}/runs?event=pull_request&head_sha={head}&per_page=100",
    )
    runs = data["workflow_runs"]
    require(
        type(data["total_count"]) is int and data["total_count"] == len(runs) <= 100,
        "Incomplete PR workflow history.",
    )
    seen = set()
    matching = []
    inventory = {}
    for run in runs:
        target = run_binding(run, ctx=ctx, selected_pr=pr)
        run_id = number(run["id"])
        require(
            target[1] == head
            and run_id not in seen
            and type(run["run_attempt"]) is int
            and run["run_attempt"] > 0,
            "Ambiguous PR history.",
        )
        seen.add(run_id)
        # A head filter can return other PRs. Count and authenticate all
        # rows before excluding a run with a single distinct PR binding.
        if target[0] != pr:
            continue
        matching.append(run)
        inventory[run_id] = (
            target,
            run["run_attempt"],
            run["status"],
            run["conclusion"],
        )
    return matching, inventory


def unique_pr_run(ctx, pr, head):
    """Prove a skipped draft caller ran no steps, including on the retry."""
    read = discovery_reader(ctx)
    runs, inventory = pr_run_listing(ctx, pr, head, read)
    active = []
    for run in runs:
        run_id = number(run["id"])
        # GitHub may report success when the caller job was gated off. Neither
        # workflow conclusion alone proves that this run did no review work.
        if run["conclusion"] not in ("skipped", "success"):
            active.append(run)
            continue
        require(
            run["status"] == "completed" and run["run_attempt"] == 1,
            "Unconfirmed skipped caller.",
        )
        jobs = read(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100")
        if not skipped_caller(attempt_jobs(run_id, head, jobs, attempt=1)):
            require(run["conclusion"] != "skipped", "Unconfirmed skipped caller.")
            active.append(run)
    require(
        len({row[0] for row in inventory.values()}) == len(active) == 1,
        "No unique original PR review run.",
    )
    return active[0], inventory


def require_failed_first_attempt(run):
    require(
        run["status"] == "completed"
        and run["conclusion"] == "failure"
        and type(run["run_attempt"]) is int
        and run["run_attempt"] == 1,
        "No failed first attempt to reconcile.",
    )


def confirm_original_pr_run(ctx, target, run_id, *, attempt):
    pr, head, _ = target
    found, inventory = unique_pr_run(ctx, pr, head)
    require(
        found["id"] == run_id and run_binding(found, ctx=ctx) == target,
        "Original PR history changed.",
    )
    if attempt is None:
        require_failed_first_attempt(found)
    else:
        require(found["run_attempt"] == attempt, "PR retry attempt changed.")
    return inventory


def attempt_jobs(run_id, head, data, *, attempt):
    """Check the complete job inventory before using even a skipped step."""
    jobs = data["jobs"]
    require(
        type(jobs) is list
        and type(data["total_count"]) is int
        and data["total_count"] == len(jobs) <= 100
        and all(
            j["run_id"] == run_id
            and j["head_sha"] == head
            and type(j["run_attempt"]) is int
            and j["run_attempt"] == attempt
            and j["status"] == "completed"
            for j in jobs
        ),
        "Incomplete or mismatched attempt jobs.",
    )
    return jobs


def skipped_caller(jobs):
    """Only a single, verified, zero-step caller proves no review ran."""
    return (
        len(jobs) == 1
        and jobs[0]["name"] == "review"
        and jobs[0]["conclusion"] == "skipped"
        and jobs[0]["steps"] == []
    )


def _strip_step_wrappers(steps, declared):
    if type(steps) is not list or not all(type(s) is dict for s in steps):
        return None
    names = [s.get("name") for s in steps]
    if names[:1] == ["Set up job"]:
        names.pop(0)
    if names[-1:] == ["Complete job"]:
        names.pop()
    # GitHub lists post actions in reverse order. A skipped action may
    # have no post step. Never accept a generic 'Post ...' prefix.
    actions = (
        PLAN_STEPS[1:4]
        if declared == PLAN_STEPS
        else (DECLARED_STEPS[1], DECLARED_STEPS[3], DECLARED_STEPS[4])
    )
    post = []
    for action in actions:
        if names[-1:] == [f"Post {action}"]:
            names.pop()
            post.append(action)
    if any(action not in names for action in post):
        return None
    return tuple(names)


def known_step_layout(steps, declared):
    """Only the declared steps and GitHub's ordered action wrappers may run."""
    return _strip_step_wrappers(steps, declared) == declared


def known_plan(steps, *, allow_prefix=False):
    if steps == []:
        return True
    names = _strip_step_wrappers(steps, PLAN_STEPS)
    if names is None:
        return False
    if allow_prefix:
        return names == PLAN_STEPS[: len(names)]
    return names == PLAN_STEPS


def review_job(run_id, head, data, *, success=False):
    """Authenticate the exact first-attempt plan and review steps on either run."""
    conclusion = "success" if success else "failure"
    jobs = attempt_jobs(run_id, head, data, attempt=1)
    require(
        len(jobs) == 2
        and {(j["name"], j["conclusion"]) for j in jobs}
        == {("review / plan", "success"), ("review / v6", conclusion)},
        "Unexpected first-attempt review jobs.",
    )
    job = next(j for j in jobs if j["name"] == "review / v6")
    require(
        known_step_layout(job["steps"], DECLARED_STEPS),
        "Unknown approval-only workflow steps.",
    )
    names = [step["name"] for step in job["steps"]]
    require(
        (
            job["labels"] == ["ubuntu-latest"]
            or (job["labels"] == ["ubicloud-standard-2"])
        )
        and [s["conclusion"] for s in job["steps"] if s["name"] == MARKER]
        == ["success"]
        and [
            (s["name"], s["conclusion"])
            for s in job["steps"]
            if s["conclusion"] not in ("success", "skipped")
        ]
        == ([] if success else [(REVIEW, "failure")])
        and job["steps"][names.index(REVIEW)]["conclusion"] == conclusion,
        "Older workflow, unsupported runner or unrelated step failure.",
    )
    return job


class ReviewIdentity(NamedTuple):
    review_id: int
    state: str | None
    commit_id: str | None
    submitted_at: str | None
    author: tuple | None
    marker_sha256: str | None


class Approval(NamedTuple):
    review_id: int
    submitted_at: datetime
    check_id: int
    publications: dict[int, datetime]
    change_requests: dict[int, datetime]
    coincident_effects: frozenset[int]
    approvals: dict[int, datetime]
    identities: dict[int, ReviewIdentity]


def publication_identity(review):
    """Compare the operation and payload marker without retaining review bodies."""
    if review.get("state") in ("COMMENTED", "CHANGES_REQUESTED"):
        match = EFFECT_TRAILER.search((review.get("body") or "").rstrip())
        if match:
            return hashlib.sha256(match.group().lstrip("\n").encode()).hexdigest()
    return None


class ReviewReads:
    """Share the request and time limits across all live approval reads."""

    def __init__(self, requests):
        self.requests = requests
        self.pages = REVIEW_PAGE_LIMIT
        self.seconds = REVIEW_READ_SECONDS
        self.tail: tuple[str, tuple] | None = None
        self.review_count = 0

    def read(self, repository, path):
        require(self.seconds > 0, "App review history timed out.")
        start = time.monotonic()
        try:
            result = self.requests.read(
                path, repository=repository, timeout=min(30, self.seconds)
            )
        except subprocess.TimeoutExpired:
            raise Ineligible("App review history timed out.") from None
        self.seconds -= time.monotonic() - start
        require(self.seconds > 0, "App review history timed out.")
        return result

    def page(self, repository, path):
        require(self.pages > 0, "Incomplete App review history.")
        self.pages -= 1
        rows = self.read(repository, path)
        require(type(rows) is list and len(rows) <= 100, "Invalid App review page.")
        return rows

    @staticmethod
    def page_identity(rows):
        return tuple(
            ReviewIdentity(
                number(r["id"]),
                r.get("state"),
                r.get("commit_id"),
                r.get("submitted_at"),
                actor(r["user"]) if r.get("user") else None,
                publication_identity(r),
            )
            for r in rows
        )

    def confirm_tail(self, repository):
        # GitHub lists reviews chronologically. A new submission changes
        # the last non-full page, including an initially empty next page.
        # One bounded read verifies the end without restarting either search.
        if self.tail is None:
            raise Ineligible("Missing final review page.")
        path, expected = self.tail
        rows = self.page(repository, path)
        require(
            self.page_identity(rows) == expected,
            "Review history changed during the final workflow listing.",
        )

    def confirm_end(self, repository, pr):
        # Once the closing inventory and individual review IDs match, check
        # the first position beyond the verified chronological history. A
        # later publication need not dismiss the selected approval.
        require(self.review_count > 0, "Missing App review history.")
        path = f"pulls/{pr}/reviews?per_page=1&page={self.review_count + 1}"
        require(not self.page(repository, path), "A new review was submitted.")

    def app_identities(self, repository, pr, head):
        """Keep only comparison fields and marker digests across pages."""
        seen = set()
        identities = {}
        page = 1
        while True:
            path = f"pulls/{pr}/reviews?per_page=100&page={page}"
            rows = self.page_identity(self.page(repository, path))
            for review in rows:
                review_id = review.review_id
                require(review_id not in seen, "Overlapping App review pages.")
                seen.add(review_id)
                if review.author == APP and review.commit_id == head:
                    require(isinstance(review.state, str), "Missing App review state.")
                    identities[review_id] = review
            if len(rows) < 100:
                self.tail = path, rows
                self.review_count = len(seen)
                return identities
            page += 1


def current_check(target, ctx, read):
    _, head, _ = target
    checks = read(
        f"commits/{head}/check-runs?app_id={APP_ID}&check_name=ReviewSensei"
        "&filter=all&per_page=100",
    )
    require(
        type(checks["total_count"]) is int
        and checks["total_count"] == len(checks["check_runs"]) == 1,
        "Missing or ambiguous App check.",
    )
    return verified_check_id(checks["check_runs"][0], target, ctx)


def verified_check_id(check, target, ctx):
    require(
        type(check.get("id")) is int
        and check["id"] > 0
        and check["app"]["id"] == APP_ID
        and check["name"] == "ReviewSensei"
        and check["external_id"] == "reviewsensei-review-v1"
        and check["head_sha"] == target[1]
        and check["status"] == "completed"
        and check["conclusion"] == "success"
        and len(check["pull_requests"]) == 1
        and binding(check["pull_requests"][0], ctx) == target,
        "App check is not a unique success for this PR and commit.",
    )
    return check["id"]


def confirm_live_target(target, ctx, check_id, read):
    live = read(f"pulls/{target[0]}")
    require(
        live["state"] == "open"
        and live["draft"] is False
        and binding(live, ctx) == target,
        "PR closed, draft or no longer at the original head and base.",
    )
    require(
        current_check(target, ctx, read) == check_id,
        "App check changed while reading native reviews.",
    )


def current_approval(target, failed_at, *, ctx, reads, read, final_snapshot=None):
    pr, head, _ = target
    check_id = current_check(target, ctx, read)
    identities = reads.app_identities(ctx.repository, pr, head)
    app_reviews = identities.values()
    verdicts = [
        r
        for r in app_reviews
        if r.state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED")
    ]
    latest = max(
        (r for r in verdicts if r.state == "APPROVED"),
        key=lambda r: timestamp(r.submitted_at),
        default=None,
    )
    if latest is None:
        raise Ineligible("No current App approval after the failure.")
    submitted = timestamp(latest.submitted_at)
    # Inline approvals need not have an accompanying review effect. Review
    # IDs cannot break a tie between two native approvals in the same second.
    require(
        sum(
            r.state == "APPROVED" and timestamp(r.submitted_at) == submitted
            for r in verdicts
        )
        == 1,
        "Ambiguous simultaneous native approvals.",
    )
    # A later, non-approving v6 publication can reuse a green check. An
    # App-authored effect marker can only stop recovery, never grant it.
    # Ordinary comments carry no such publication marker.
    coincident = set()
    for review in app_reviews:
        if review.state != "COMMENTED" or review.marker_sha256 is None:
            continue
        published = timestamp(review.submitted_at)
        require(published <= submitted, "App publication superseded this approval.")
        if published == submitted:
            coincident.add(review.review_id)
    # GitHub may report several events in the same second. A review ID
    # cannot establish the order of conflicting verdicts or job completion.
    require(submitted > failed_at, "No current App approval after the failure.")
    for verdict in verdicts:
        at = timestamp(verdict.submitted_at)
        require(
            at < submitted or (at == submitted and verdict.state != "DISMISSED"),
            "No current App approval after the failure.",
        )
        if at == submitted and verdict.state == "CHANGES_REQUESTED":
            # A tied request can only be cleared by its distinct signed
            # receipt, ordered before the approval by generation and lease.
            coincident.add(verdict.review_id)
    review_id = latest.review_id
    if final_snapshot is not None:
        expected_review_id, inventory = final_snapshot
        require(review_id == expected_review_id, "Another native approval is current.")
        # Bracket the first tail read with identical workflow listings.
        # The last page gets its own closing checks in probe().
        for first in (True, False):
            _, latest_runs = pr_run_listing(ctx, pr, head, read)
            require(latest_runs == inventory, "Original PR history changed.")
            if first:
                reads.confirm_tail(ctx.repository)
    confirm_live_target(target, ctx, check_id, read)
    return Approval(
        review_id,
        submitted,
        check_id,
        {
            r.review_id: timestamp(r.submitted_at)
            for r in app_reviews
            if r.state == "COMMENTED" and r.marker_sha256 is not None
        },
        {
            r.review_id: timestamp(r.submitted_at)
            for r in app_reviews
            if r.state == "CHANGES_REQUESTED"
        },
        frozenset(coincident),
        {
            r.review_id: timestamp(r.submitted_at)
            for r in app_reviews
            if r.state == "APPROVED"
        },
        identities,
    )


def caller_variants(source, channel):
    """Build the two supported byte-for-byte variants from one verified job declaration."""
    lines = source.splitlines(keepends=True)
    use = f"    uses: {REUSABLE_PATH}@v6\n".encode()
    inputs = b"    with:\n"
    require(channel in ("v6", "v6-stable"), "Unexpected caller channel.")
    require(
        lines.count(use) == lines.count(inputs) == 1,
        "Canonical caller anchors are missing or duplicated.",
    )
    i = lines.index(use)
    require(
        i + 1 < len(lines) and lines[i + 1] == inputs,
        "Canonical caller anchors do not identify one job.",
    )
    lines[i] = f"    uses: {REUSABLE_PATH}@{channel}\n".encode()
    standard = b"".join(lines)
    return (standard, b"".join([*lines[: i + 2], HOSTED_SWITCH, *lines[i + 2 :]]))


def confirm_workflow(run, head, base, *, ctx, read=None):
    # Reject PR edits to the caller (including extra jobs/dependents). Never
    # run its contents. The immutable signed reference, not today's moving tag,
    # identifies the reusable workflow selected for this job.
    if read is None:
        read = ctx.requests.read
    caller = (Path(__file__).with_name("fixtures") / "v6-caller.yml").read_bytes()
    refs = run["referenced_workflows"]
    require(len(refs) == 1, "Unexpected reusable workflow.")
    channel = {"refs/tags/v6": "v6", "refs/tags/v6-stable": "v6-stable"}.get(
        refs[0].get("ref")
    )
    if channel is None:
        raise Ineligible("Unexpected reusable workflow channel.")
    require(
        refs[0]["path"] == f"{REUSABLE_PATH}@{channel}"
        and re.fullmatch(r"[0-9a-f]{40}", refs[0]["sha"]),
        "Unexpected reusable workflow.",
    )
    canonical = caller_variants(caller, channel)
    originals = []
    for revision in (head, base):
        file = read(f"contents/{CALLER}?ref={revision}", repository=ctx.repository)
        actual = base64.b64decode(file["content"])
        originals.append(actual)
        # Setup may prepend this inert enrollment header, but only for this repository.
        actual = re.sub(
            rb"\A# ReviewSensei v6 installation ID: [1-9][0-9]*\n"
            + f"# ReviewSensei v6 repository ID: {ctx.repository_id}\n".encode()
            + rb"# ReviewSensei v6 enrollment receipt: [A-Za-z0-9_-]{43}\n",
            b"",
            actual,
            count=1,
        )
        require(
            file["type"] == "file"
            and file["encoding"] == "base64"
            and actual in canonical,
            "Caller is not the trusted review-only workflow.",
        )
    require(originals[0] == originals[1], "Caller changed in the pull request.")
    tag = read("git/tags/" + refs[0]["sha"], repository=REPO)
    require(
        tag["sha"] == refs[0]["sha"]
        and tag["tag"] == channel
        and tag["object"]["type"] == "commit"
        and tag["verification"]["verified"] is True,
        "Not a verified v6 tag.",
    )
    return tag["object"].get("sha")


# The terminal record, compressed first-attempt archive and individual
# review step each have their own bound. Never extract files to disk.
OUTCOME_MEMORY = 16 * 1024
MAX_RESCAN_RECEIPTS = 4
MAX_ATTEMPT_ARCHIVE = 16 * 1024 * 1024
MAX_REVIEW_STEP = 16 * 1024 * 1024
MAX_METADATA_BYTES = 16 * 1024 * 1024
LOG_TIMEOUT = 30
CHUNK_BYTES = 64 * 1024
STAMP = re.compile(rb"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{1,9}Z) (.*)")
EXIT = b"##[error]Process completed with exit code 1."
FINISH = f"##[debug]Finishing: {REVIEW}".encode("ascii")


def job_lines(stream):
    """Split a pipe without ever buffering a huge unrelated physical log line."""
    while chunk := stream.readline(CHUNK_BYTES):
        if not chunk.endswith(b"\n") and len(chunk) == CHUNK_BYTES:
            # This physical line cannot fit the terminal-record admission. Keep
            # its timestamp and mark it as malformed *if* it falls in that record.
            first = chunk.partition(b" ")[0][:32]
            while chunk and not chunk.endswith(b"\n"):
                chunk = stream.readline(CHUNK_BYTES)
            yield first + b" <line outside diagnostic memory admission>"
        else:
            yield chunk.rstrip(b"\r\n")


class ApprovalLogTooLarge(Ineligible):
    """The compressed archive or selected step exceeds its approval limit."""


def read_job_outcome(repository, job, *, nonpublishing_success=False):
    # Job logs concatenate steps with second-precision timestamps. GitHub's
    # attempt archive keeps their streams separate, even in the same second.
    require(
        type(job.get("run_attempt")) is int and job["run_attempt"] == 1,
        "Missing first-attempt job.",
    )
    path = f"actions/runs/{number(job['run_id'])}/attempts/1/logs"
    return read_log(
        repository,
        path,
        lambda stream: review_step_outcome(
            stream.read(MAX_ATTEMPT_ARCHIVE + 1),
            job,
            nonpublishing_success=nonpublishing_success,
        ),
    )


@contextmanager
def github_response(endpoint):
    """One authenticated request to GitHub, with no redirects or retries."""
    require(endpoint.startswith("repos/"), "Unexpected GitHub endpoint.")
    headers = {
        "User-Agent": "ReviewSensei",
        "Authorization": "Bearer " + os.environ["GH_TOKEN"],
    }
    with closing(
        http.client.HTTPSConnection("api.github.com", timeout=LOG_TIMEOUT)
    ) as api:
        api.request("GET", "/" + endpoint, headers=headers)
        with api.getresponse() as reply:
            yield reply


def download_metadata(endpoint, sink):
    with github_response(endpoint) as reply:
        require(reply.status == 200, "Metadata request failed.")
        lengths = reply.headers.get_all("Content-Length", [])
        require(
            not lengths
            or (
                len(lengths) == 1
                and reply.length is not None
                and reply.length <= MAX_METADATA_BYTES
            ),
            "Invalid or excessive metadata length.",
        )
        remaining = MAX_METADATA_BYTES
        while chunk := reply.read(min(CHUNK_BYTES, remaining + 1)):
            remaining -= len(chunk)
            require(remaining >= 0, "Metadata exceeds the size limit.")
            sink.write(chunk)
        require(not reply.length, "Incomplete metadata response.")


def download_log(endpoint, sink):
    """Use exactly the two reserved GETs, with no retries or automatic redirects."""
    require(
        re.fullmatch(
            r"repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/"
            r"(?:runs/[1-9][0-9]*/attempts/1|jobs/[1-9][0-9]*)/logs",
            endpoint,
        )
        and not {".", ".."}.intersection(endpoint.split("/")),
        "Unexpected log endpoint.",
    )
    with github_response(endpoint) as reply:
        locations = reply.headers.get_all("Location", [])
        require(reply.status == 302 and len(locations) == 1, "Missing log redirect.")
        target = urlsplit(locations[0])

    # The signed URL is the only grant on the second connection. Never copy
    # the API headers, follow another Location, retry or print the URL.
    require(
        target.scheme == "https"
        and re.fullmatch(
            r"(?:[a-z0-9]+\.blob\.core\.windows\.net|results-receiver\.actions\.githubusercontent\.com)",
            target.netloc,
        )
        and target.path.startswith("/")
        and not target.fragment,
        "Unexpected log redirect.",
    )
    with closing(
        http.client.HTTPSConnection(target.netloc, timeout=LOG_TIMEOUT)
    ) as logs:
        logs.request("GET", target.path + ("?" + target.query if target.query else ""))
        with logs.getresponse() as body:
            require(body.status == 200, "Log download failed.")
            while chunk := body.read(CHUNK_BYTES):
                sink.write(chunk)
            require(not body.length, "Incomplete log download.")


def read_log(repository, path, decode):
    """Bound the whole pipe read and child exit in Actions and local inspection."""
    env = gh_env()
    endpoint = f"repos/{repository}/{path}"
    command = [sys.executable, "-I", "-B", __file__, endpoint]
    return _read_child(command, env, decode, LOG_TIMEOUT, "Job diagnostic")


def _read_child(command, env, decode, timeout, label):
    """Apply one deadline to the pipe and child exit, even for a partial read."""
    with subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env
    ) as process:
        # A timeout on wait() alone cannot wake a blocked read or readline.
        # Closing the writer on expiry works for both Unix and Windows pipes.
        deadline = time.monotonic() + timeout
        expired = threading.Event()

        def expire():
            # A pipe closed by the watchdog is never an ordinary EOF, even
            # if the timer and the monotonic deadline differ by a clock tick.
            expired.set()
            process.kill()

        watchdog = threading.Timer(timeout, expire)
        try:
            watchdog.start()
            assert process.stdout is not None
            result = decode(process.stdout)
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
            require(code == 0, f"{label} could not be read.")
        except (Ineligible, OSError, subprocess.TimeoutExpired) as error:
            if (
                expired.is_set()
                or isinstance(error, subprocess.TimeoutExpired)
                or time.monotonic() >= deadline
            ):
                raise Ineligible(f"{label} timed out.") from None
            raise
        finally:
            watchdog.cancel()
            if watchdog.ident is not None:
                watchdog.join()
            if process.poll() is None:
                process.kill()
                process.wait()
        require(
            not expired.is_set() and time.monotonic() < deadline,
            f"{label} timed out.",
        )
        return result


def review_step_outcome(data, job, *, nonpublishing_success=False):
    """Read only GitHub's numbered review-step member. Never extract files."""
    if len(data) > MAX_ATTEMPT_ARCHIVE:
        raise ApprovalLogTooLarge("Attempt log archive exceeds the size limit.")
    require(data, "Empty attempt log archive.")
    reviews = [step for step in job["steps"] if step["name"] == REVIEW]
    # Only the ordinary human path can examine a completed success
    # followed by a failed or interrupted cleanup. It cannot grant approval.
    conclusion = "success" if nonpublishing_success else job["conclusion"]
    require(
        job["name"] == "review / v6"
        and conclusion in ("failure", "success")
        and len(reviews) == 1
        and reviews[0].get("status") == "completed"
        and reviews[0].get("conclusion") == conclusion,
        "Missing or inconsistent completed review step.",
    )
    index = reviews[0].get("number")
    require(
        type(index) is int
        and index > 0
        and sum(step.get("number") == index for step in job["steps"]) == 1,
        "Missing or ambiguous review step number.",
    )
    name = f"review _ v6/{index}_{REVIEW}.txt"
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = [m for m in archive.infolist() if m.filename == name]
            require(
                len(entries) == 1
                and entries[0].orig_filename == name
                and entries[0].compress_type
                in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                and entries[0].file_size > 0,
                "Missing or ambiguous review step log.",
            )
            if entries[0].file_size > MAX_REVIEW_STEP:
                raise ApprovalLogTooLarge(
                    "Expanded review step exceeds the size limit."
                )
            with archive.open(entries[0]) as stream:
                return terminal_outcome(job_lines(stream), job, step_scoped=True)
    except (zipfile.BadZipFile, EOFError, RuntimeError, zlib.error) as exc:
        raise Ineligible("Unreadable review step log.") from exc


def terminal_outcome(lines, job, *, step_scoped=False):
    # Only a verified successful review step can omit GitHub's exit-1 marker.
    reviews = [s for s in job["steps"] if s["name"] == REVIEW]
    require(len(reviews) == 1, "Original review step is missing or ambiguous.")
    step = reviews[0]
    success = step.get("conclusion") == "success"
    start = timestamp(step["started_at"]).replace(microsecond=0)
    end = timestamp(step["completed_at"]).replace(microsecond=0)
    require(step_scoped, "A review receipt requires an isolated step log.")
    raw = None
    ready = verified = None
    records = exits = 0
    finished = False
    for line in lines.splitlines() if isinstance(lines, bytes) else lines:
        require(not finished, "Output after the runner finish line.")
        match = STAMP.fullmatch(line)
        if not match:
            raw = ready = None
            continue
        at = timestamp(match[1].decode("ascii")).replace(microsecond=0)
        if not start <= at <= end:
            raw = ready = None
            continue
        payload = match[2]
        # With step debugging enabled, StepsRunner emits this exact final
        # line after a successful script. Never skip arbitrary debug text.
        if success and payload == FINISH:
            require(ready is not None, "Runner finish line without a terminal outcome.")
            finished = True
            continue
        if payload == EXIT:
            exits += 1
            require(
                not success and exits == 1, "Original review step has ambiguous exits."
            )
            require(
                ready is not None and records == 1,
                "Original terminal outcome missing, malformed, oversized or ambiguous.",
            )
            verified = ready
            continue
        if exits:
            continue
        # Any other traffic invalidates a pending receipt.
        ready = None
        if payload == b"{":
            raw = bytearray(b"{")
            continue
        if raw is None:
            continue
        if (payload != b"}" and not payload.startswith(b"  ")) or len(raw) + 1 + len(
            payload
        ) > OUTCOME_MEMORY:
            raw = None
            continue
        raw.extend(b"\n")
        raw.extend(payload)
        if payload != b"}":
            continue
        try:
            text = raw.decode("utf-8")
            result, consumed = json.JSONDecoder().raw_decode(text)
            if (
                consumed == len(text)
                and isinstance(result, dict)
                and result.get("protocol") == "v6"
                and json.dumps(result, indent=2, sort_keys=True).encode() == raw
            ):
                records += 1
                ready = result
        except (ValueError, RecursionError):
            pass  # Ordinary log JSON is not an authenticated terminal outcome.
        raw = None
    if success:
        require(records == 1 and ready, "No unique completed rescan receipt.")
        return ready
    require(
        exits == 1 and verified is not None,
        "No unique terminal outcome at the failed step exit.",
    )
    return verified


def require_ordinary_failure(repository, job, expected):
    """Authenticate a human's ordinary retry only. Never return a receipt."""
    # The job log combines steps. Only a disjoint time window of the sole
    # failed step is usable, even for a deliberate ordinary retry.
    step = next(s for s in job["steps"] if s["name"] == REVIEW)
    require(
        step["conclusion"] == "failure" and step.get("status") == "completed",
        "Missing failed review step.",
    )
    start = timestamp(step["started_at"]).replace(microsecond=0)
    end = timestamp(step["completed_at"]).replace(microsecond=0)
    for other in job["steps"]:
        if other is step or other["conclusion"] == "skipped":
            continue
        require(
            other.get("status") == "completed"
            and other.get("started_at")
            and other.get("completed_at"),
            "Missing log window for another step.",
        )
        first = timestamp(other["started_at"]).replace(microsecond=0)
        last = timestamp(other["completed_at"]).replace(microsecond=0)
        require(
            first <= last and (last < start or first > end),
            "Overlapping job log windows.",
        )
    result = read_log(
        repository,
        f"actions/jobs/{number(job['id'])}/logs",
        lambda stream: terminal_outcome(job_lines(stream), job, step_scoped=True),
    )
    require_ordinary_outcome(result, expected)


def require_ordinary_outcome(result, expected):
    """Require a released, pre-publication hold for either log source."""
    diagnostic = result.get("diagnostic")
    require(
        exact_binding(result.get("consumer_retry_binding"), expected)
        and result.get("protocol") == "v6"
        and result.get("status") == "hold"
        and result.get("coordinator_state") == "IDLE"
        and result.get("lease_released") is True
        and isinstance(diagnostic, str)
        and diagnostic.strip()
        and diagnostic != "v6_published_verdict_unverified"
        and diagnostic not in PROVIDER_FAILURES
        and all(
            type(result.get(key)) is int and result[key] == 0
            for key in ("model_calls_started", "operation_model_calls_total")
        )
        # Only a bare runner hold. Additional fields can represent a
        # published effect, outstanding evidence, a pause or an approval.
        and result.keys()
        <= {
            "consumer_retry_binding",
            "protocol",
            "status",
            "diagnostic",
            "coordinator_state",
            "lease_released",
            "slot_key",
            "generation",
            "lease_epoch",
            "model_calls_started",
            "operation_model_calls_total",
        },
        "No settled ordinary human retry.",
    )


def deferred(data):
    return (
        data.get("status") == "hold"
        and data.get("coordinator_state") == "IDLE"
        and data.get("diagnostic") == "v6_published_verdict_unverified"
        and data.get("lease_released") is True
        and data.get("published_review_verdict") is None
        and type(data.get("github_effect_id")) is int
        and data["github_effect_id"] > 0
        and isinstance(data.get("receipt_record_id"), str)
        and bool(data["receipt_record_id"])
    )


def attestation(repo_id, pr, head, base, run_id):
    return {
        "schema": 1,
        "repository_id": number(repo_id),
        "pr": number(pr),
        "head": head,
        "base": base,
        "run_id": number(run_id),
        "attempt": 1,
    }


def exact_binding(binding, expected):
    # Python considers True == 1. IDs and schema numbers must be actual integers.
    return (
        type(binding) is dict
        and binding == expected
        and all(type(binding[k]) is type(v) for k, v in expected.items())
    )


def rescan_scope(ctx, target, job, run_id, event):
    pr, head, base = target
    require(
        event in RESCAN_EVENTS and run_id != job["run_id"],
        "Not a separate full rescan.",
    )
    return dict(attestation(ctx.repository_id, pr, head, base, run_id), event=event)


def settled_publication(result):
    """A signed command may have published a verdict without granting approval."""
    verdict = result.get("published_review_verdict")
    check = result.get("check_conclusion")
    native = result.get("approval_review_id")
    return (
        result.get("protocol") == "v6"
        and result.get("status") == "completed"
        and "diagnostic" in result
        and result["diagnostic"] is None
        and result.get("coordinator_state") == "IDLE"
        and result.get("lease_released") is True
        and type(verdict) is int
        and (
            (verdict == 0 and check in ("success", "neutral"))
            or (verdict == 1 and check == "failure")
        )
        and (
            "approval_review_id" not in result
            or (check == "success" and type(native) is int and native > 0)
        )
        and isinstance(result.get("receipt_record_id"), str)
        and bool(result["receipt_record_id"].strip())
        and all(
            type(result.get(key)) is int and result[key] > 0
            for key in (
                "check_run_id",
                "github_effect_id",
                "generation",
                "lease_epoch",
            )
        )
        and native != result["github_effect_id"]
    )


def settled_rescan(result):
    """Only the successful approval path can supply a recovery receipt."""
    return settled_publication(result) and "approval_review_id" in result


def receipt_matches_marker(result, approval):
    """Bind the first live observation to the signed receipt, even before rereads."""
    effect = approval.identities.get(result["github_effect_id"])
    return (
        effect is not None
        and effect.marker_sha256 is not None
        and effect.marker_sha256 == result.get("consumer_marker_sha256")
    )


def verify_rescan_result(result, original, approval):
    """A later, settled publication must supersede the same App check."""
    effect = result.get("github_effect_id")
    require(
        settled_rescan(result)
        and result.get("slot_key") == original["slot_key"]
        and result["check_run_id"] == approval.check_id
        and result["approval_review_id"] == approval.review_id
        and effect in approval.publications
        and receipt_matches_marker(result, approval)
        and approval.publications[effect] <= approval.submitted_at
        and all(
            type(original.get(key)) is int and result[key] > original[key] > 0
            for key in ("generation", "lease_epoch")
        ),
        "Missing or stale full-rescan publication receipt.",
    )


def rescan_interval(record, window):
    """A job or step may only narrow its parent's confirmed time interval."""
    start, end = record.get("started_at"), record.get("completed_at")
    require(isinstance(start, str) and isinstance(end, str), "Missing rescan timing.")
    try:
        start, end = timestamp(start), timestamp(end)
    except ValueError:
        raise Ineligible("Invalid rescan timing.") from None
    require(window[0] <= start <= end <= window[1], "Invalid rescan interval.")
    return start, end


def candidate_review_step(jobs, *, window, approved_at):
    """Narrow an authenticated reusable workflow to its only possible writer."""
    plans = [job for job in jobs if job["name"] == "review / plan"]
    reviews = [job for job in jobs if job["name"] == "review / v6"]
    require(
        len(plans) == 1 and len(reviews) <= 1 and len(jobs) == 1 + len(reviews),
        "Unknown or ambiguous rescan job layout.",
    )
    plan = plans[0]
    require(
        plan["conclusion"]
        in {"success", "failure", "cancelled", "skipped", "timed_out"}
        and known_plan(
            plan["steps"],
            allow_prefix=plan["conclusion"] in {"cancelled", "timed_out"},
        ),
        "Invalid rescan plan.",
    )
    # A cancellation can finish planning without scheduling a review.
    if not reviews:
        return None
    review = reviews[0]
    require(number(plan["id"]) != number(review["id"]), "Duplicate rescan job.")
    if review["conclusion"] == "skipped" and review["steps"] == []:
        return None
    # Older jobs may use another step name. Only a job running at the
    # approval instant needs to prove the current review-step contract.
    interval = rescan_interval(review, window)
    if not interval[0] <= approved_at <= interval[1]:
        return None
    require(
        known_step_layout(review["steps"], DECLARED_STEPS),
        "Unknown rescan step layout.",
    )
    step = next(step for step in review["steps"] if step["name"] == REVIEW)
    if step["conclusion"] == "skipped":
        return None
    started, completed = rescan_interval(step, interval)
    # Setup may precede the failure even when publication follows it.
    # An overlapping writer needs evidence before it can be ruled out.
    if not started <= approved_at <= completed:
        return None
    require(step["conclusion"] == "success", "Unconfirmed rescan step outcome.")
    return step


def command_attempt(ctx, listed, base, approved_at, read, attempt):
    """Use each attempt's own interval, never the latest to time a prior attempt."""
    run_id = number(listed["id"])
    run = read(f"actions/runs/{run_id}/attempts/{attempt}")
    require(
        run["id"] == run_id
        and run["event"] == listed["event"]
        and run["created_at"] == listed["created_at"]
        and run["path"] == CALLER
        and run["workflow_id"] == ctx.workflow_id
        and run["repository"]["id"] == run["head_repository"]["id"] == ctx.repository_id
        and run["head_branch"] == ctx.default_branch
        and run["head_sha"] == base
        and type(run["run_attempt"]) is int
        and run["run_attempt"] == attempt
        and (
            attempt != listed["run_attempt"]
            or (
                run["conclusion"] == listed["conclusion"]
                and run["status"] == listed["status"]
                and run["updated_at"] == listed["updated_at"]
                and run.get("run_started_at") == listed.get("run_started_at")
            )
        ),
        "Rescan workflow or revision changed.",
    )
    # Later attempts share the first attempt's creation timestamp. Require
    # their own start time before excluding a possible second writer.
    if attempt > 1 or (run["status"] == "in_progress" and run["conclusion"] is None):
        start = run.get("run_started_at")
        require(isinstance(start, str), "Missing command attempt start.")
        try:
            started = timestamp(start)
        except ValueError:
            raise Ineligible("Invalid command attempt start.") from None
        require(
            timestamp(run["created_at"]) <= started <= timestamp(run["updated_at"]),
            "Inconsistent command attempt timing.",
        )
        if started > approved_at:
            return None
    require(run["status"] == "completed", "Unfinished overlapping command.")
    # The review can publish before a later upload or cleanup fails.
    # Inspect the actual job and step interval even on unsuccessful runs.
    require(
        run["conclusion"]
        in (
            "success",
            "failure",
            "skipped",
            "cancelled",
            "timed_out",
            "neutral",
            "stale",
            "action_required",
            "startup_failure",
        ),
        "Unknown rescan outcome.",
    )
    return run


def confirmed_nonpublication(result):
    """The signed runner stopped before writing or only performed analysis."""
    calls = result.get("model_calls_started")
    if type(calls) is not int or calls < 0:
        return False
    diagnostic = result.get("diagnostic")
    skipped = (
        result.get("status") == "skipped"
        and calls == 0
        and diagnostic
        in (
            "v6_policy_operation_entry_disabled",
            "v6_policy_mentions_disabled",
            "v6_policy_writes_disabled",
        )
    )
    analyzed = result.get("status") == "analyzed" and diagnostic is None
    # Compare the complete outcome. A paused writer, receipt, unknown call
    # count, or even an extra publication field must never qualify.
    return (skipped or analyzed) and exact_binding(
        result,
        {
            "protocol": "v6",
            "status": result["status"],
            "diagnostic": diagnostic,
            "slot_key": result.get("slot_key"),
            "coordinator_state": None,
            "generation": None,
            "lease_epoch": None,
            "lease_released": False,
            "model_calls_started": calls,
            "operation_model_calls_total": calls,
        },
    )


def rescan_intent(scope, result):
    """Attest only to this signed full rescan, without querying the original."""
    return dict(
        scope,
        full_rescan=True,
        check_run_id=result["check_run_id"],
        approval_review_id=result["approval_review_id"],
    )


def excluded_command(result, expected, original, approval):
    """A command scope can rule out a publisher, never identify the rescan."""
    require(
        "consumer_rescan_binding" not in result,
        "The command cannot attest to an original job.",
    )
    unpublished = "consumer_nonpublication_scope" in result
    ref = result.get(
        "consumer_nonpublication_scope" if unpublished else "consumer_command_scope"
    )
    require(type(ref) is dict, "Missing signed command identity.")
    pr = number(ref.get("pr"))
    head = ref.get("head")
    require(
        isinstance(head, str) and re.fullmatch(r"[0-9a-f]{40}", head),
        "Invalid command head.",
    )
    # An older head can still be inspecting its publication when a new
    # review starts on this PR. Only a different PR with a separate signed
    # scope can establish a different target base.
    same_revision = (pr, head) == (expected["pr"], expected["head"])
    base = expected["base"]
    if pr != expected["pr"]:
        base = ref.get("base")
        require(
            isinstance(base, str) and re.fullmatch(r"[0-9a-f]{40}", base),
            "Invalid command base.",
        )
    scope = dict(
        attestation(expected["repository_id"], pr, head, base, expected["run_id"]),
        event=expected["event"],
    )
    slot = original["slot_key"].rsplit(":", 1)[0] + f":{pr}"
    if unpublished:
        payload = dict(result)
        payload.pop("consumer_nonpublication_scope")
        require(
            exact_binding(ref, scope)
            and result.get("slot_key") in (None, slot)
            and confirmed_nonpublication(payload),
            "Unconfirmed nonpublishing command.",
        )
        return True
    require(exact_binding(ref, scope), "Conflicting command scope.")
    if "consumer_rescan_intent" in result:
        require(
            settled_rescan(result)
            and exact_binding(
                result["consumer_rescan_intent"], rescan_intent(scope, result)
            ),
            "Conflicting full-rescan intent.",
        )
    if same_revision:
        return False
    return (
        result.get("slot_key") == slot
        and settled_publication(result)
        and result["check_run_id"] != approval.check_id
        and all(
            # Even an unmarked comment cannot double as an unrelated effect.
            value not in approval.identities
            for value in (result.get("approval_review_id"), result["github_effect_id"])
        )
    )


def prior_publication_time(result, step, original, approval):
    """Verify both live effects before excluding a settled older command."""
    require(
        settled_publication(result)
        and result.get("slot_key") == original["slot_key"]
        and result["check_run_id"] == approval.check_id,
        "Unconfirmed same-revision command.",
    )
    # A failed check enforces a block even with a COMMENTED review, but
    # v6_post_delivery only emits published_review_verdict=1 for a verified
    # CHANGES_REQUESTED effect. A comment-only hold has no settled verdict.
    records = (
        approval.change_requests
        if result["published_review_verdict"] == 1
        else approval.publications
    )
    published = records.get(result["github_effect_id"])
    require(
        published is not None
        and receipt_matches_marker(result, approval)
        and timestamp(step["started_at"])
        <= published
        <= timestamp(step["completed_at"]),
        "Missing or conflicting prior App publication.",
    )
    if "approval_review_id" not in result:
        return published
    native = result["approval_review_id"]
    approved = approval.approvals.get(native)
    require(
        native != approval.review_id
        and approved is not None
        and published <= approved <= timestamp(step["completed_at"])
        and approved <= approval.submitted_at,
        "Missing or conflicting prior App approval.",
    )
    return approved


def verify_prior_publications(prior, matched, approval):
    """The same App check can be updated more than once in a single second."""
    if not prior:
        return
    ordered = sorted(prior, key=lambda item: item[0]["generation"])
    ordered.append((matched, approval.publications[matched["github_effect_id"]]))
    for key in ("receipt_record_id", "github_effect_id"):
        require(
            len({result[key] for result, _ in ordered}) == len(ordered),
            "Reused same-revision publication.",
        )
    natives = [
        result["approval_review_id"]
        for result, _ in ordered
        if "approval_review_id" in result
    ]
    require(len(set(natives)) == len(natives), "Reused native approval.")
    for (earlier, first), (later, _) in zip(ordered, ordered[1:]):
        effects = (
            approval.change_requests
            if later["published_review_verdict"] == 1
            else approval.publications
        )
        require(
            earlier["generation"] < later["generation"]
            and earlier["lease_epoch"] < later["lease_epoch"]
            and first <= effects[later["github_effect_id"]],
            "Conflicting same-revision publication order.",
        )


def failed_review_time(job):
    """The original job is complete and review_job isolated its only failure."""
    failed = next(step for step in job["steps"] if step["name"] == REVIEW)
    require(failed.get("status") == "completed", "Unconfirmed review failure.")
    _, end = rescan_interval(
        failed, (timestamp(job["started_at"]), timestamp(job["completed_at"]))
    )
    return end


def command_listing(ctx, base, approved_at, read):
    """Snapshot each run's identity and interval, independent of listing order."""
    # An approving run can queue before the failure, but cannot be created
    # after the approval. Exclude those later runs before bounding the page.
    cutoff = urlencode(
        {
            "branch": ctx.default_branch,
            "created": "<=" + approved_at.isoformat(timespec="seconds"),
        }
    )
    commands: list[dict[str, Any]] = []
    inventory = {}
    for event in sorted(RESCAN_EVENTS):
        data = read(
            f"actions/workflows/{ctx.workflow_id}/runs?head_sha={base}&per_page=100&event={event}&{cutoff}",
        )
        runs = data["workflow_runs"]
        require(
            type(data["total_count"]) is int
            and data["total_count"] == len(runs)
            and len(commands) + len(runs) <= 100,
            "Incomplete rescan history.",
        )
        for run in runs:
            run_id = number(run["id"])
            require(
                run["event"] == event
                and run.get("head_branch") == ctx.default_branch
                and run.get("head_sha") == base
                and run_id not in inventory,
                "Ambiguous command history.",
            )
            inventory[run_id] = json.dumps(
                [
                    event,
                    run["created_at"],
                    run["updated_at"],
                    run.get("run_started_at"),
                    run["status"],
                    run.get("conclusion"),
                    run.get("run_attempt"),
                    run.get("head_sha"),
                    run.get("head_branch"),
                    run.get("workflow_id"),
                    run.get("path"),
                    run.get("repository", {}).get("id"),
                    run.get("head_repository", {}).get("id"),
                ]
            )
            commands.append(run)
    return commands, inventory


def overlapping_command(ctx, target, candidate, approved_at, read, attempt):
    _, head, base = target
    run = command_attempt(ctx, candidate, base, approved_at, read, attempt)
    if run is None:
        return None
    start = timestamp(run["created_at"] if attempt == 1 else run["run_started_at"])
    updated = timestamp(run["updated_at"])
    require(start <= updated, "Invalid command attempt interval.")
    if updated < approved_at:
        return None
    run_id = number(candidate["id"])
    jobs = read(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    inventory = attempt_jobs(run_id, base, jobs, attempt=attempt)
    # Cleanup can overlap approval. Authenticate the workflow before relying
    # on the name and execution interval of its review step.
    if not inventory or skipped_caller(inventory):
        return None
    confirm_workflow(run, head, base, ctx=ctx, read=read)
    step = candidate_review_step(
        inventory, window=(start, updated), approved_at=approved_at
    )
    if step is None:
        return None
    require(attempt == 1, "A later command attempt overlaps approval.")
    require(
        run["conclusion"] == "success",
        "An unsuccessful command could have published during approval.",
    )
    return run, review_job(run_id, base, jobs, success=True), step


def confirm_original_job(job, read):
    """Require the by-ID read to agree with the complete first attempt."""
    job_id = number(job["id"])
    actual = read(f"actions/jobs/{job_id}")
    require(
        type(actual) is dict
        and type(actual.get("id")) is int
        and actual["id"] == job_id
        and type(actual.get("run_attempt")) is int
        and actual["run_attempt"] == 1
        and all(
            actual.get(key) == job[key]
            for key in (
                "run_id",
                "head_sha",
                "name",
                "status",
                "conclusion",
                "started_at",
                "completed_at",
                "steps",
            )
        ),
        "Original review job changed.",
    )


def completed_approval_command(ctx, target, job, original, approval):
    """Only attempt one can supply a receipt. Every attempt can compete."""
    _, head, base = target
    accounting_only = deferred(original)
    failed_at = failed_review_time(job)
    approved_at = approval.submitted_at
    read = discovery_reader(ctx)
    commands, command_inventory = command_listing(ctx, base, approved_at, read)
    candidates = []
    for candidate in commands:
        created = timestamp(candidate["created_at"])
        updated = timestamp(candidate["updated_at"])
        require(created <= updated, "Invalid rescan workflow interval.")
        if created > approved_at or (
            candidate["status"] == "completed" and updated < approved_at
        ):
            continue
        latest = candidate.get("run_attempt")
        require(type(latest) is int and latest > 0, "Unconfirmed rescan attempt.")
        for attempt in range(1, latest + 1):
            match = overlapping_command(
                ctx, target, candidate, approved_at, read, attempt
            )
            if match is not None:
                candidates.append(match)
                require(
                    len(candidates) <= MAX_RESCAN_RECEIPTS,
                    "Too many overlapping rescan jobs.",
                )

    # The command cannot attest to its original job. Finish that independent
    # lookup under the discovery deadline, before the per-archive deadlines.
    confirm_original_job(job, read)

    matches = []
    prior = []
    for run, rescan, step in candidates:
        run_id = number(run["id"])
        expected = rescan_scope(ctx, target, job, run_id, run["event"])
        result = ctx.requests.outcome(ctx.repository, rescan)
        if excluded_command(result, expected, original, approval):
            continue
        require(
            exact_binding(result.get("consumer_command_scope"), expected),
            "Unconfirmed same-revision scope.",
        )
        if result.get("approval_review_id") != approval.review_id:
            prior.append(
                (result, prior_publication_time(result, step, original, approval))
            )
            continue
        require(
            accounting_only or "consumer_rescan_intent" in result,
            "An ordinary command cannot supersede a provider failure.",
        )
        verify_rescan_result(result, original, approval)
        if accounting_only:
            require(
                result["github_effect_id"] in approval.coincident_effects
                and result["github_effect_id"] != original["github_effect_id"]
                and result["receipt_record_id"] != original["receipt_record_id"],
                "No distinct receipt for the coincident publication.",
            )
        else:
            require(
                failed_at < timestamp(step["started_at"]),
                "The selected rescan started too early.",
            )
        require(
            timestamp(step["started_at"])
            <= approval.publications[result["github_effect_id"]]
            <= approved_at
            <= timestamp(step["completed_at"]),
            "App publications fall outside the confirmed rescan step.",
        )
        matches.append((run_id, result))
    require(len(matches) == 1, "No unique successful rescan for this approval.")
    run_id, matched = matches[0]
    verify_prior_publications(prior, matched, approval)
    # Equal timestamps provide no order. Only the matching receipt or a
    # proven earlier generation on this check can account for such a review.
    accounted = {matched["github_effect_id"]}
    accounted.update(result["github_effect_id"] for result, _ in prior)
    require(
        approval.coincident_effects <= accounted,
        "Ambiguous simultaneous App publication.",
    )
    accounted.update(
        result["approval_review_id"]
        for result, _ in prior
        if "approval_review_id" in result
    )
    return run_id, accounted, command_inventory


def original_review_job(jobs):
    """Identify the review job without making any claim about its result."""
    require(
        len(jobs) == 2
        and {j["name"] for j in jobs} == {"review / plan", "review / v6"}
        and len({number(j["id"]) for j in jobs}) == 2,
        "Unconfirmed original job identity.",
    )
    return next(j for j in jobs if j["name"] == "review / v6")


def failed_during_setup(job):
    """Only a completed setup prefix can explain an absent review step."""
    steps = job["steps"]
    if (
        job["conclusion"] != "failure"
        or job["labels"] not in (["ubuntu-latest"], ["ubicloud-standard-2"])
        or not steps
        or any(step.get("status") != "completed" for step in steps)
    ):
        return False
    if steps[0]["name"] == "Set up job":
        if steps[0]["conclusion"] != "success":
            return False
        steps = steps[1:]
    # GitHub can append cleanup even when no review step was recorded.
    if (
        steps
        and steps[-1]["name"] == "Complete job"
        and steps[-1]["conclusion"] == "success"
    ):
        steps = steps[:-1]
    setup = DECLARED_STEPS[: DECLARED_STEPS.index(REVIEW)]
    # A checkout or setup action that ran may also own a post step.
    for action in ("Check out the same trusted policy as the planner", "Set up Python"):
        if steps and steps[-1]["name"] == f"Post {action}":
            if steps[-1]["conclusion"] != "success" or not any(
                s["name"] == action and s["conclusion"] == "success" for s in steps[:-1]
            ):
                return False
            steps = steps[:-1]
    if tuple(step["name"] for step in steps) != setup[: len(steps)]:
        return False
    failures = [i for i, step in enumerate(steps) if step["conclusion"] == "failure"]
    if len(failures) != 1:
        return False
    failed = failures[0]
    return all(
        step["conclusion"] == "success"
        or (step["name"] == setup[1] and step["conclusion"] == "skipped")
        for step in steps[:failed]
    ) and all(step["conclusion"] == "skipped" for step in steps[failed + 1 :])


def probe(
    slug,
    rid,
    pr,
    head,
    *,
    retry=None,
    approval_id=None,
    request_limit=MAX_RECOVERY_REQUESTS,
):
    """Inspect history conditionally or verify an installed retry using reads only."""
    requests = RecoveryRequests(request_limit)
    ctx = consumer_context(slug, rid, requests)
    pr = number(pr)
    require(
        isinstance(head, str) and re.fullmatch(r"[0-9a-f]{40}", head),
        "Invalid PR head.",
    )
    human = False
    attempt = None
    retry_actor = None
    if retry:
        run_id, attempt, login, expected_base = retry
        run_id, attempt = number(run_id), number(attempt)
        current = requests.read(f"actions/runs/{run_id}", repository=slug)
        user = current["triggering_actor"]
        require(
            attempt > 1
            and current["id"] == run_id
            and type(current["run_attempt"]) is int
            and current["run_attempt"] == attempt
            and user["login"] == login,
            "Could not verify current retry identity.",
        )
        human = (
            user["type"] == "User"
            and bool(user["login"])
            and user["login"] not in {APP[0], ACTIONS[0]}
            and number(user["id"]) not in {APP[1], ACTIONS[1]}
        )
        require(human or actor(user) in (APP, ACTIONS), "Unknown retry actor.")
        retry_actor = actor(user)
        target = run_binding(current, ctx=ctx)
        require(target == (pr, head, expected_base), "Retry event changed.")
    else:
        found, _ = unique_pr_run(ctx, pr, head)
        target = run_binding(found, ctx=ctx)
        require_failed_first_attempt(found)
        run_id = number(found["id"])

    def confirm_retry_identity(read):
        live = read(f"actions/runs/{run_id}")
        require(
            live["id"] == run_id
            and run_binding(live, ctx=ctx) == target
            and live["referenced_workflows"] == current["referenced_workflows"]
            and type(live["run_attempt"]) is int
            and live["run_attempt"] == attempt
            and actor(live["triggering_actor"]) == retry_actor,
            "Current retry identity changed.",
        )

    def ordinary_review():
        require(human, "An ordinary retry requires a verified human.")
        require(
            attempt == 2,
            "An ordinary retry from attempt one evidence requires attempt two.",
        )
        confirm_retry_identity(lambda path: requests.read(path, repository=slug))
        return {"mode": "review", "requests_used": requests.spent}

    original = requests.read(f"actions/runs/{run_id}/attempts/1", repository=slug)
    require(
        original["id"] == run_id
        and original["run_attempt"] == 1
        and original["status"] == "completed"
        and run_binding(original, ctx=ctx) == target,
        "Original workflow attempt not confirmed.",
    )
    data = requests.read(
        f"actions/runs/{run_id}/attempts/1/jobs?per_page=100", repository=slug
    )
    jobs = attempt_jobs(run_id, head, data, attempt=1)
    # A job or step name only has meaning in the authenticated caller and
    # signed first-attempt workflow. This includes ordinary human retries.
    source = confirm_workflow(original, head, target[2], ctx=ctx)
    if (
        human
        and original["conclusion"] in {"cancelled", "timed_out"}
        and len(jobs) <= 1
    ):
        # A complete empty inventory means no job was scheduled. Either
        # interruption permits ordinary review only, never approval recovery.
        require(
            current["referenced_workflows"] == original["referenced_workflows"],
            "Interrupted workflow changed.",
        )
        if not jobs:
            return ordinary_review()
        plan = jobs[0]
        require(
            plan["name"] == "review / plan"
            and number(plan["id"]) > 0
            and plan["conclusion"] in {"success", "cancelled", "timed_out"}
            and known_plan(
                plan["steps"],
                allow_prefix=plan["conclusion"] in {"cancelled", "timed_out"},
            ),
            "Unconfirmed plan-only interruption.",
        )
        return ordinary_review()
    actual = original_review_job(jobs)
    plan = next(job for job in jobs if job["name"] == "review / plan")
    require(known_plan(plan["steps"]), "Unknown original planning steps.")
    # Cancellation during artifact upload can mask an earlier provider hold.
    # Classify the review step before allowing a new ordinary review.
    review_results = [
        step["conclusion"] for step in actual["steps"] if step["name"] == REVIEW
    ]
    if human and not review_results and failed_during_setup(actual):
        require(
            original["conclusion"] == "failure"
            and current["referenced_workflows"] == original["referenced_workflows"]
            and all(j["conclusion"] == "success" for j in jobs if j is not actual),
            "Setup failure is not bound to the original workflow.",
        )
        confirm_original_job(actual, lambda path: requests.read(path, repository=slug))
        return ordinary_review()
    if human and review_results == ["success"]:
        # A zero exit can also mean a published verdict. Verify the review
        # step itself, even if a later diagnostics upload failed or timed out.
        require(
            current["referenced_workflows"] == original["referenced_workflows"]
            and original["conclusion"]
            in ("success", "failure", "cancelled", "timed_out")
            and actual["conclusion"] in ("success", "failure", "cancelled", "timed_out")
            and plan["conclusion"] == "success"
            and actual["labels"] in (["ubuntu-latest"], ["ubicloud-standard-2"])
            and known_step_layout(actual["steps"], DECLARED_STEPS)
            and [s["conclusion"] for s in actual["steps"] if s["name"] == MARKER]
            == ["success"],
            "Unconfirmed successful review step.",
        )
        confirm_original_job(actual, lambda path: requests.read(path, repository=slug))
        requests.reserve(2)  # Attempt archive and its signed download.
        result = read_job_outcome(ctx.repository, actual, nonpublishing_success=True)
        binding = result.get("consumer_retry_binding")
        payload = {k: v for k, v in result.items() if k != "consumer_retry_binding"}
        require(
            exact_binding(binding, attestation(rid, pr, head, target[2], run_id))
            and confirmed_nonpublication(payload)
            and payload["model_calls_started"] == 0,
            "A completed review cannot be repeated without proof of nonpublication.",
        )
        return ordinary_review()
    if human and (
        review_results == ["skipped"]
        or (actual["conclusion"] == "skipped" and actual["steps"] == [])
    ):
        require(
            not actual["steps"] or known_step_layout(actual["steps"], DECLARED_STEPS),
            "Unknown original review steps.",
        )
        return ordinary_review()
    require(original["conclusion"] == "failure", "Original run did not fail.")
    job = review_job(run_id, head, data)
    expected = attestation(rid, pr, head, target[2], run_id)
    try:
        result = requests.outcome(ctx.repository, job)
    except ApprovalLogTooLarge:
        if not human:
            raise
        requests.reserve(2)  # The separate whole-job log and its redirect.
        require_ordinary_failure(ctx.repository, job, expected)
        return ordinary_review()
    binding = result.get("consumer_retry_binding")
    bound = exact_binding(binding, expected)
    legacy = (
        LEGACY_DEFERRED_SOURCES.get(source)
        == original["referenced_workflows"][0]["sha"]
        and "consumer_retry_binding" not in result
    )
    require(bound or legacy, "Unknown or unbound historical review format.")
    provider_failure = result.get("diagnostic") in PROVIDER_FAILURES
    require(
        provider_failure
        or (
            "consumer_provider_retry_version" not in result
            and result.get("blocker") not in PROVIDER_FAILURES
        ),
        "Inconsistent provider hold.",
    )
    if provider_failure:
        require(
            bound
            and type(result.get("consumer_provider_retry_version")) is int
            and result["consumer_provider_retry_version"] == 1,
            "This pinned job predates provider-failure recovery. Do not rerun it to clear CI.",
        )
        require(
            result.get("status") == "hold"
            and result.get("blocker") == result["diagnostic"]
            and result.get("check_conclusion") == "action_required"
            and result.get("coordinator_state") == "RECONCILING"
            and result.get("lease_released") is False
            and re.fullmatch(
                rf"v6-pr:github\.com:{APP_ID}:[1-9][0-9]*:{ctx.repository_id}:{pr}",
                result.get("slot_key", ""),
            )
            and (
                not retry
                or current["referenced_workflows"] == original["referenced_workflows"]
            )
            and type(result.get("check_run_id")) is int
            and result["check_run_id"] > 0
            and result.get("published_review_verdict") is None
            and result.get("approval_review_id") is None,
            "Unconfirmed original provider hold.",
        )
    elif not deferred(result):
        require_ordinary_outcome(result, expected)
        if human:
            return ordinary_review()
        raise Ineligible("First failure was not a deferred verdict.")
    if retry:
        require(
            attempt == 2, "An approval-only recovery is eligible only on attempt two."
        )
        # Only an approval-only retry depends on the complete PR history.
        # An ordinary human retry has already authenticated its selected run.
        confirm_original_pr_run(ctx, target, run_id, attempt=attempt)
    # Only an enrolled provider hold can be superseded by a later full
    # rescan during artifact upload. The original job must already have
    # finished with just the review step failed before we can bind it.
    failed_at = (
        failed_review_time(job) if provider_failure else timestamp(job["completed_at"])
    )
    reads = ReviewReads(requests)
    approval = current_approval(
        target, failed_at, ctx=ctx, reads=reads, read=discovery_reader(ctx)
    )
    approved = approval.review_id
    require(
        approval_id is None or number(approval_id) == approved,
        "Another native approval is current.",
    )
    extra = {}
    witnesses: set[int] = set()
    commands = None
    if provider_failure:
        require(
            approval.check_id == result["check_run_id"],
            "The original App check changed.",
        )
        extra["rescan_run"], witnesses, commands = completed_approval_command(
            ctx, target, job, result, approval
        )
    elif approval.coincident_effects:
        # Do not infer order from timestamps or let a command attest to
        # its own completion. A later inspector can read the signed job.
        require(
            bound
            and deferred(result)
            and type(result.get("check_run_id")) is int
            and result["check_run_id"] == approval.check_id
            and re.fullmatch(
                rf"v6-pr:github\.com:{APP_ID}:[1-9][0-9]*:{ctx.repository_id}:{pr}",
                result.get("slot_key", ""),
            ),
            "Missing original binding for simultaneous App publication.",
        )
        _, witnesses, commands = completed_approval_command(
            ctx, target, job, result, approval
        )
    # Require two matching observations after archive reads. A competing
    # workflow can appear during review pagination, and checking skipped
    # jobs can overlap a newer verdict without dismissing an old approval.
    # Each observation must match the original evidence. Never retry a
    # mismatch or replenish the shared review budget.
    for final in (False, True):
        inventory = confirm_original_pr_run(ctx, target, run_id, attempt=attempt)
        closing_read = discovery_reader(ctx)
        require(
            current_approval(
                target,
                failed_at,
                ctx=ctx,
                reads=reads,
                read=closing_read,
                final_snapshot=(approved, inventory) if final else None,
            )
            == approval,
            "App evidence changed during recovery verification.",
        )
    if retry is None:
        # Listing history and reading reviews can take several pages. Check
        # the live run itself, not its immutable first-attempt record.
        selected = closing_read(f"actions/runs/{run_id}")
        require(
            selected["id"] == run_id and run_binding(selected, ctx=ctx) == target,
            "Selected workflow changed during inspection.",
        )
        require_failed_first_attempt(selected)

    # A new verdict can leave the selected approval visible. Recheck the
    # same workflow inventory, PR, check and review tail around the bounded
    # witness reads, using the original deadlines. No REST read is a lock.
    def confirm_inventory():
        if commands is not None:
            _, current = command_listing(
                ctx, target[2], approval.submitted_at, closing_read
            )
            require(current == commands, "Command history changed.")
        _, final_runs = pr_run_listing(ctx, pr, head, closing_read)
        require(final_runs == inventory, "Original PR history changed.")
        confirm_live_target(target, ctx, approval.check_id, closing_read)

    def confirm_witness(review_id):
        review = reads.read(ctx.repository, f"pulls/{pr}/reviews/{review_id}")
        require(
            reads.page_identity([review]) == (approval.identities[review_id],),
            "App publication changed during recovery verification.",
        )

    reads.confirm_tail(ctx.repository)
    confirm_inventory()
    reads.confirm_tail(ctx.repository)
    if witnesses:
        for review_id in sorted(witnesses):
            confirm_witness(review_id)
        confirm_inventory()
        reads.confirm_tail(ctx.repository)
    native = reads.read(ctx.repository, f"pulls/{pr}/reviews/{approved}")
    require(
        number(native["id"]) == approved
        and native["user"]
        and actor(native["user"]) == APP
        and native["commit_id"] == head
        and native["state"] == "APPROVED"
        and timestamp(native["submitted_at"]) == approval.submitted_at,
        "Selected App approval changed during recovery verification.",
    )
    # Confirm the individual receipt witnesses before checking all App
    # identities. The final inventory below covers the whole first pass.
    for review_id in sorted(witnesses):
        confirm_witness(review_id)
    if reads.tail and all(row.review_id != approved for row in reads.tail[1]):
        confirm_witness(approved)
    # Bracket the live check with two matching sets of review identities.
    # An unmarked comment can change while another ID is in flight. A red
    # check need not change any review. Verify both at a common boundary
    # under the original limits, without retrying a mismatch.
    ordered = sorted(approval.identities)
    for review_id in ordered:
        confirm_witness(review_id)
    if retry_actor is not None:
        confirm_retry_identity(closing_read)
    confirm_inventory()
    for review_id in reversed(ordered):
        confirm_witness(review_id)
    # After the reverse pass, recheck retry identity, PR/command history, and
    # the unique App check listing under the same deadline and allowance.
    if retry_actor is not None:
        confirm_retry_identity(closing_read)
    confirm_inventory()
    # Dismissal edits an existing review in place without adding a row.
    # Re-read the selected approval after the check lookup and before
    # confirming the end of history.
    confirm_witness(approved)
    reads.confirm_end(ctx.repository, pr)
    method = "rerun-all-after-channel-update" if legacy else "rerun-failed-job"
    # Only the installed caller supplies the trusted request allowance after
    # event-read reservations. Inspection and attempt two read different
    # inventories, so even a complete inspection cannot promise that it fits.
    qualification = (
        {"mode": "approved", "method": method}
        if retry
        else {
            "mode": "conditional",
            "condition": "trusted-retry-budget-unverified",
            "candidate_method": method,
            "inspection_requests": requests.spent,
        }
    )
    return {
        **extra,
        **qualification,
        "repository": slug,
        "pr": pr,
        "head": head,
        "native_review": approved,
        "original_run": run_id,
        "original_job": number(job["id"]),
        "model_calls": 0,
        "writes": 0,
    }


def describe(evidence):
    if evidence["mode"] == "approved":
        return (
            f"Native App approval {evidence['native_review']} and passing check verified for "
            f"PR #{evidence['pr']} at {evidence['head']}. No model, publication or status write."
        )
    url = f"https://github.com/{evidence['repository']}/actions/runs/{evidence['original_run']}/job/{evidence['original_job']}"
    return (
        f"Native App approval {evidence['native_review']} verified for {evidence['head']}. "
        f"The [original job]({url}) has not been retried. "
        f"Inspection charged {evidence['inspection_requests']} requests. "
        "Recovery remains conditional on the trusted retry budget and fresh evidence."
    )


READ_ERRORS = (
    Ineligible,
    subprocess.SubprocessError,
    OSError,
    ValueError,
    KeyError,
    TypeError,
    IndexError,
    AttributeError,
)


if __name__ == "__main__":
    # The parent owns the pipe deadline and treats every nonzero exit as a hold.
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--metadata":
            download_metadata(sys.argv[2], sys.stdout.buffer)
        elif len(sys.argv) == 2:
            download_log(sys.argv[1], sys.stdout.buffer)
        else:
            raise SystemExit(1)
    except (*READ_ERRORS, http.client.HTTPException):
        raise SystemExit(1) from None
