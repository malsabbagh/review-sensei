"""Authenticate an exact-head native approval separately from review inference.

Only source-repository 'request' can POST. Downstream plan, inspect and verify
are read-only: the original consumer caller does not grant Actions write.
"""

import base64
import json
import os
import re
import selectors
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

REPO = "malsabbagh/review-sensei"
REPO_ID = 1336322077
CALLER = ".github/workflows/review-sensei-review.yml"
LISTENER = ".github/workflows/review-sensei-app-approval.yml"
REUSABLE_PATH = f"{REPO}/.github/workflows/review-sensei-v6.yml"
MARKER = "Route ReviewSensei approval-only retry v1"
REVIEW = "Run ReviewSensei v6 review"
# Never schedule a consumer job whose own immutable verifier predates this step.
CONSUMER_MARKER = "Confirmed deferred published verdict v2"
# This immutable runner emitted its serialized final outcome immediately before exit 1.
# No other pre-marker format is admitted without independent qualification.
LEGACY_DEFERRED_SOURCES = {"64a44a7e185f66177e58b7f0e1f06b06a27c03c2"}
# GitHub adds its own setup and teardown steps around the declared v1 steps.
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


def api(path, *, pages=False, repository=REPO):
    flags = ["--paginate", "--slurp"] if pages else []
    return json.loads(
        subprocess.run(
            ["gh", "api", *flags, f"repos/{repository}/{path}".rstrip("/")],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout
    )


class Context(NamedTuple):
    repository: str
    repository_id: int
    default_branch: str
    workflow_id: int


SOURCE = Context(REPO, REPO_ID, "main", 357112209)


def consumer_context():
    # Ignore workflow inputs: only GitHub's built-ins and independent API metadata.
    slug = os.environ["GITHUB_REPOSITORY"]
    require(
        re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", slug)
        and not {".", ".."}.intersection(slug.split("/")),
        "Invalid repository.",
    )
    meta = api("", repository=slug)
    default = meta.get("default_branch")
    require(
        meta["full_name"].casefold() == slug.casefold()
        and number(meta["id"]) == number(os.environ["GITHUB_REPOSITORY_ID"])
        and isinstance(default, str)
        and bool(default),
        "Unbound repository.",
    )
    workflow = api("actions/workflows/review-sensei-review.yml", repository=slug)
    require(workflow["path"] == CALLER, "Unbound consumer workflow.")
    return Context(slug, meta["id"], default, number(workflow["id"]))


def binding(pr, ctx=SOURCE):
    head, base = pr["head"], pr["base"]
    require(
        head["repo"]["id"] == base["repo"]["id"] == ctx.repository_id
        and base["ref"] == ctx.default_branch
        and all(re.fullmatch(r"[0-9a-f]{40}", item["sha"]) for item in (head, base)),
        "Untrusted PR repositories, base or commits.",
    )
    return number(pr["number"]), head["sha"], base["sha"]


def run_binding(run, *, listener=False, ctx=SOURCE):
    path, workflow_id, event = (
        (LISTENER, 452939005, "pull_request_review")
        if listener
        else (CALLER, ctx.workflow_id, "pull_request")
    )
    require(
        run["path"] == path
        and run["workflow_id"] == workflow_id
        and run["event"] == event
        and run["repository"]["id"] == run["head_repository"]["id"] == ctx.repository_id
        and len(run["pull_requests"]) == 1,
        "Unexpected workflow, repository or PR association.",
    )
    target = binding(run["pull_requests"][0], ctx)
    require(run["head_sha"] == target[1], "Run SHA differs from PR.")
    return target


def failed_job(run_id, head, *, ctx=SOURCE, jobs_data=None):
    data = (
        jobs_data
        if jobs_data is not None
        else api(
            f"actions/runs/{run_id}/attempts/1/jobs?per_page=100",
            repository=ctx.repository,
        )
    )
    jobs = data["jobs"]
    require(
        data["total_count"] == len(jobs) == 2
        and all(
            j["run_id"] == run_id
            and j["head_sha"] == head
            and j["run_attempt"] == 1
            and j["status"] == "completed"
            for j in jobs
        )
        and {(j["name"], j["conclusion"]) for j in jobs}
        == {("review / plan", "success"), ("review / v6", "failure")},
        "Not an isolated first-attempt review failure.",
    )
    job = next(j for j in jobs if j["name"] == "review / v6")
    names = [step["name"] for step in job["steps"]]
    require(
        all(names.count(name) == 1 for name in DECLARED_STEPS),
        "Missing or duplicate approval-only workflow step.",
    )
    first = names.index(DECLARED_STEPS[0])
    require(
        (
            job["labels"] == ["ubuntu-latest"]
            or (ctx != SOURCE and job["labels"] == ["ubicloud-standard-2"])
        )
        and tuple(names[first : first + len(DECLARED_STEPS)]) == DECLARED_STEPS
        and [s["conclusion"] for s in job["steps"] if s["name"] == MARKER]
        == ["success"]
        and [
            (s["name"], s["conclusion"])
            for s in job["steps"]
            if s["conclusion"] not in ("success", "skipped")
        ]
        == [(REVIEW, "failure")],
        "Older workflow, unsupported runner or unrelated step failure.",
    )
    return job


def current_approval(target, job, *, ctx=SOURCE):
    pr, head, _ = target
    checks = api(
        f"commits/{head}/check-runs?app_id=4619866&check_name=ReviewSensei"
        "&filter=latest&per_page=100",
        repository=ctx.repository,
    )
    require(
        checks["total_count"] == len(checks["check_runs"]) == 1,
        "Missing or ambiguous App check.",
    )
    check = checks["check_runs"][0]
    require(
        check["app"]["id"] == 4619866
        and check["name"] == "ReviewSensei"
        and check["external_id"] == "reviewsensei-review-v1"
        and check["head_sha"] == head
        and check["status"] == "completed"
        and check["conclusion"] == "success"
        and len(check["pull_requests"]) == 1
        and binding(check["pull_requests"][0], ctx) == target,
        "App check is not a unique success for this PR and commit.",
    )
    verdicts = [
        r
        for page in api(
            f"pulls/{pr}/reviews?per_page=100", pages=True, repository=ctx.repository
        )
        for r in page
        if r["user"]
        and actor(r["user"]) == APP
        and r["commit_id"] == head
        and r["state"] in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED")
    ]
    latest = max(
        verdicts,
        key=lambda r: (timestamp(r["submitted_at"]), number(r["id"])),
        default=None,
    )
    require(
        latest
        and latest["state"] == "APPROVED"
        and timestamp(latest["submitted_at"]) >= timestamp(job["completed_at"]),
        "No current App approval after the failure.",
    )
    live = api(f"pulls/{pr}", repository=ctx.repository)
    require(
        live["state"] == "open"
        and live["draft"] is False
        and binding(live, ctx) == target,
        "PR closed, draft or no longer at the original head and base.",
    )
    return number(latest["id"])


def confirm_workflow(run, head, base, *, ctx=SOURCE, consumer=False):
    # Reject PR edits to the caller (including extra jobs/dependents). Never
    # run its contents. The immutable signed reference, not today's moving tag,
    # identifies the reusable workflow selected for this job.
    caller = (Path(__file__).resolve().parents[2] / CALLER).read_bytes()
    refs = run["referenced_workflows"]
    require(len(refs) == 1, "Unexpected reusable workflow.")
    channel = (
        "v6-stable" if consumer and refs[0]["ref"] == "refs/tags/v6-stable" else "v6"
    )
    if channel == "v6-stable":
        caller = caller.replace(
            b"review-sensei-v6.yml@v6\n", b"review-sensei-v6.yml@v6-stable\n", 1
        )
    originals = []
    for revision in (head, base):
        file = api(f"contents/{CALLER}?ref={revision}", repository=ctx.repository)
        actual = base64.b64decode(file["content"])
        originals.append(actual)
        if consumer:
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
            and (
                actual == caller
                or (
                    consumer
                    and actual
                    == caller.replace(b"    with:\n", b"    with:\n" + HOSTED_SWITCH, 1)
                )
            ),
            "Caller is not the trusted review-only workflow.",
        )
    require(originals[0] == originals[1], "Caller changed in the pull request.")
    require(
        len(refs) == 1
        and refs[0]["path"] == f"{REUSABLE_PATH}@{channel}"
        and refs[0]["ref"] == f"refs/tags/{channel}"
        and re.fullmatch(r"[0-9a-f]{40}", refs[0]["sha"]),
        "Unexpected reusable workflow.",
    )
    tag = api("git/tags/" + refs[0]["sha"])
    require(
        tag["sha"] == refs[0]["sha"]
        and tag["tag"] == channel
        and tag["object"]["type"] == "commit"
        and tag["verification"]["verified"] is True,
        "Not a verified v6 tag.",
    )
    return tag["object"].get("sha")


def request():
    listener_id = number(os.environ["APPROVAL_RUN_ID"])
    listener = api(f"actions/runs/{listener_id}")
    target = run_binding(listener, listener=True)
    pr, head, base = target
    require(
        listener["id"] == listener_id
        and listener["run_attempt"] == 1
        and listener["status"] == "completed"
        and listener["conclusion"] == "success"
        and actor(listener["actor"]) == actor(listener["triggering_actor"]) == APP,
        "Not a first-attempt App approval verification.",
    )
    runs = api(
        f"actions/workflows/357112209/runs?event=pull_request&head_sha={head}&per_page=100"
    )
    require(
        runs["total_count"] == len(runs["workflow_runs"]) == 1,
        "No unique review run for this head.",
    )
    run = runs["workflow_runs"][0]
    require(
        run_binding(run) == target
        and run["run_attempt"] == 1
        and run["status"] == "completed"
        and run["conclusion"] == "failure",
        "Review run is not a matching failed first attempt.",
    )
    run_id = number(run["id"])
    confirm_workflow(run, head, base)
    job = failed_job(run_id, head)
    approval = current_approval(target, job)
    require(
        listener["display_title"] == f"ReviewSensei App PR {pr} review {approval}",
        "A different App approval is current.",
    )
    # Recheck after the other reads, inside the per-head concurrency group.
    current = api(f"actions/runs/{run_id}")
    require(
        current["id"] == run_id
        and run_binding(current) == target
        and current["run_attempt"] == 1
        and current["status"] == "completed"
        and current["conclusion"] == "failure",
        "Review has already moved on.",
    )
    job_id = number(job["id"])
    subprocess.run(
        [
            "gh",
            "api",
            "--method",
            "POST",
            "--silent",
            f"repos/{REPO}/actions/jobs/{job_id}/rerun",
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    print(f"Requested approval-only retry of review job {job_id} in run {run_id}.")


def verify():
    run_id = number(os.environ["GITHUB_RUN_ID"])
    attempt = number(os.environ["GITHUB_RUN_ATTEMPT"])
    run = api(f"actions/runs/{run_id}")
    user = run["triggering_actor"]
    require(
        attempt > 1
        and run["id"] == run_id
        and run["run_attempt"] == attempt
        and user["login"] == os.environ["TRIGGERING_ACTOR"],
        "Could not confirm the triggering actor and attempt.",
    )
    # Only a confirmed human rerun retains normal recovery. A stale approval,
    # read failure or unknown bot must never fall through to paid inference.
    if (
        user["type"] == "User"
        and user["login"]
        and user["login"] != ACTIONS[0]
        and number(user["id"]) != ACTIONS[1]
    ):
        return "review"
    require(actor(user) == ACTIONS and attempt == 2, "Unrecognized automated retry.")
    target = run_binding(run)
    pr, head, base = target
    require(
        (str(pr), head, base)
        == (os.environ["PR_NUMBER"], os.environ["PR_HEAD"], os.environ["PR_BASE"]),
        "Original event and run disagree.",
    )
    job = failed_job(run_id, head)
    approval = current_approval(target, job)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        print(
            f"App approval {approval} and successful check verified for PR #{pr} at {head}. "
            "No review or inference was run.",
            file=summary,
        )
    return "approved"


def marker_state(job):
    matches = [s["conclusion"] for s in job["steps"] if s["name"] == CONSUMER_MARKER]
    require(
        len(matches) <= 1 and (not matches or matches[0] in {"success", "skipped"}),
        "Ambiguous consumer approval-only recovery marker.",
    )
    return matches[0] if matches else "legacy"


def read_log_tail(repository, job_id):
    """Read only this authenticated job; don't cache or display potentially private logs."""
    command = [
        "gh",
        "api",
        "--allow-escape-sequences",
        f"repos/{repository}/actions/jobs/{number(job_id)}/logs",
    ]
    with subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as process:
        total, tail = 0, bytearray()
        deadline = time.monotonic() + 30
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    require(
                        remaining > 0 and ready.select(remaining),
                        "Job log could not be bounded.",
                    )
                    block = os.read(process.stdout.fileno(), 65536)
                    if not block:
                        break
                    total += len(block)
                    require(
                        total <= 8 * 1024 * 1024, "Job log exceeds the recovery bound."
                    )
                    tail.extend(block)
                    del tail[:-65536]
            require(
                process.wait(timeout=max(0, deadline - time.monotonic())) == 0,
                "Original job diagnostic could not be read.",
            )
            return bytes(tail)
        finally:
            if process.poll() is None:
                process.kill()


def legacy_deferred(tail, job):
    # Don't search for a diagnostic substring: a provider or a PR could mention it.
    # Authenticate the signed recorder first, then require its one complete terminal
    # JSON record immediately before the real step's exit. Never evaluate any log.
    step = next(s for s in job["steps"] if s["name"] == REVIEW)
    start, end = timestamp(step["started_at"]), timestamp(step["completed_at"])
    selected = []
    for line in tail.splitlines():
        match = re.fullmatch(
            rb"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{1,9}Z) (.*)", line
        )
        if match:
            ts = timestamp(match[1].decode("ascii")).replace(microsecond=0)
            if start.replace(microsecond=0) <= ts <= end.replace(microsecond=0):
                selected.append(match[2])
    errors = [
        i
        for i, line in enumerate(selected)
        if line == b"##[error]Process completed with exit code 1."
    ]
    require(len(errors) == 1, "No unique final exit from the original review step.")
    end_index = errors[0]
    require(
        end_index > 1 and selected[end_index - 1] == b"}", "Original outcome missing."
    )
    opens = [i for i in range(end_index - 1) if selected[i] == b"{"]
    require(bool(opens), "No terminal outcome.")
    raw = b"\n".join(selected[opens[-1] : end_index])
    require(len(raw) <= 16384, "Original outcome exceeds diagnostic bound.")
    result = json.loads(raw)
    # Exactly the serialization made by the trusted runner, not a partial, duplicate-key or re-encoded record.
    require(
        json.dumps(result, indent=2, sort_keys=True).encode() == raw
        and result.get("protocol") == "v6"
        and result.get("status") == "hold"
        and result.get("lease_released") is True
        and result.get("coordinator_state") == "IDLE"
        and result.get("diagnostic") == "v6_published_verdict_unverified"
        and result.get("published_review_verdict") is None
        and type(result.get("github_effect_id")) is int
        and result["github_effect_id"] > 0
        and isinstance(result.get("receipt_record_id"), str)
        and bool(result["receipt_record_id"]),
        "Original signed runner did not record an isolated deferred verdict.",
    )


def consumer_recovery(*, verify=False, inspect=False):
    """Read-only in both modes. Never submit a review, change a check, or start a job."""
    ctx = consumer_context()
    pr = number(os.environ["PR_NUMBER"])
    head = os.environ["PR_HEAD"]
    require(re.fullmatch(r"[0-9a-f]{40}", head), "Invalid PR head.")
    if verify:
        run_id = number(os.environ["GITHUB_RUN_ID"])
        run = api(f"actions/runs/{run_id}", repository=ctx.repository)
        attempt = number(os.environ["GITHUB_RUN_ATTEMPT"])
        user = run["triggering_actor"]
        require(
            attempt > 1
            and run["id"] == run_id
            and run["run_attempt"] == attempt
            and user["login"] == os.environ["TRIGGERING_ACTOR"],
            "Could not authenticate the retry actor or attempt.",
        )
        human = (
            user["type"] == "User"
            and bool(user["login"])
            and user["login"] not in {APP[0], ACTIONS[0]}
            and number(user["id"]) not in {APP[1], ACTIONS[1]}
        )
        require(human or actor(user) in (APP, ACTIONS), "Unknown retry actor.")
        target = run_binding(run, ctx=ctx)
        require(target == (pr, head, os.environ["PR_BASE"]), "Retry event changed.")
        jobs = api(
            f"actions/runs/{run_id}/attempts/1/jobs?per_page=100",
            repository=ctx.repository,
        )
        first = [j for j in jobs["jobs"] if j["name"] == "review / v6"]
        require(
            len(first) == 1
            and first[0]["run_id"] == run_id
            and first[0]["head_sha"] == head
            and first[0]["run_attempt"] == 1,
            "Original review job not identified.",
        )
        if marker_state(first[0]) == "skipped" and human:
            # This is an ordinary retry of a non-verdict failure, not a late-approval retry.
            return "review"
    else:
        if not inspect:
            result = json.loads(Path(os.environ["APPROVAL_OUTCOME"]).read_text())
            require(
                result.get("protocol") == "v6"
                and result.get("lease_released") is True
                and result.get("status") == "completed"
                and result.get("diagnostic") is None
                and type(result.get("approval_review_id")) is int
                and result["approval_review_id"] > 0,
                "No completed native approval to reconcile.",
            )
        runs = api(
            f"actions/workflows/{ctx.workflow_id}/runs?event=pull_request&head_sha={head}&per_page=100",
            repository=ctx.repository,
        )
        require(
            runs["total_count"] == len(runs["workflow_runs"]) == 1,
            "No unique PR review run for this commit.",
        )
        run = runs["workflow_runs"][0]
        require(
            run["run_attempt"] == 1
            and run["status"] == "completed"
            and run["conclusion"] == "failure",
            "No failed first attempt to reconcile.",
        )
        target = run_binding(run, ctx=ctx)
        require(
            target[:2] == (pr, head), "Original PR disagrees with the approved commit."
        )
        run_id = number(run["id"])
        jobs = None
    original = api(f"actions/runs/{run_id}/attempts/1", repository=ctx.repository)
    require(
        original["id"] == run_id
        and original["run_attempt"] == 1
        and original["status"] == "completed"
        and original["conclusion"] == "failure"
        and run_binding(original, ctx=ctx) == target,
        "Original failed attempt not identified.",
    )
    job = failed_job(run_id, head, ctx=ctx, jobs_data=jobs)
    source = confirm_workflow(original, head, target[2], ctx=ctx, consumer=True)
    state = marker_state(job)
    require(state != "skipped", "First failure was not a deferred verdict.")
    if state == "legacy":
        require(
            source in LEGACY_DEFERRED_SOURCES,
            "This historical runner is not qualified for recovery.",
        )
        legacy_deferred(read_log_tail(ctx.repository, job["id"]), job)
    approval = current_approval(target, job, ctx=ctx)
    if not verify and not inspect:
        require(
            approval == result["approval_review_id"],
            "A different native approval is current.",
        )
    job_id = number(job["id"])
    url = f"https://github.com/{ctx.repository}/actions/runs/{run_id}/job/{job_id}"
    if inspect:
        method = (
            "rerun-all-after-channel-update"
            if state == "legacy"
            else "rerun-failed-job"
        )
        return json.dumps(
            {
                "eligible": True,
                "pr": pr,
                "head": head,
                "native_review": approval,
                "original_run": run_id,
                "original_job": job_id,
                "method": method,
                "model_calls": 0,
                "writes": 0,
            }
        )
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        if verify:
            print(
                f"App approval {approval} and passing check verified for PR #{pr} at {head}. "
                "No model call, review publication or status write.",
                file=summary,
            )
        else:
            action = (
                "After this verifier is deployed on the signed channel, use **Re-run all jobs** "
                "so the historical run picks up the new verifier."
                if state == "legacy"
                else "Use **Re-run failed jobs** for approval-only verification."
            )
            print(
                f"Native App approval {approval} confirmed for PR #{pr} at {head}. "
                f"The [original job]({url}) has not been retried. {action} "
                "No job was restarted or changed.",
                file=summary,
            )
    return "approved" if verify else "eligible"


if __name__ == "__main__":
    try:
        if len(sys.argv) == 6 and sys.argv[1] == "inspect-consumer":
            for key, value in zip(
                ("GITHUB_REPOSITORY", "GITHUB_REPOSITORY_ID", "PR_NUMBER", "PR_HEAD"),
                sys.argv[2:],
                strict=True,
            ):
                os.environ[key] = value
            print(consumer_recovery(inspect=True))
            raise SystemExit(0)
        if sys.argv[1:] in (["verify-consumer"], ["plan-consumer"]):
            verifying = sys.argv[1] == "verify-consumer"
            require(
                os.environ["GITHUB_EVENT_NAME"]
                in (
                    {"pull_request"}
                    if verifying
                    else {
                        "issue_comment",
                        "pull_request_review_comment",
                        "workflow_dispatch",
                    }
                ),
                "Wrong event for consumer reconciliation.",
            )
            print(consumer_recovery(verify=verifying))
            raise SystemExit(0)
        require(
            os.environ["GITHUB_REPOSITORY"] == REPO
            and number(os.environ["GITHUB_REPOSITORY_ID"]) == REPO_ID,
            "Not the source repository.",
        )
        if (
            sys.argv[1:] == ["request"]
            and os.environ["GITHUB_EVENT_NAME"] == "workflow_run"
            and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
        ):
            request()
        elif (
            sys.argv[1:] == ["verify"]
            and os.environ["GITHUB_EVENT_NAME"] == "pull_request"
        ):
            print(verify())
        else:
            raise SystemExit("Unexpected approval retry invocation.")
    except Ineligible as error:
        if sys.argv[1:] not in (["request"], ["plan-consumer"]):
            raise SystemExit(str(error)) from None
        print(f"No retry: {error}")
        if sys.argv[1:] == ["plan-consumer"]:
            with Path(os.environ["GITHUB_STEP_SUMMARY"]).open(
                "a", encoding="utf-8"
            ) as summary:
                print(f"Original review job unchanged. {error}", file=summary)
    except (
        subprocess.SubprocessError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
    ):
        raise SystemExit(
            "Could not complete the GitHub approval retry operation."
        ) from None
