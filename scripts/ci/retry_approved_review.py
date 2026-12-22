"""Retry one failed source-repository review, never infer on a bot retry.

'request' runs on workflow_run's trusted default branch. 'verify' is read-only
and runs from the original reusable workflow revision, before provider setup.
"""

import base64
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

REPO = "malsabbagh/review-sensei"
REPO_ID = 1336322077
CALLER = ".github/workflows/review-sensei-review.yml"
LISTENER = ".github/workflows/review-sensei-app-approval.yml"
REUSABLE = f"{REPO}/.github/workflows/review-sensei-v6.yml@v6"
MARKER = "Route ReviewSensei approval-only retry v1"
REVIEW = "Run ReviewSensei v6 review"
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


def api(path, *, pages=False):
    flags = ["--paginate", "--slurp"] if pages else []
    return json.loads(
        subprocess.run(
            ["gh", "api", *flags, f"repos/{REPO}/{path}"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout
    )


def binding(pr):
    head, base = pr["head"], pr["base"]
    require(
        head["repo"]["id"] == base["repo"]["id"] == REPO_ID
        and base["ref"] == "main"
        and all(re.fullmatch(r"[0-9a-f]{40}", item["sha"]) for item in (head, base)),
        "Untrusted PR repositories, base or commits.",
    )
    return number(pr["number"]), head["sha"], base["sha"]


def run_binding(run, *, listener=False):
    path, workflow_id, event = (
        (LISTENER, 452939005, "pull_request_review")
        if listener
        else (CALLER, 357112209, "pull_request")
    )
    require(
        run["path"] == path
        and run["workflow_id"] == workflow_id
        and run["event"] == event
        and run["repository"]["id"] == run["head_repository"]["id"] == REPO_ID
        and len(run["pull_requests"]) == 1,
        "Unexpected workflow, repository or PR association.",
    )
    target = binding(run["pull_requests"][0])
    require(run["head_sha"] == target[1], "Run SHA differs from PR.")
    return target


def failed_job(run_id, head):
    data = api(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100")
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
        job["labels"] == ["ubuntu-latest"]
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


def current_approval(target, job):
    pr, head, _ = target
    checks = api(
        f"commits/{head}/check-runs?app_id=4619866&check_name=ReviewSensei"
        "&filter=latest&per_page=100"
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
        and binding(check["pull_requests"][0]) == target,
        "App check is not a unique success for this PR and commit.",
    )
    verdicts = [
        r
        for page in api(f"pulls/{pr}/reviews?per_page=100", pages=True)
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
    live = api(f"pulls/{pr}")
    require(
        live["state"] == "open" and live["draft"] is False and binding(live) == target,
        "PR closed, draft or no longer at the original head and base.",
    )
    return number(latest["id"])


def confirm_workflow(run, head, base):
    # Reject PR edits to the caller (including extra jobs/dependents). Never
    # run its contents. The immutable signed reference, not today's moving tag,
    # identifies the reusable workflow selected for this job.
    caller = (Path(__file__).resolve().parents[2] / CALLER).read_bytes()
    for revision in (head, base):
        file = api(f"contents/{CALLER}?ref={revision}")
        require(
            file["type"] == "file"
            and file["encoding"] == "base64"
            and base64.b64decode(file["content"]) == caller,
            "Caller is not the trusted review-only workflow.",
        )
    refs = run["referenced_workflows"]
    require(
        len(refs) == 1
        and refs[0]["path"] == REUSABLE
        and refs[0]["ref"] == "refs/tags/v6"
        and re.fullmatch(r"[0-9a-f]{40}", refs[0]["sha"]),
        "Unexpected reusable workflow.",
    )
    tag = api("git/tags/" + refs[0]["sha"])
    require(
        tag["sha"] == refs[0]["sha"]
        and tag["tag"] == "v6"
        and tag["object"]["type"] == "commit"
        and tag["verification"]["verified"] is True,
        "Not a verified v6 tag.",
    )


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


if __name__ == "__main__":
    try:
        if len(sys.argv) == 6 and sys.argv[1] == "inspect-consumer":
            # Local read-only operator entry point. Source-only listener checkouts need not
            # contain the package; they never enter this branch.
            package = (
                Path(__file__).resolve().parents[2]
                / "packages/python/review-sensei-github/src/review_sensei_github"
            )
            if not (package / "consumer_approval.py").is_file():
                raise SystemExit(
                    "inspect-consumer requires a trusted full source checkout."
                )
            sys.path.insert(0, str(package))
            import consumer_approval

            try:
                print(json.dumps(consumer_approval.probe(*sys.argv[2:])))
            except consumer_approval.READ_ERRORS as exc:
                raise SystemExit(
                    str(exc)
                    if isinstance(exc, consumer_approval.Ineligible)
                    else "Original job eligibility could not be verified."
                ) from None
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
        if sys.argv[1:] != ["request"]:
            raise SystemExit(str(error)) from None
        print(f"No retry: {error}")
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
