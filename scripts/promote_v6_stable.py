#!/usr/bin/env python3
"""Release Marshal: bind a published pair and two native canary verdicts to v6-stable."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import prepare_release as prep
import pypi_channel_publication as publication
import qualify_v6_stable_canary as canary
import release_docs as docs
import release_docs_bot as bot
import sign_release as signer
from major_tag_gate import sha
from published_cli_release_gate import signed_identity
from sync_release_docs import git

TAG = "v6-stable"
REF = "refs/tags/v6-stable"
ORIGIN = f"https://github.com/{docs.REPOSITORY}.git"
WORKFLOW = f"{docs.REPOSITORY}/.github/workflows/promote-v6-stable.yml@refs/heads/main"
ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ("APPROVED", "CHANGES_REQUESTED")
REPO_ID = "1336322077"
RELEASE_WORKFLOWS = {
    ".github/workflows/release.yml": 337032351,
    ".github/workflows/release-github.yml": 382222068,
}
ACTIVATE = "V6_STABLE_AUTO_PROMOTION"
MAX_EVENT_BYTES = 2 * 1024 * 1024
CANONICAL_RELEASE_TAG_RE = re.compile(
    r"(?:github-)?v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z"
)
DOCS_ONLY_PREFIXES = ("docs/",)
DOCS_ONLY_FILES = frozenset({"README.md", "CHANGELOG.md"})


class Hold(ValueError):
    """Only fixed public reasons may be emitted by the protected job."""


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@dataclass(frozen=True)
class Intent:
    main: str
    source: str
    release: str
    previous: str
    prs: tuple[int, int]
    runs: tuple[int, int]


def _is_canonical_repo(repository):
    return (
        isinstance(repository, dict)
        and repository.get("full_name") == docs.REPOSITORY
        and str(repository.get("id")) == REPO_ID
    )


def _is_docs_only_path(path):
    return (
        isinstance(path, str)
        and bool(path)
        and (path.startswith(DOCS_ONLY_PREFIXES) or path in DOCS_ONLY_FILES)
    )


def _load_workflow_run_trigger(env):
    event_path = env.get("GITHUB_EVENT_PATH", "")
    if not event_path:
        raise Hold("missing workflow_run event payload")
    with Path(event_path).open("rb") as handle:
        raw = handle.read(MAX_EVENT_BYTES + 1)
    if len(raw) > MAX_EVENT_BYTES:
        raise Hold("workflow_run event exceeds its size bound")
    event = json.loads(raw)
    if not isinstance(event, dict) or event.get("action") != "completed":
        raise Hold("unsupported workflow_run action")
    if not _is_canonical_repo(event.get("repository")):
        raise Hold("workflow_run repository mismatch")
    run = event.get("workflow_run")
    if (
        not isinstance(run, dict)
        or not _is_canonical_repo(run.get("repository"))
        or not _is_canonical_repo(run.get("head_repository"))
        or run.get("event") != "push"
        or run.get("status") != "completed"
        or run.get("conclusion") != "success"
        or run.get("path") not in RELEASE_WORKFLOWS
        or run.get("workflow_id") != RELEASE_WORKFLOWS[run["path"]]
    ):
        raise Hold("workflow_run is not a successful canonical release run")
    workflow = event.get("workflow")
    if isinstance(workflow, dict) and (
        workflow.get("id") != run["workflow_id"] or workflow.get("path") != run["path"]
    ):
        raise Hold("workflow_run workflow metadata mismatch")
    tag = run.get("head_branch", "")
    if not isinstance(tag, str) or not CANONICAL_RELEASE_TAG_RE.fullmatch(tag):
        raise Hold("workflow_run ref is not a canonical release tag")
    event_source = sha(run.get("head_sha", ""))
    _, signed_source = publication.signed_release(tag)
    if signed_source != event_source:
        raise Hold("workflow_run commit does not match verified signed tag")
    return tag, signed_source


def validate_workflow_context(env):
    """Validate common protected-main invariants for dispatch or release workflow_run."""
    main = sha(env["GITHUB_SHA"])
    if (
        env.get("GITHUB_REPOSITORY") != docs.REPOSITORY
        or env.get("GITHUB_REPOSITORY_ID") != REPO_ID
        or env.get("GITHUB_REF") != "refs/heads/main"
        or env.get("GITHUB_WORKFLOW_REF") != WORKFLOW
        or env.get("GITHUB_WORKFLOW_SHA") != main
        or env.get("GITHUB_RUN_ATTEMPT") != "1"
        or git(ROOT, "rev-parse", "HEAD") != main
        or git(ROOT, "remote", "get-url", "origin").removesuffix(".git")
        != ORIGIN.removesuffix(".git")
    ):
        raise Hold("expected a fresh run of the protected main workflow")
    event_name = env.get("GITHUB_EVENT_NAME")
    if event_name == "workflow_dispatch":
        prep.workflow_context()
        return main, None
    if event_name == "workflow_run":
        return main, _load_workflow_run_trigger(env)
    raise Hold("unsupported trigger event for stable promotion")


def intent(env):
    main, _ = validate_workflow_context(env)
    previous = env["OLD_STABLE_OBJECT"]
    if previous != "absent":
        sha(previous)
    docs.version_tuple(env["RELEASE_TAG"])

    def pair(key):
        values = env["CLEAN_" + key], env["REQUIRED_" + key]
        if values[0] == values[1] or any(
            not re.fullmatch("[1-9][0-9]{0,18}", value) for value in values
        ):
            raise Hold("two distinct positive PR and run IDs required")
        return int(values[0]), int(values[1])

    return Intent(
        main,
        sha(env["RELEASE_SOURCE"]),
        env["RELEASE_TAG"],
        previous,
        pair("PR"),
        pair("RUN"),
    )


def current_main(plan):
    branch = docs.api("branches/main")
    if branch.get("protected") is not True:
        raise Hold("protected main changed during stable qualification")
    live_main = branch["commit"]["sha"]
    if live_main == plan.main:
        return
    compare = docs.api(f"compare/{plan.main}...{live_main}")
    files = compare.get("files")
    if (
        compare.get("status") != "ahead"
        or compare.get("behind_by") != 0
        or compare.get("truncated") is True
        or not isinstance(files, list)
        or not files
        or len(files) >= 300
        or not all(_is_docs_only_path(item.get("filename")) for item in files)
    ):
        raise Hold("protected main changed during stable qualification")


def _matches_fixture_patch(pr_number, multiplier):
    files = canary.api(f"pulls/{pr_number}/files?per_page=2")
    if len(files) != 1 or files[0].get("filename") != "duration.py":
        return False
    additions = [
        line[1:]
        for line in files[0].get("patch", "").splitlines()
        if line.startswith("+") and line[1:].strip()
    ]
    return (
        additions
        == [
            "def hours_to_seconds(hours: int) -> int:",
            '    """Convert whole hours to seconds."""',
            f"    return hours * {multiplier}",
        ]
        and files[0].get("deletions") == 0
    )


def discover_canary_prs():
    """Find the unique open clean (3600) and required-fix (60) canary PRs."""
    pulls = canary.api("pulls?state=open&base=main&per_page=100")
    if not isinstance(pulls, list) or len(pulls) >= 100:
        raise Hold("incomplete canary pull request inventory")
    clean = []
    required = []
    for pr in pulls:
        number = pr.get("number")
        if type(number) is not int or number < 1:
            continue
        try:
            canary.ready_pr_head(pr)
        except ValueError:
            continue
        if _matches_fixture_patch(number, 3600):
            clean.append(number)
        elif _matches_fixture_patch(number, 60):
            required.append(number)
    if len(clean) != 1 or len(required) != 1 or clean[0] == required[0]:
        raise Hold("expected exactly one clean and one required-fix canary PR")
    return clean[0], required[0]


def _current_stable_object():
    try:
        return signed_identity(docs.api, TAG)
    except (ValueError, subprocess.SubprocessError):
        prep.absent_github(f"git/ref/tags/{TAG}")
        return "absent", None


def _ineligible(reason, **extra):
    return {
        "eligible": "false",
        "drive_canary": "false",
        "should_promote": "false",
        "release_tag": "",
        "source_sha": "",
        "old_stable_object": "",
        "clean_pr": "",
        "required_pr": "",
        "clean_run": "",
        "required_run": "",
        "reason": reason,
        **extra,
    }


def resolve_run(env, *, publication_attempts=1, publication_delay=15):
    """Resolve promotion inputs for manual dispatch or automated release workflow_run."""
    main, trigger = validate_workflow_context(env)
    event_name = env.get("GITHUB_EVENT_NAME")
    clean_run_raw = env.get("CLEAN_RUN", "").strip()
    required_run_raw = env.get("REQUIRED_RUN", "").strip()

    if event_name == "workflow_dispatch" and (clean_run_raw or required_run_raw):
        if not (clean_run_raw and required_run_raw):
            raise Hold("both CLEAN_RUN and REQUIRED_RUN are required together")
        plan = intent(env)
        should_promote = "true" if env.get("PROMOTE") == "true" else "false"
        return {
            "eligible": "true",
            "drive_canary": "false",
            "should_promote": should_promote,
            "release_tag": plan.release,
            "source_sha": plan.source,
            "old_stable_object": plan.previous,
            "clean_pr": str(plan.prs[0]),
            "required_pr": str(plan.prs[1]),
            "clean_run": str(plan.runs[0]),
            "required_run": str(plan.runs[1]),
            "reason": "manual-explicit-runs",
        }

    # Automated workflow_run or one-click dispatch without explicit canary runs.
    probe = Intent(main, main, "v0.0.0", "absent", (1, 2), (1, 2))
    current_main(probe)
    latest = git(ROOT, "rev-list", "--first-parent", "-1", main, "--", prep.RECEIPT)
    prepared = prep.receipt_record(ROOT)
    engine_tag = prepared.get("engine_tag", "")
    github_tag = prepared.get("github_tag", "")

    if trigger is not None:
        trigger_tag, trigger_source = trigger
        if (
            trigger_source != latest
            or not github_tag
            or trigger_tag not in {engine_tag, github_tag}
        ):
            return _ineligible("not-latest-pair", source_sha=latest)

    source_raw = env.get("RELEASE_SOURCE", "").strip() if trigger is None else ""
    tag_raw = env.get("RELEASE_TAG", "").strip() if trigger is None else ""
    old_raw = env.get("OLD_STABLE_OBJECT", "").strip() if trigger is None else ""
    clean_pr_raw = env.get("CLEAN_PR", "").strip() if trigger is None else ""
    required_pr_raw = env.get("REQUIRED_PR", "").strip() if trigger is None else ""

    source = sha(source_raw) if source_raw else sha(latest)
    release_tag = tag_raw or engine_tag
    docs.version_tuple(release_tag)
    if source != latest or release_tag != engine_tag or not github_tag:
        raise Hold("release must be the latest paired, signed Marshal preparation")

    if old_raw:
        if old_raw != "absent":
            sha(old_raw)
        old_object = old_raw
        prior_source = None
        if old_object != "absent":
            current_obj, prior_source = signed_identity(docs.api, TAG)
            if current_obj != old_object:
                raise Hold(
                    "stale object lease, duplicate promotion or non-forward source"
                )
    else:
        old_object, prior_source = _current_stable_object()

    if prior_source == source:
        return _ineligible(
            "already-current", source_sha=source, release_tag=release_tag
        )
    if (
        prior_source is not None
        and git(ROOT, "merge-base", prior_source, source) != prior_source
    ):
        raise Hold("stale object lease, duplicate promotion or non-forward source")

    if clean_pr_raw or required_pr_raw:
        if not (
            re.fullmatch("[1-9][0-9]{0,18}", clean_pr_raw)
            and re.fullmatch("[1-9][0-9]{0,18}", required_pr_raw)
            and clean_pr_raw != required_pr_raw
        ):
            raise Hold("two distinct positive PR IDs required")
        clean_pr, required_pr = int(clean_pr_raw), int(required_pr_raw)
    else:
        clean_pr, required_pr = discover_canary_prs()

    plan = Intent(
        main, source, release_tag, old_object, (clean_pr, required_pr), (1, 2)
    )
    for attempt in range(max(1, publication_attempts)):
        try:
            publication_identity(plan, trigger_tag=trigger[0] if trigger else None)
            break
        except publication.PublicationPending:
            if trigger is None:
                raise
            if attempt + 1 < publication_attempts:
                time.sleep(publication_delay)
                continue
            return _ineligible(
                "awaiting-paired-publication",
                source_sha=source,
                release_tag=release_tag,
            )

    if trigger is not None:
        should_promote = "true" if env.get(ACTIVATE) == "true" else "false"
    else:
        should_promote = "true" if env.get("PROMOTE") == "true" else "false"
    return {
        "eligible": "true",
        "drive_canary": "true",
        "should_promote": should_promote,
        "release_tag": release_tag,
        "source_sha": source,
        "old_stable_object": old_object,
        "clean_pr": str(clean_pr),
        "required_pr": str(required_pr),
        "clean_run": "",
        "required_run": "",
        "reason": "auto-canary-ready",
    }


def lease(plan):
    if plan.previous == "absent":
        # Only an actual 404 is absence. The push independently requires absence.
        prep.absent_github(f"git/ref/tags/{TAG}")
        return None
    obj, prior = signed_identity(docs.api, TAG)
    if (
        obj != plan.previous
        or prior == plan.source
        or git(ROOT, "merge-base", prior, plan.source) != prior
    ):
        raise Hold("stale object lease, duplicate promotion or non-forward source")
    return prior


def resolve(plan):
    # Main may advance for docs after publication. It must still select the
    # same preparation commit, not merely contain it as an ancestor.
    latest = git(
        ROOT, "rev-list", "--first-parent", "-1", plan.main, "--", prep.RECEIPT
    )
    prepared = prep.receipt_record(ROOT)
    if (
        latest != plan.source
        or prepared["engine_tag"] != plan.release
        or not prepared["github_tag"]
        or publication.signed_release(plan.release)[1] != plan.source
        or publication.signed_release(prepared["github_tag"])[1] != plan.source
    ):
        raise Hold("release must be the latest paired, signed Marshal preparation")
    return prepared


def publication_identity(plan, *, trigger_tag=None):
    """Observe only public metadata. This never substitutes for verified wheels."""
    prepared = resolve(plan)
    projects = {}
    for project, version, tag, workflow, jobs, publisher in (
        (
            "review-sensei",
            prepared["version"],
            plan.release,
            "release.yml",
            publication.ENGINE_JOBS,
            publication.PUBLISH_JOB,
        ),
        (
            "review-sensei-github",
            prepared["github_version"],
            prepared["github_tag"],
            "release-github.yml",
            {publication.HOSTED_JOB},
            publication.HOSTED_JOB,
        ),
    ):
        obj, source = publication.signed_release(tag)
        if source != plan.source:
            raise Hold("publisher source differs from signed preparation")
        run = publication.publication_run(
            source,
            tag,
            workflow,
            jobs,
            publisher,
            awaiting_pair=trigger_tag is not None and tag != trigger_tag,
        )
        latest = docs.api(f"actions/runs/{run['run_id']}")
        if (
            latest["run_attempt"] != run["run_attempt"]
            or latest["status"] != "completed"
            or latest["conclusion"] != "success"
        ):
            raise Hold("publisher attempt is incomplete or has changed")
        projects[project] = dict(
            version=version,
            tag=tag,
            tag_object=obj,
            source=source,
            **run,
            artifacts=publication.distribution_metadata(project, version),
        )
    return {"source": plan.source, "exact_python_pair": True, "projects": projects}


def latest_run(head):
    inventory = canary.api(
        f"actions/workflows/review-sensei-review.yml/runs?event=pull_request&head_sha={sha(head)}&per_page=100"
    )
    rows = inventory["workflow_runs"]
    if inventory["total_count"] != len(rows) or len(rows) >= 100:
        raise Hold("incomplete canary run inventory")
    return max(rows, key=lambda row: row["id"], default=None)


def current_case(pr, run_id, expected, source, tag, obj):
    """Recheck mutable native evidence without downloading PR artifacts in the signer."""
    info = canary.api(f"pulls/{pr}")
    head = canary.ready_pr_head(info)
    base = sha(info["base"]["sha"])
    run = canary.api(f"actions/runs/{run_id}")
    newest = latest_run(head)
    if (
        run["id"] != run_id
        or not newest
        or (newest["id"], newest["run_attempt"]) != (run_id, run["run_attempt"])
        or run["head_sha"] != head
        or run["status"] != "completed"
        or run["conclusion"]
        not in ({"success"} if expected == "APPROVED" else {"success", "failure"})
        or run["repository"]["id"] != canary.REPOSITORY_ID
        or run["head_repository"]["id"] != canary.REPOSITORY_ID
        or run["event"] != "pull_request"
        or run["path"].split("@", 1)[0] != canary.WORKFLOW
        or not any(
            row["number"] == pr
            and row["head"]["sha"] == head
            and row["base"]["sha"] == base
            for row in run["pull_requests"]
        )
    ):
        raise Hold("stale, superseded or unrelated canary run")
    workflow = canary.validate_caller(run, source, tag, obj)
    review_id, submitted = canary.validate_native_review(
        pr,
        head,
        expected,
        run["run_started_at"],
        run["updated_at"],
    )
    # Artifacts are immutable, but the same name can be deleted and recreated.
    name = f"v6-stable-canary-packages-{run_id}-{run['run_attempt']}"
    inventory = canary.api(f"actions/runs/{run_id}/artifacts?name={name}&per_page=2")
    (artifact,) = inventory["artifacts"]
    if (
        inventory["total_count"] != 1
        or artifact["name"] != name
        or artifact["expired"] is not False
        or type(artifact["id"]) is not int
        or artifact["id"] < 1
        or not re.fullmatch("sha256:[0-9a-f]{64}", artifact["digest"])
    ):
        raise Hold("missing immutable canary artifact identity")
    case = dict(
        pr=pr,
        head=head,
        state=expected,
        review_id=review_id,
        run=run_id,
        attempt=run["run_attempt"],
        workflow_sha=workflow,
    )
    return dict(
        case=case,
        base=base,
        submitted=submitted,
        started=run["run_started_at"],
        completed=run["updated_at"],
        created=run["created_at"],
        artifact_id=artifact["id"],
        artifact_digest=artifact["digest"],
    )


def snapshot(plan, runs, *, promoted=None):
    pair = publication_identity(plan)
    if promoted is None:
        tag, obj = plan.release, pair["projects"]["review-sensei"]["tag_object"]
    else:
        tag, obj = TAG, sha(promoted)
    cases = [
        current_case(pr, run, verdict, plan.source, tag, obj)
        for pr, run, verdict in zip(plan.prs, runs, FIXTURES, strict=True)
    ]
    if (
        cases[0]["base"] != cases[1]["base"]
        or cases[0]["case"]["head"] == cases[1]["case"]["head"]
    ):
        raise Hold("canary fixtures must be distinct and share one base")
    proof = dict(
        status="PASS",
        source=plan.source,
        tag=tag,
        tag_object=obj,
        cases=[row["case"] for row in cases],
    )
    result = dict(main=plan.main, publication=pair, proof=proof, observations=cases)
    if promoted is None:
        ci = prep.ci_once(plan.source)
        if ci is None:
            raise Hold("exact prepared-source CI is not qualified")
        result.update(
            ci=[ci["id"], ci["run_attempt"]],
            old_object=plan.previous,
            old_source=lease(plan),
        )
        current_main(plan)
    elif signed_identity(docs.api, TAG) != (obj, plan.source):
        raise Hold("promoted stable object changed during smoke")
    return result


def verify_live(plan, runs, receipt, *, promoted=None):
    before = snapshot(plan, runs, promoted=promoted)
    if receipt != before["publication"]:
        raise Hold("verified publication differs from the current publisher identities")
    proof = canary.qualify(
        receipt,
        plan.prs[0],
        runs[0],
        plan.prs[1],
        runs[1],
        promoted=promoted is not None,
    )
    if proof != before["proof"] or snapshot(plan, runs, promoted=promoted) != before:
        raise Hold("canary or release evidence changed while qualifying")
    return before


def materialize_release(plan, directory):
    # Resolve both signed tags and the latest first-parent preparation using
    # protected main before putting any release files on disk.
    prepared = resolve(plan)
    checkout = directory / "release-source"
    subprocess.run(
        [
            "git",
            "-C",
            str(ROOT),
            "-c",
            "core.hooksPath=/dev/null",
            "worktree",
            "add",
            "--detach",
            str(checkout),
            plan.source,
        ],
        check=True,
        capture_output=True,
    )
    if prepared != prep.verify_commit(checkout, plan.source):
        raise Hold("signed source does not match the reviewed preparation")
    return checkout


WORKER_CALLER = "deploy/cloudflare/fixtures/v6-new-install-caller.yml"
STABLE_CALLEE = ".github/workflows/review-sensei-v6.yml"
SETUP_CONTRACT = "packages/python/review-sensei-github/src/review_sensei_github/fixtures/v6-setup-contract.json"
# The signed v0.9.11 caller shipped by the Worker. Refresh this only after
# qualifying a replacement against both deployed and proposed contracts.
WORKER_CALLER_SHA256 = (
    "5a998a6413429999db474ef2c390a26ffbe6dc888d8ab93a20a8c081c3cda499"
)


# Keep the interfaces of installed callers even after the bundled caller
# changes. Retire one only through an explicit supported-channel decision.
SHIPPED_CALLERS = {
    # Signed stable v0.9.11, 59cf44a6f81f4acc7562854a38fc4ac82219684d.
    "v0.9.11": (
        frozenset(
            {
                "repository",
                "repository_id",
                "pull_request_number",
                "head_sha",
                "head_repository",
                "event",
            }
        ),
        frozenset({"OLLAMA_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY"}),
        {
            "contents": "read",
            "pull-requests": "read",
            "issues": "read",
            "checks": "read",
            "actions": "read",
            "id-token": "write",
        },
    ),
}

# Public callers can omit every optional argument or supply the entire
# signed surface. Check both ends so optional fields cannot become required
# or disappear when they happen to be unused by the Worker fixture.
_v0911_inputs, _v0911_secrets, _v0911_permissions = SHIPPED_CALLERS["v0.9.11"]
SHIPPED_CALLERS["v0.9.11-public-minimal"] = (
    frozenset({"repository", "repository_id", "pull_request_number", "head_sha"}),
    frozenset(),
    _v0911_permissions,
)
SHIPPED_CALLERS["v0.9.11-public-full"] = (
    _v0911_inputs | {"operation_id", "effect_kind", "hosted_runner"},
    _v0911_secrets,
    _v0911_permissions,
)


def require_compatible_caller(candidate, inputs, secrets, permissions):
    contract = candidate["on"]["workflow_call"]
    levels = {"none": 0, "read": 1, "write": 2}
    for job in candidate["jobs"].values():
        # Omission inherits the caller token. Explicit null or malformed
        # permissions are not equivalent to an omitted declaration.
        if "permissions" not in job and "permissions" not in candidate:
            continue
        requested = job.get("permissions", candidate.get("permissions"))
        if not isinstance(requested, dict) or any(
            levels[level] > levels[permissions.get(scope, "none")]
            for scope, level in requested.items()
        ):
            raise Hold("stable candidate exceeds Worker caller permissions")
    for section, supplied in (("inputs", inputs), ("secrets", secrets)):
        declared = contract.get(section, {})
        if not isinstance(declared, dict) or any(
            not isinstance(spec, dict) for spec in declared.values()
        ):
            raise Hold("invalid stable workflow_call declaration")
        required = {
            key
            for key, spec in declared.items()
            if spec.get("required", "").lower() == "true"
        }
        if not required <= supplied <= declared.keys():
            raise Hold("stable candidate incompatible with Worker caller")
    if any(contract["inputs"][key]["type"] != "string" for key in inputs):
        raise Hold("stable candidate changed a Worker input type")


def verify_worker_contract(callee: bytes):
    """Compare the protected Worker fixture with the signed candidate's callable."""
    import yaml  # Only the read-only preflight installs this dependency.

    caller = (ROOT / WORKER_CALLER).read_bytes()
    if hashlib.sha256(caller).hexdigest() != WORKER_CALLER_SHA256:
        raise Hold("unqualified Worker caller fixture")
    try:
        workflow = yaml.load(caller, Loader=yaml.BaseLoader)
        job = workflow["jobs"]["review"]
        candidate = yaml.load(callee, Loader=yaml.BaseLoader)
        require_compatible_caller(
            candidate,
            set(job["with"]),
            set(job["secrets"]),
            job.get("permissions", workflow.get("permissions", {})),
        )
        for interface in SHIPPED_CALLERS.values():
            require_compatible_caller(candidate, *interface)
    except yaml.YAMLError:
        raise Hold("unreadable stable callable contract") from None


def verify_published_workflow(callee, metadata):
    contract = json.loads(metadata)
    if (
        contract.get("workflow_path") != STABLE_CALLEE
        or contract.get("stable_installation") != "exact-published-python-pair/v1"
        or contract.get("workflow_sha256") != hashlib.sha256(callee).hexdigest()
    ):
        raise Hold("stable published workflow contract mismatch")
    verify_worker_contract(callee)


def check_worker_deployment():
    """Read only the exact signed live callee. Never execute release code."""
    identity = signed_identity(docs.api, TAG)
    _, source = identity

    verify_published_workflow(
        docs.release_file(source, STABLE_CALLEE),
        docs.release_file(source, SETUP_CONTRACT),
    )
    if signed_identity(docs.api, TAG) != identity:
        raise Hold("stable changed during Worker qualification")
    return source


def effective_default(spec):
    # GitHub workflow_call inputs have typed defaults even when omitted.
    implicit = {"string": "", "boolean": "false", "number": "0"}
    kind = spec["type"]
    value = spec.get("default", implicit[kind])
    if not isinstance(value, str):
        raise Hold("invalid public stable default")
    if kind == "boolean":
        return value.lower()
    if kind == "number":
        from decimal import Decimal, InvalidOperation

        try:
            result = Decimal(value)
        except InvalidOperation:
            raise Hold("invalid public stable numeric default") from None
        if not result.is_finite():
            raise Hold("invalid public stable numeric default")
        return result
    return value


def verify_public_upgrade(previous: bytes, candidate: bytes):
    """Retain the callable surface of the signed source under the promotion lease."""
    import yaml

    try:
        old, new = (
            yaml.load(workflow, Loader=yaml.BaseLoader)["on"]["workflow_call"]
            for workflow in (previous, candidate)
        )
    except yaml.YAMLError:
        raise Hold("unreadable public stable workflow") from None
    for section in ("inputs", "secrets", "outputs"):
        before, after = old.get(section, {}), new.get(section, {})
        for fields in (before, after):
            if not isinstance(fields, dict) or any(
                not isinstance(spec, dict) for spec in fields.values()
            ):
                raise Hold("invalid public stable interface")
        if not before.keys() <= after.keys():
            raise Hold("removed public stable parameter")
        if section == "outputs":
            continue
        for key, spec in after.items():
            prior = before.get(key, {})
            if (
                spec.get("required", "false").lower() == "true"
                and prior.get("required", "false").lower() != "true"
            ):
                raise Hold("newly required public stable parameter")
            if section == "inputs" and key in before and spec["type"] != prior["type"]:
                raise Hold("changed public stable input type")
            if (
                section == "inputs"
                and key in before
                and prior.get("required", "false").lower() != "true"
                and effective_default(prior) != effective_default(spec)
            ):
                raise Hold("changed public stable input default")


def verify_published_rollback(
    current_callee: bytes, rollback_callee: bytes, rollback_metadata: bytes
):
    """Verify rollback contract and preserve current callers' public interface."""
    verify_published_workflow(rollback_callee, rollback_metadata)
    verify_public_upgrade(current_callee, rollback_callee)


def preflight(plan, directory):
    current_main(plan)
    prior = lease(plan)
    checkout = materialize_release(plan, directory)
    callee = (checkout / STABLE_CALLEE).read_bytes()
    verify_published_workflow(callee, (checkout / SETUP_CONTRACT).read_bytes())
    if prior is not None:
        verify_public_upgrade(docs.release_file(prior, STABLE_CALLEE), callee)
    # These scripts run only in the read-only job, from the signed release.
    wheels = directory / "wheels"
    runtime = directory / "runtime"
    subprocess.run(
        [
            "bash",
            str(checkout / "scripts/install_v6_stable_runner.sh"),
            plan.source,
            str(checkout),
            str(runtime),
            str(wheels),
        ],
        check=True,
    )
    subprocess.run(
        [str(runtime / "bin/review-sensei-github"), "v6-run", "--help"],
        check=True,
        stdout=subprocess.DEVNULL,
        env={"PATH": os.environ["PATH"]},
        cwd=directory,
    )
    receipt = json.loads((wheels / "publication.json").read_bytes())
    if receipt != publication_identity(plan):
        raise Hold("release loader did not return the exact publication")

    def wheel(name):
        record = receipt["projects"][name]
        version = record["version"]
        artifact = f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
        return version, record["artifacts"][artifact]["sha256"]

    core, core_hash = wheel("review-sensei")
    hosted, hosted_hash = wheel("review-sensei-github")
    subprocess.run(
        [
            sys.executable,
            "-E",
            "-s",
            str(checkout / "scripts/qualify_published_cli.py"),
            "--stable-published",
            "--version",
            core,
            "--github-version",
            hosted,
            "--expected-wheel-sha256",
            core_hash,
            "--expected-github-wheel-sha256",
            hosted_hash,
            "--output",
            str(directory / "installed"),
        ],
        check=True,
        cwd=checkout,
        env={"PATH": os.environ["PATH"], "HOME": str(directory)},
    )
    summary = json.loads((directory / "installed/summary.json").read_bytes())
    if (
        summary["status"] != "PASS"
        or summary["wheel"]["sha256"] != core_hash
        or summary["github_wheel"]["sha256"] != hosted_hash
        or summary["excluded_suites"] != []
        or summary["requested_version"] != core
        or summary["requested_github_version"] != hosted
        or summary["expected_wheel_sha256"] != core_hash
        or summary["expected_github_wheel_sha256"] != hosted_hash
    ):
        raise Hold("missing complete installed-wheel qualification")
    return verify_live(plan, plan.runs, receipt)


def push_once(root, obj, old, env):
    lease_sha = "" if old == "absent" else sha(old)
    try:
        subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "credential.helper=",
                "-c",
                "credential.helper=!gh auth git-credential",
                "push",
                f"--force-with-lease={REF}:{lease_sha}",
                ORIGIN,
                f"{sha(obj)}:{REF}",
            ],
            env={**env, "GIT_TERMINAL_PROMPT": "0", "GH_HOST": "github.com"},
            capture_output=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        # Reconcile an uncertain response. Never retry or roll back a write here.
        pass


def init_signing_repo(checkout, source, directory):
    # Full protected-main history is needed for authorization, but its local
    # tag refs must not collide with the new annotation. Import one object into
    # a fresh bare repository; no release tree, templates or tags are loaded.
    subprocess.run(
        ["git", "init", "--bare", "--template=", str(directory)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(directory),
            "-c",
            "core.hooksPath=/dev/null",
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            str(checkout),
            source,
        ],
        check=True,
        capture_output=True,
    )
    if git(directory, "rev-parse", "--verify", "FETCH_HEAD^{commit}") != source:
        raise Hold("signing repository did not receive the authorized commit")


def promote(plan, checkout, admission, *, token, signing):
    if os.environ.get("PROMOTE") != "true" or not publication.DIGEST.fullmatch(
        admission
    ):
        raise Hold("explicit promotion and a successful read-only gate are required")
    if git(checkout, "rev-parse", "HEAD") != plan.main or git(
        checkout, "remote", "get-url", "origin"
    ).removesuffix(".git") != ORIGIN.removesuffix(".git"):
        raise Hold("signing requires only the protected main checkout")
    fingerprint, email = signer.signing_identity()

    def authorize():
        # The repository-only App credential is for its identity/rules check
        # and fixed-origin push. All other reads, including the separate
        # public canary repository, use the read-only workflow token.
        read_token = os.environ["GH_TOKEN"]
        try:
            os.environ["GH_TOKEN"] = token
            bot.check(
                os.environ["RELEASE_DOCS_APP_ID"], os.environ["RELEASE_DOCS_APP_SLUG"]
            )
        finally:
            os.environ["GH_TOKEN"] = read_token
        signer.registered_identity(fingerprint, email)
        if digest(snapshot(plan, plan.runs)) != admission:
            raise Hold("preflight binding changed before the leased stable push")

    authorize()
    message = f"ReviewSensei {TAG} {plan.release} {plan.source}\nAdmission SHA256: {admission}\nPrevious object: {plan.previous}"
    with tempfile.TemporaryDirectory(prefix="stable-signing-") as temp:
        signing_repo = Path(temp)
        init_signing_repo(checkout, plan.source, signing_repo)
        with signer.local_signed_tags(
            signing_repo,
            plan.source,
            [(TAG, message)],
            fingerprint,
            email,
            signing_secrets=signing,
        ) as (child_env, tags):
            if len(tags) != 1 or tags[0][0] != TAG:
                raise Hold("unexpected signed channel")
            obj = sha(tags[0][1])
            authorize()
            push_once(
                signing_repo, obj, plan.previous, {**child_env, "GH_TOKEN": token}
            )
            if signed_identity(docs.api, TAG) != (obj, plan.source):
                raise Hold(
                    "unconfirmed signed stable object; reconcile before any further write"
                )
            confirmed = datetime.now(timezone.utc).isoformat()
    return {
        "object": obj,
        "confirmed": confirmed,
        "source": plan.source,
        "prior": plan.previous,
        "admission": admission,
        "status": "AWAITING_SMOKE",
    }


def smoke(plan, obj, confirmed, pair_hash, *, polls=45):
    """Observe two fresh runs after verified readback. Never write to the canary."""
    receipt = publication_identity(plan)
    if digest(receipt) != pair_hash:
        raise Hold("published pair differs from preflight")
    cutoff = canary.github_time(confirmed)
    for attempt in range(polls):
        if signed_identity(docs.api, TAG) != (obj, plan.source):
            raise Hold(
                "superseded promotion; do not activate or roll back automatically"
            )
        runs = []
        for pr in plan.prs:
            head = canary.ready_pr_head(canary.api(f"pulls/{pr}"))
            run = latest_run(head)
            if (
                not run
                or run["id"] in plan.runs
                or canary.github_time(run["created_at"]) <= cutoff
                or run["status"] != "completed"
            ):
                break
            runs.append(run["id"])
        if len(runs) == 2:
            evidence = verify_live(plan, runs, receipt, promoted=obj)
            if any(
                canary.github_time(row["created"]) <= cutoff
                for row in evidence["observations"]
            ):
                raise Hold("pre-promotion runs cannot prove post-promotion behavior")
            return evidence
        if attempt + 1 < polls:
            time.sleep(30)
    raise Hold("missing fresh clean and required-fix smoke; leave activation off")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation", choices=("resolve", "preflight", "promote", "smoke")
    )
    args = parser.parse_args()
    try:
        env = os.environ
        if args.operation == "resolve":
            result = resolve_run(env, publication_attempts=3, publication_delay=15)
            outputs = {key: str(value) for key, value in result.items()}
            with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                for key, value in outputs.items():
                    print(f"{key}={value}", file=output)
            print(json.dumps({"operation": "resolve", **outputs}))
            return 0
        if args.operation == "promote":
            token = env.pop("MARSHAL_WRITE_TOKEN")
            signing = {name: env.pop(name) for name in signer.SIGNING_SECRET_NAMES}
            if not token or not all(signing.values()):
                raise Hold("missing dedicated signing credentials")
        plan = intent(env)
        directory = Path(env["RUNNER_TEMP"]) / "stable-marshal"
        directory.mkdir()
        if args.operation == "preflight":
            result = preflight(plan, directory)
            outputs = {
                "admission": digest(result),
                "pair": digest(result["publication"]),
            }
        elif args.operation == "promote":
            result = promote(plan, ROOT, env["ADMISSION"], token=token, signing=signing)
            outputs = {"object": result["object"], "confirmed": result["confirmed"]}
        else:
            result = smoke(
                plan, sha(env["STABLE_OBJECT"]), env["CONFIRMED"], env["PAIR"]
            )
            outputs = {}
        (directory / f"{args.operation}.json").write_text(
            json.dumps(result, sort_keys=True, indent=2) + "\n"
        )
        with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            for key, value in outputs.items():
                print(f"{key}={value}", file=output)
        print(json.dumps(dict(operation=args.operation, source=plan.source, **outputs)))
        return 0
    except (
        ValueError,
        OSError,
        LookupError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
    ) as error:
        reason = str(error) if isinstance(error, Hold) else type(error).__name__
        print(
            f"Stable {args.operation} held: {reason}; raw diagnostics withheld",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
