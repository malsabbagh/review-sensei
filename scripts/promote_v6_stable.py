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


def intent(env):
    prep.workflow_context()
    main = sha(env["GITHUB_SHA"])
    if (
        env.get("GITHUB_WORKFLOW_REF") != WORKFLOW
        or env.get("GITHUB_WORKFLOW_SHA") != main
        or env.get("GITHUB_REPOSITORY_ID") != "1336322077"
        or env.get("GITHUB_RUN_ATTEMPT") != "1"
        or git(ROOT, "rev-parse", "HEAD") != main
        or git(ROOT, "remote", "get-url", "origin").removesuffix(".git")
        != ORIGIN.removesuffix(".git")
    ):
        raise Hold("expected a fresh dispatch of the protected main workflow")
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
    if branch.get("protected") is not True or branch["commit"]["sha"] != plan.main:
        raise Hold("protected main changed during stable qualification")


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


def publication_identity(plan):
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
        run = publication.publication_run(source, tag, workflow, jobs, publisher)
        latest = docs.api(f"actions/runs/{run['run_id']}")
        if (
            source != plan.source
            or latest["run_attempt"] != run["run_attempt"]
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
        canary.api(f"pulls/{pr}/reviews?per_page=100"),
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


def preflight(plan, directory):
    current_main(plan)
    lease(plan)
    checkout = materialize_release(plan, directory)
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
    parser.add_argument("operation", choices=("preflight", "promote", "smoke"))
    args = parser.parse_args()
    try:
        env = os.environ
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
