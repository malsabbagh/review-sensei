#!/usr/bin/env python3
"""Check package and native-review evidence before proposing stable promotion."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path

import pypi_channel_publication as publication
import release_docs
from published_cli_release_gate import signed_identity

REPOSITORY = "malsabbagh/review-sensei-stable-canary"
REPOSITORY_ID = 1492927857
WORKFLOW = ".github/workflows/review-sensei-review.yml"
CALLEE = "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml"
APP = "reviewsensei[bot]"
APP_USER_ID = 317764649
STABLE_TAG = "v6-stable"
MAX_REVIEW_PAGES = 20
SHA = re.compile(r"[0-9a-f]{40}\Z")


def api(path: str, *, timeout: float = 30):
    result = subprocess.run(
        ["gh", "api", f"repos/{REPOSITORY}/{path}", "--hostname", "github.com"],
        capture_output=True,
        check=True,
        timeout=timeout,
    )
    if len(result.stdout) > 512 * 1024:
        raise ValueError("canary API response exceeds the evidence bound")
    return json.loads(result.stdout)


def github_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def list_pr_reviews(pr_number: int, *, max_pages: int = MAX_REVIEW_PAGES) -> list[dict]:
    if type(pr_number) is not int or pr_number < 1 or max_pages < 1:
        raise ValueError("positive canary PR number and page limit required")
    reviews: list[dict] = []
    for page_num in range(1, max_pages + 1):
        path = f"pulls/{pr_number}/reviews?per_page=100"
        if page_num > 1:
            path += f"&page={page_num}"
        page = api(path)
        if (
            not isinstance(page, list)
            or len(page) > 100
            or not all(isinstance(item, dict) for item in page)
        ):
            raise ValueError("canary review evidence is incomplete")
        reviews.extend(page)
        if len(page) < 100:
            return reviews
    raise ValueError("canary review evidence is incomplete")


def approval_marker_head(pr_number: int, review: dict) -> str:
    """Verify the original approval payload, independently of its current verdict."""
    user = review.get("user")
    submitted = review.get("submitted_at")
    body = review.get("body")
    if (
        not isinstance(user, dict)
        or user.get("login") != APP
        or user.get("type") != "Bot"
        or type(user.get("id")) is not int
        or user["id"] != APP_USER_ID
        or type(review.get("id")) is not int
        or review["id"] < 1
        or review.get("state") not in ("APPROVED", "DISMISSED")
        or not isinstance(submitted, str)
        or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", submitted
        )
        or not isinstance(body, str)
    ):
        raise ValueError("invalid canary approval identity")
    github_time(submitted)
    # Mirror v6_post_delivery._approval_payload. The untagged payload binds
    # the full commit, while the operation binds the repository and PR.
    marker = re.search(r":([0-9a-f]{40}):approval sha256=", body)
    if not marker:
        raise ValueError("missing canary approval marker")
    head = marker[1]
    text = f"✅ **ReviewSensei approved** commit `{head[:12]}`."
    payload = {"commit_id": head, "event": "APPROVE", "body": text}
    wire = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    digest = hashlib.sha256(wire.encode("utf-8")).hexdigest()
    operation = f"v6:{REPOSITORY_ID}:{pr_number}:{head}:approval"
    if (
        body
        != f"{text}\n\n<!-- reviewsensei:v6:effect op={operation} sha256={digest} -->"
    ):
        raise ValueError("invalid canary approval marker")
    return head


def validate_native_review(pr_number: int, sha, expected, started, completed):
    """Fetch all pages here so a caller cannot supply a truncated slice."""
    reviews = list_pr_reviews(pr_number)
    if not isinstance(reviews, list) or not all(
        isinstance(item, dict) for item in reviews
    ):
        raise ValueError("canary review evidence is incomplete")
    candidates = [
        review
        for review in reviews
        if isinstance(review, dict)
        and isinstance(review.get("user"), dict)
        and review["user"].get("login") == APP
        and review["user"].get("type") == "Bot"
        and review.get("commit_id") == sha
        and review.get("submitted_at")
    ]
    if not candidates:
        raise ValueError("no exact-head App review in canary")
    for candidate in candidates:
        if (
            candidate.get("state") == "APPROVED"
            and approval_marker_head(pr_number, candidate) != sha
        ):
            raise ValueError("canary approval targets another head")
    review = max(candidates, key=lambda item: (item["submitted_at"], item["id"]))
    if review["state"] != expected or not (
        github_time(started)
        <= github_time(review["submitted_at"])
        <= github_time(completed)
    ):
        raise ValueError("canary verdict is wrong, incomplete, or from another run")
    return review["id"], review["submitted_at"]


def validate_caller(run, source, tag, tag_object):
    suffix = f"refs/tags/{tag}"
    lanes = [
        ref
        for ref in run.get("referenced_workflows", [])
        if ref.get("path") in {f"{CALLEE}@{tag}", f"{CALLEE}@{suffix}"}
    ]
    # GitHub can report the signed tag object rather than its peeled commit.
    # Both identities must come from the same verified ref, never the run.
    if (
        len(lanes) != 1
        or lanes[0].get("sha") not in (source, tag_object)
        or lanes[0].get("ref") != suffix
    ):
        raise ValueError("canary run did not call the exact immutable release runtime")
    return lanes[0]["sha"]


def read_run_receipt(run):
    with tempfile.TemporaryDirectory(prefix="reviewsensei-stable-canary-") as temp:
        artifact = f"v6-stable-canary-packages-{run['id']}-{run['run_attempt']}"
        subprocess.run(
            [
                "gh",
                "run",
                "download",
                str(run["id"]),
                "--repo",
                REPOSITORY,
                "--name",
                artifact,
                "--dir",
                temp,
            ],
            capture_output=True,
            check=True,
            timeout=30,
        )
        path = Path(temp) / "publication.json"
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 128 * 1024:
            raise ValueError("missing or malformed canary package receipt")
        return json.loads(path.read_bytes())


def ready_pr_head(pr):
    head = pr["head"]["sha"]
    if (
        not SHA.fullmatch(head)
        or pr.get("base", {}).get("repo", {}).get("id") != REPOSITORY_ID
        or pr.get("head", {}).get("repo", {}).get("id") != REPOSITORY_ID
        or pr.get("base", {}).get("ref") != "main"
        or pr.get("draft") is not False
        or pr.get("state") != "open"
    ):
        raise ValueError("expected a ready same-repository synthetic canary PR")
    return head


def verify_case(pr_number, run_id, expected, receipt, tag, tag_object, multiplier):
    pr_path = f"pulls/{pr_number}"
    head = ready_pr_head(api(pr_path))
    files = api(f"pulls/{pr_number}/files?per_page=2")
    if len(files) != 1 or files[0].get("filename") != "duration.py":
        raise ValueError("canary case must change only its synthetic duration fixture")
    additions = [
        line[1:]
        for line in files[0].get("patch", "").splitlines()
        if line.startswith("+") and line[1:].strip()
    ]
    if (
        additions
        != [
            "def hours_to_seconds(hours: int) -> int:",
            '    """Convert whole hours to seconds."""',
            f"    return hours * {multiplier}",
        ]
        or files[0].get("deletions") != 0
    ):
        raise ValueError("canary PR contents do not match the declared case")

    run = api(f"actions/runs/{run_id}")
    if (
        run.get("id") != run_id
        or run.get("repository", {}).get("id") != REPOSITORY_ID
        or run.get("head_repository", {}).get("id") != REPOSITORY_ID
        or run.get("event") != "pull_request"
        or run.get("path", "").split("@", 1)[0] != WORKFLOW
        or run.get("status") != "completed"
        or run.get("conclusion")
        not in ({"success"} if expected == "APPROVED" else {"success", "failure"})
        or not any(
            item.get("number") == pr_number and item.get("head", {}).get("sha") == head
            for item in run.get("pull_requests", [])
        )
    ):
        raise ValueError("canary run is not a completed run of the current PR head")
    workflow_sha = validate_caller(run, receipt["source"], tag, tag_object)
    if read_run_receipt(run) != receipt:
        raise ValueError("canary package provenance differs from qualified publication")
    original_review = validate_native_review(
        pr_number,
        head,
        expected,
        run["run_started_at"],
        run["updated_at"],
    )
    current = api(f"actions/runs/{run_id}")
    if any(
        current.get(key) != run.get(key)
        for key in (
            "run_attempt",
            "run_started_at",
            "updated_at",
            "status",
            "conclusion",
            "repository",
            "head_repository",
            "event",
            "path",
            "pull_requests",
            "referenced_workflows",
        )
    ):
        raise ValueError("canary run changed while qualifying")
    if ready_pr_head(api(pr_path)) != head:
        raise ValueError("canary PR head changed while qualifying")
    # PR readiness and a native App review can change independently of the
    # completed Actions run, even when the PR commit remains the same.
    current_review = validate_native_review(
        pr_number,
        head,
        expected,
        run["run_started_at"],
        run["updated_at"],
    )
    if current_review != original_review:
        raise ValueError("canary App review changed while qualifying")
    return {
        "pr": pr_number,
        "head": head,
        "state": expected,
        "review_id": current_review[0],
        "run": run_id,
        "attempt": run["run_attempt"],
        "workflow_sha": workflow_sha,
    }


def qualify(receipt, clean_pr, clean_run, required_pr, required_run, *, promoted=False):
    if (
        receipt.get("exact_python_pair") is not True
        or clean_pr == required_pr
        or clean_run == required_run
    ):
        raise ValueError(
            "requires an exact Python pair and two independent canary cases"
        )
    publication.assert_current(receipt)
    source = receipt["source"]
    if promoted:
        tag = STABLE_TAG
        tag_object, target = signed_identity(release_docs.api, tag)
        if target != source:
            raise ValueError("stable tag does not point to the qualified release")
    else:
        core = receipt["projects"]["review-sensei"]
        tag, tag_object = core["tag"], core["tag_object"]
    cases = [
        verify_case(clean_pr, clean_run, "APPROVED", receipt, tag, tag_object, 3600),
        verify_case(
            required_pr, required_run, "CHANGES_REQUESTED", receipt, tag, tag_object, 60
        ),
    ]
    publication.assert_current(receipt)
    if promoted and signed_identity(release_docs.api, tag) != (tag_object, source):
        raise ValueError("stable tag changed while qualifying")
    return {
        "status": "PASS",
        "source": source,
        "tag": tag,
        "tag_object": tag_object,
        "cases": cases,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publication", type=Path, required=True)
    parser.add_argument("--clean-pr", type=int, required=True)
    parser.add_argument("--clean-run", type=int, required=True)
    parser.add_argument("--required-pr", type=int, required=True)
    parser.add_argument("--required-run", type=int, required=True)
    parser.add_argument("--promoted", action="store_true")
    args = parser.parse_args()
    if min(args.clean_pr, args.clean_run, args.required_pr, args.required_run) <= 0:
        parser.error("canary PR and run IDs must be positive")
    try:
        if args.publication.stat().st_size > 128 * 1024:
            raise ValueError("publication receipt exceeds the evidence bound")
        receipt = json.loads(args.publication.read_bytes())
        result = qualify(
            receipt,
            args.clean_pr,
            args.clean_run,
            args.required_pr,
            args.required_run,
            promoted=args.promoted,
        )
    except ValueError as error:
        parser.exit(1, f"Stable canary held: {error}\n")
    except (KeyError, TypeError, OSError, subprocess.SubprocessError):
        parser.exit(1, "Stable canary held: invalid or unavailable GitHub evidence\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
