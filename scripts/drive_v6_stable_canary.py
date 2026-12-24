#!/usr/bin/env python3
"""Drive the isolated public canary repository for v6-stable Release Marshal runs."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple

import qualify_v6_stable_canary as canary
import release_docs as docs
from major_tag_gate import sha
from published_cli_release_gate import signed_identity

CANARY_ORIGIN = f"https://github.com/{canary.REPOSITORY}.git"
CALLER_PATH = canary.WORKFLOW
DURATION_PATH = "duration.py"
BOT_NAME = "ReviewSensei Stable Canary"
BOT_EMAIL = "reviewsensei-stable-canary[bot]@users.noreply.github.com"
TAG_RE = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
CALLER_USES_RE = re.compile(
    r"^([ \t]*uses:[ \t]+malsabbagh/review-sensei/\.github/workflows/review-sensei-v6\.yml@)"
    r"(?:v6-stable|v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
    r"([ \t]*)$",
    re.MULTILINE,
)
CLOCK_SKEW = timedelta(seconds=5)


class CanaryDriveError(ValueError):
    """Fixed public failure label only; never emit tokens or raw remote data."""


def _validate_target_ref(target_ref: str, *, mode: str) -> str:
    if mode == "post-promotion":
        if target_ref != canary.STABLE_TAG:
            raise CanaryDriveError("post-promotion target must be v6-stable")
        return target_ref
    if mode != "pre-promotion" or not TAG_RE.fullmatch(target_ref):
        raise CanaryDriveError("pre-promotion target must be a canonical vX.Y.Z tag")
    docs.version_tuple(target_ref)
    return target_ref


def _parse_pr_number(raw: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]{0,18}", raw):
        raise CanaryDriveError("positive canary PR number required")
    return int(raw)


def _git_env(token: str) -> dict[str, str]:
    # Strip unrelated credentials so only the canary App token is passed to git/gh.
    clean = {
        key: value
        for key, value in os.environ.items()
        if key in {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"}
    }
    clean.update(
        GH_TOKEN=token,
        GH_HOST="github.com",
        GIT_TERMINAL_PROMPT="0",
    )
    return clean


def _git_run(
    cwd: Path,
    *args: str,
    env: dict[str, str] | None = None,
    capture: bool = True,
    timeout: float = 60,
) -> str:
    result = subprocess.run(
        ["git", "-C", str(cwd), "-c", "core.hooksPath=/dev/null", *args],
        env=env,
        capture_output=capture,
        text=True,
        check=True,
        timeout=timeout,
    )
    return (result.stdout or "").strip() if capture else ""


def _parse_http_response(raw: str) -> tuple[int, dict[str, str], object]:
    """Parse `gh api --include` output into (status, lower-case headers, json body)."""
    separator = "\r\n\r\n" if "\r\n\r\n" in raw else "\n\n"
    if separator not in raw:
        raise CanaryDriveError("malformed GitHub API response")
    header_block, body_text = raw.split(separator, 1)
    lines = header_block.splitlines()
    if not lines:
        raise CanaryDriveError("missing GitHub API status line")
    match = re.match(r"^HTTP/\S+ (\d{3})\b", lines[0])
    if not match:
        raise CanaryDriveError("invalid GitHub API status line")
    status = int(match.group(1))
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    body: object = None
    stripped = body_text.strip()
    if stripped:
        parsed = json.loads(stripped)
        if not isinstance(parsed, (dict, list)):
            raise CanaryDriveError("unexpected GitHub API JSON payload")
        body = parsed
    return status, headers, body


def _verify_canary_pat(token: str) -> None:
    """Verify fine-grained PAT format, canary write access, and zero private-repo visibility.

    On GitHub, public owner repositories appear in `GET /user/repos` and expose owner
    permissions even for a fine-grained PAT restricted to the canary repo. Checking the
    `github_pat_` prefix, absent `X-OAuth-Scopes`, canary push permission, and empty
    `visibility=private` listing catches classic PATs, placeholders, and private-repo
    access. Explicit grants to a second *public* repository cannot be detected through
    the GitHub API and remain an operator responsibility.
    """
    if not token.startswith("github_pat_"):
        raise CanaryDriveError("classic PATs are not permitted; use a fine-grained PAT")

    canary_resp = subprocess.run(
        [
            "gh",
            "api",
            "--include",
            f"repos/{canary.REPOSITORY}",
            "--hostname",
            "github.com",
        ],
        env=_git_env(token),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if len(canary_resp.stdout) > 128 * 1024:
        raise CanaryDriveError("canary repository response too large")
    status, headers, body = _parse_http_response(canary_resp.stdout)
    if status != 200:
        raise CanaryDriveError("canary PAT cannot access the canary repository")
    if headers.get("x-oauth-scopes", "").strip():
        raise CanaryDriveError("classic PATs are not permitted; use a fine-grained PAT")
    if not isinstance(body, dict):
        raise CanaryDriveError("unexpected canary repository response")
    permissions = body.get("permissions")
    if (
        body.get("id") != canary.REPOSITORY_ID
        or body.get("full_name") != canary.REPOSITORY
        or not isinstance(permissions, dict)
        or permissions.get("push") is not True
    ):
        raise CanaryDriveError("canary PAT lacks write access to the canary repository")

    private_resp = subprocess.run(
        [
            "gh",
            "api",
            "--include",
            "user/repos?visibility=private&per_page=2",
            "--hostname",
            "github.com",
        ],
        env=_git_env(token),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if len(private_resp.stdout) > 128 * 1024:
        raise CanaryDriveError("canary PAT private repository listing too large")
    priv_status, priv_headers, priv_body = _parse_http_response(private_resp.stdout)
    if priv_status != 200:
        raise CanaryDriveError("could not verify canary PAT private-repo isolation")
    if priv_headers.get("x-oauth-scopes", "").strip():
        raise CanaryDriveError("classic PATs are not permitted; use a fine-grained PAT")
    if priv_headers.get("link", "").strip() or priv_body != []:
        raise CanaryDriveError(
            "canary PAT must not have access to private repositories"
        )


def verify_canary_only_token(token: str, *, auth_mode: str = "pat") -> None:
    """Confirm the token can access only the synthetic canary repository."""
    if not token:
        raise CanaryDriveError("missing canary driver token")
    if auth_mode == "pat":
        _verify_canary_pat(token)
        return
    if auth_mode != "app":
        raise CanaryDriveError("unsupported canary auth mode")
    result = subprocess.run(
        [
            "gh",
            "api",
            "installation/repositories?per_page=2",
            "--hostname",
            "github.com",
        ],
        env=_git_env(token),
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    if len(result.stdout) > 128 * 1024:
        raise CanaryDriveError("canary installation repository response too large")
    payload = json.loads(result.stdout)
    repositories = payload.get("repositories")
    if (
        payload.get("total_count") != 1
        or not isinstance(repositories, list)
        or len(repositories) != 1
        or repositories[0].get("full_name") != canary.REPOSITORY
        or repositories[0].get("id") != canary.REPOSITORY_ID
    ):
        raise CanaryDriveError("canary token must be scoped only to the canary repo")


def rewrite_caller_ref(content: str, target_ref: str, *, mode: str) -> str:
    """Rewrite exactly one reusable workflow ref in the canary caller file."""
    _validate_target_ref(target_ref, mode=mode)
    matches = list(CALLER_USES_RE.finditer(content))
    if len(matches) != 1:
        raise CanaryDriveError("expected exactly one reusable workflow ref in caller")
    return CALLER_USES_RE.sub(rf"\g<1>{target_ref}\g<2>", content, count=1)


def fixture_duration_source(main_duration: str, multiplier: int) -> str:
    """Append the deterministic synthetic hours_to_seconds fixture."""
    if multiplier not in (3600, 60):
        raise CanaryDriveError("unexpected canary fixture multiplier")
    if "def hours_to_seconds" in main_duration:
        raise CanaryDriveError("canary main duration.py already defines fixture")
    return (
        main_duration.rstrip("\n")
        + "\n\n\n"
        + "def hours_to_seconds(hours: int) -> int:\n"
        + '    """Convert whole hours to seconds."""\n'
        + f"    return hours * {multiplier}\n"
    )


def validate_canary_pr(pr_number: int, multiplier: int) -> tuple[str, str]:
    """Validate an open synthetic canary PR and return (head_ref, head_sha)."""
    pr = canary.api(f"pulls/{pr_number}")
    head_sha = canary.ready_pr_head(pr)
    head_ref = pr.get("head", {}).get("ref")
    if not isinstance(head_ref, str) or not head_ref or head_ref == "main":
        raise CanaryDriveError("canary PR must use a dedicated non-main branch")
    files = canary.api(f"pulls/{pr_number}/files?per_page=2")
    if len(files) != 1 or files[0].get("filename") != DURATION_PATH:
        raise CanaryDriveError("canary PR must change only duration.py")
    additions = [
        line[1:]
        for line in files[0].get("patch", "").splitlines()
        if line.startswith("+") and line[1:].strip()
    ]
    expected = [
        "def hours_to_seconds(hours: int) -> int:",
        '    """Convert whole hours to seconds."""',
        f"    return hours * {multiplier}",
    ]
    if additions != expected or files[0].get("deletions") != 0:
        raise CanaryDriveError("canary PR patch does not match expected fixture")
    return head_ref, head_sha


class Approval(NamedTuple):
    rest_head: str
    approved_head: str
    submitted_at: str
    dismissed: bool = False


def _app_approvals(
    pr_number: int, *, prior: dict[int, Approval] | None = None
) -> dict[int, Approval]:
    """Include dismissed rows only for IDs in the original active snapshot."""
    approvals: dict[int, Approval] = {}
    seen: set[int] = set()
    for review in canary.list_pr_reviews(pr_number):
        if not isinstance(review, dict):
            raise CanaryDriveError("unexpected canary review payload")
        review_id = review.get("id")
        if type(review_id) is int:
            if review_id in seen:
                raise CanaryDriveError("invalid canary review ID")
            seen.add(review_id)
        known = prior is not None and type(review_id) is int and review_id in prior
        if known and review.get("state") not in ("APPROVED", "DISMISSED"):
            raise CanaryDriveError("canary approval identity changed")
        if not known and review.get("state") != "APPROVED":
            continue
        user = review.get("user")
        if not isinstance(user, dict) or user.get("login") != canary.APP:
            if known or (
                isinstance(user, dict) and user.get("id") == canary.APP_USER_ID
            ):
                raise CanaryDriveError("unexpected canary App identity")
            continue
        if user.get("type") != "Bot":
            raise CanaryDriveError("unexpected canary App identity")
        if type(review_id) is not int or review_id < 1:
            raise CanaryDriveError("invalid canary review ID")
        commit = review.get("commit_id")
        if not isinstance(commit, str) or not canary.SHA.fullmatch(commit):
            raise CanaryDriveError("invalid canary approval commit")
        try:
            approved = canary.approval_marker_head(pr_number, review)
        except ValueError:
            raise CanaryDriveError("invalid canary approval evidence") from None
        approvals[review_id] = Approval(
            commit, approved, review["submitted_at"], review["state"] == "DISMISSED"
        )
    return approvals


def _dismiss_prior_app_approvals(
    pr_number: int,
    token: str,
    *,
    reason: str,
    prior: dict[int, Approval],
    new_head: str,
) -> list[int]:
    """Dismiss only pre-push App approvals that survived the leased push."""
    clean_reason = "".join(ch for ch in reason if ch >= " " and ch != "\x7f").strip()
    if not clean_reason or len(clean_reason.encode("utf-8")) > 1024:
        raise CanaryDriveError("invalid canary review dismissal reason")
    # Track external dismissals too, but return only our own confirmed writes.
    retired: set[int] = set()
    dismissed: list[int] = []
    while True:
        # Revalidate every page before each PUT and after the last one.
        approvals = _app_approvals(pr_number, prior=prior)
        if not retired.issubset(approvals):
            raise CanaryDriveError("missing canary review after dismissal")
        stale = []
        for review_id, current in approvals.items():
            old = prior.get(review_id)
            if review_id in retired and not current.dismissed:
                raise CanaryDriveError("unexpected canary approval after dismissal")
            if old is None:
                if current.rest_head != new_head or current.approved_head != new_head:
                    if dismissed:
                        raise CanaryDriveError(
                            "unexpected canary approval after dismissal"
                        )
                    raise CanaryDriveError(
                        "unexpected prior canary approval after push"
                    )
                continue
            # GitHub can carry a review to the new REST head without changing
            # the actual approval. Only that specific transition is allowed.
            if (
                old.rest_head == new_head
                or old.approved_head == new_head
                or current.rest_head not in (old.rest_head, new_head)
                or current.approved_head != old.approved_head
                or current.submitted_at != old.submitted_at
            ):
                raise CanaryDriveError("canary approval identity changed")
            if current.dismissed:
                retired.add(review_id)
            else:
                stale.append(review_id)
        if not stale:
            return dismissed
        review_id = stale[0]
        resp = subprocess.run(
            [
                "gh",
                "api",
                "--include",
                "--method",
                "PUT",
                f"repos/{canary.REPOSITORY}/pulls/{pr_number}/reviews/{review_id}/dismissals",
                "--hostname",
                "github.com",
                "-f",
                f"message={clean_reason}",
            ],
            env=_git_env(token),
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if len(resp.stdout) > 128 * 1024:
            raise CanaryDriveError("canary review dismissal response too large")
        if resp.returncode != 0:
            raise CanaryDriveError("failed to dismiss prior canary approval")
        status, _, body = _parse_http_response(resp.stdout)
        if (
            status != 200
            or not isinstance(body, dict)
            or type(body.get("id")) is not int
            or body.get("id") != review_id
            or body.get("state") != "DISMISSED"
        ):
            raise CanaryDriveError("failed to dismiss prior canary approval")
        dismissed.append(review_id)
        retired.add(review_id)


def _push_branch_with_lease(
    repo: Path, branch: str, old_sha: str, env: dict[str, str]
) -> None:
    _git_run(
        repo,
        "-c",
        "credential.helper=",
        "-c",
        "credential.helper=!gh auth git-credential",
        "push",
        f"--force-with-lease=refs/heads/{branch}:{sha(old_sha)}",
        "origin",
        f"HEAD:refs/heads/{branch}",
        env=env,
    )


def _wait_for_pushed_head(
    repo: Path,
    pr_number: int,
    branch: str,
    old_head: str,
    new_head: str,
    env: dict[str, str],
) -> None:
    """Only PR metadata can lag. Never retry a push or accept a moved ref."""
    ref = f"refs/heads/{branch}"
    deadline = time.monotonic() + 30
    timeout_message = "timed out waiting for the pushed canary PR head"

    def remaining() -> float:
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise CanaryDriveError(timeout_message)
        return seconds

    def verify_remote() -> None:
        advertised = _git_run(
            repo,
            "ls-remote",
            "--exit-code",
            "--refs",
            CANARY_ORIGIN,
            ref,
            env=env,
            timeout=remaining(),
        )
        if advertised != f"{new_head}\t{ref}":
            raise CanaryDriveError("canary remote branch changed after push")

    def read_head() -> str:
        pr = canary.api(f"pulls/{pr_number}", timeout=remaining())
        try:
            current = canary.ready_pr_head(pr)
            observed_branch = pr["head"]["ref"]
        except (ValueError, LookupError, TypeError, AttributeError):
            raise CanaryDriveError("invalid canary PR after push") from None
        if (
            type(pr.get("number")) is not int
            or pr["number"] != pr_number
            or observed_branch != branch
        ):
            raise CanaryDriveError("canary PR identity changed after push")
        return current

    while True:
        try:
            verify_remote()
            current = read_head()
            if current not in (old_head, new_head):
                raise CanaryDriveError("canary PR head changed after push")
            # A racing update can invalidate even a matching PR response.
            verify_remote()
        except subprocess.TimeoutExpired:
            raise CanaryDriveError(timeout_message) from None
        budget = remaining()
        if current == new_head:
            return
        time.sleep(min(1.0, budget))


def refresh_canary_repo(
    *,
    token: str,
    target_ref: str,
    source_sha: str,
    mode: str,
    clean_pr: int,
    required_pr: int,
) -> dict[str, str]:
    """Update canary main caller ref and refresh both synthetic fixture PR branches."""
    _validate_target_ref(target_ref, mode=mode)
    source = sha(source_sha)
    if (
        type(clean_pr) is not int
        or clean_pr < 1
        or type(required_pr) is not int
        or required_pr < 1
    ):
        raise CanaryDriveError("positive canary PR number required")
    if clean_pr == required_pr:
        raise CanaryDriveError("clean and required-fix PRs must be distinct")

    clean_ref, clean_old = validate_canary_pr(clean_pr, 3600)
    required_ref, required_old = validate_canary_pr(required_pr, 60)
    if clean_ref == required_ref:
        raise CanaryDriveError("canary PR branches must be distinct")

    env = _git_env(token)
    with tempfile.TemporaryDirectory(prefix="stable-canary-driver-") as temp:
        repo = Path(temp) / "canary"
        subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "credential.helper=",
                "-c",
                "credential.helper=!gh auth git-credential",
                "clone",
                "--no-tags",
                "--branch",
                "main",
                CANARY_ORIGIN,
                str(repo),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        _git_run(repo, "config", "user.name", BOT_NAME, env=env)
        _git_run(repo, "config", "user.email", BOT_EMAIL, env=env)

        old_main = sha(_git_run(repo, "rev-parse", "HEAD", env=env))
        caller_file = repo / CALLER_PATH
        caller_text = caller_file.read_text(encoding="utf-8")
        updated_caller = rewrite_caller_ref(caller_text, target_ref, mode=mode)
        if updated_caller != caller_text:
            caller_file.write_text(updated_caller, encoding="utf-8")
            _git_run(repo, "add", CALLER_PATH, env=env)
            _git_run(
                repo,
                "commit",
                "-m",
                f"chore(canary): switch caller to {target_ref} ({source[:12]})",
                env=env,
            )
            _push_branch_with_lease(repo, "main", old_main, env)
        main_sha = sha(_git_run(repo, "rev-parse", "HEAD", env=env))

        duration_file = repo / DURATION_PATH
        main_duration = duration_file.read_text(encoding="utf-8")
        pushed_at = datetime.now(timezone.utc)
        new_heads: dict[str, str] = {}
        for pr_number, head_ref, old_head, label, multiplier in (
            (clean_pr, clean_ref, clean_old, "clean", 3600),
            (required_pr, required_ref, required_old, "required-fix", 60),
        ):
            _git_run(repo, "checkout", "-B", head_ref, main_sha, env=env)
            duration_file.write_text(
                fixture_duration_source(main_duration, multiplier),
                encoding="utf-8",
            )
            _git_run(repo, "add", DURATION_PATH, env=env)
            _git_run(
                repo,
                "commit",
                "-m",
                f"chore(canary): refresh {label} fixture for {target_ref} ({source[:12]})",
                env=env,
            )
            new_head = sha(_git_run(repo, "rev-parse", "HEAD", env=env))
            if new_head == old_head:
                raise CanaryDriveError("canary refresh did not change the head")
            prior = _app_approvals(pr_number) if label == "clean" else {}
            latest_pr = canary.api(f"pulls/{pr_number}")
            if (
                canary.ready_pr_head(latest_pr) != old_head
                or latest_pr["head"]["ref"] != head_ref
            ):
                raise CanaryDriveError("canary PR branch was concurrently modified")
            _push_branch_with_lease(repo, head_ref, old_head, env)
            _wait_for_pushed_head(repo, pr_number, head_ref, old_head, new_head, env)
            if label == "clean":
                # A rejected lease leaves the old approval intact. A fast new
                # review cannot be selected by the pre-push ID snapshot.
                _dismiss_prior_app_approvals(
                    pr_number,
                    token,
                    prior=prior,
                    new_head=new_head,
                    reason=(
                        f"Retire prior canary approval after {mode} refresh "
                        f"for {target_ref} ({source[:12]})"
                    ),
                )
            new_heads[label] = new_head

    return {
        "main_sha": main_sha,
        "clean_head": new_heads["clean"],
        "required_head": new_heads["required-fix"],
        "pushed_at": pushed_at.isoformat(),
    }


def _latest_completed_run(head_sha: str, cutoff: datetime) -> int | None:
    created_filter = cutoff.strftime("%Y-%m-%d")
    inventory = canary.api(
        f"actions/workflows/review-sensei-review.yml/runs?event=pull_request&head_sha={sha(head_sha)}&created=>={created_filter}&per_page=100"
    )
    rows = inventory.get("workflow_runs")
    if (
        not isinstance(rows, list)
        or inventory.get("total_count") != len(rows)
        or len(rows) >= 100
    ):
        raise CanaryDriveError("incomplete canary workflow run inventory")
    eligible = [
        row
        for row in rows
        if isinstance(row, dict)
        and row.get("head_sha") == head_sha
        and row.get("event") == "pull_request"
        and row.get("path", "").split("@", 1)[0] == CALLER_PATH
        and canary.github_time(row["created_at"]) >= cutoff
    ]
    if not eligible:
        return None
    latest = max(eligible, key=lambda row: row["id"])
    if latest.get("status") != "completed":
        return None
    run_id = latest.get("id")
    if type(run_id) is not int or run_id < 1:
        raise CanaryDriveError("invalid canary workflow run ID")
    return run_id


def wait_for_pre_promotion_runs(
    heads: tuple[str, str],
    pushed_at: str,
    *,
    polls: int = 60,
    interval: int = 20,
) -> tuple[int, int]:
    """Wait until both freshly pushed canary PR heads have completed PR runs."""
    cutoff = canary.github_time(pushed_at) - CLOCK_SKEW
    for attempt in range(polls):
        clean_run = _latest_completed_run(heads[0], cutoff)
        required_run = _latest_completed_run(heads[1], cutoff)
        if clean_run is not None and required_run is not None:
            if clean_run == required_run:
                raise CanaryDriveError("distinct canary run IDs required")
            return clean_run, required_run
        if attempt + 1 < polls:
            time.sleep(interval)
    raise CanaryDriveError("timed out waiting for pre-promotion canary runs")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("pre-promotion", "post-promotion"))
    args = parser.parse_args()
    try:
        env = os.environ
        token = env.pop("STABLE_CANARY_TOKEN", "")
        auth_mode = env.get("STABLE_CANARY_AUTH_MODE", "pat").strip() or "pat"
        verify_canary_only_token(token, auth_mode=auth_mode)

        source = sha(env["RELEASE_SOURCE"])
        clean_pr = _parse_pr_number(env["CLEAN_PR"])
        required_pr = _parse_pr_number(env["REQUIRED_PR"])

        if args.operation == "pre-promotion":
            target_ref = _validate_target_ref(env["RELEASE_TAG"], mode="pre-promotion")
            refreshed = refresh_canary_repo(
                token=token,
                target_ref=target_ref,
                source_sha=source,
                mode="pre-promotion",
                clean_pr=clean_pr,
                required_pr=required_pr,
            )
            clean_run, required_run = wait_for_pre_promotion_runs(
                (refreshed["clean_head"], refreshed["required_head"]),
                refreshed["pushed_at"],
            )
            outputs = {
                "clean_run": str(clean_run),
                "required_run": str(required_run),
                "main_sha": refreshed["main_sha"],
                "clean_head": refreshed["clean_head"],
                "required_head": refreshed["required_head"],
            }
        else:
            stable_object = sha(env["STABLE_OBJECT"])
            canary.github_time(env["CONFIRMED"])
            if signed_identity(docs.api, canary.STABLE_TAG) != (stable_object, source):
                raise CanaryDriveError("promoted stable tag readback mismatch")
            refreshed = refresh_canary_repo(
                token=token,
                target_ref=canary.STABLE_TAG,
                source_sha=source,
                mode="post-promotion",
                clean_pr=clean_pr,
                required_pr=required_pr,
            )
            outputs = {
                "main_sha": refreshed["main_sha"],
                "clean_head": refreshed["clean_head"],
                "required_head": refreshed["required_head"],
            }

        output_path = env.get("GITHUB_OUTPUT")
        if output_path:
            with Path(output_path).open("a", encoding="utf-8") as handle:
                for key, value in outputs.items():
                    print(f"{key}={value}", file=handle)
        print(json.dumps({"operation": args.operation, "source": source, **outputs}))
        return 0
    except (
        ValueError,
        OSError,
        LookupError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
    ) as error:
        reason = (
            str(error) if isinstance(error, CanaryDriveError) else type(error).__name__
        )
        print(
            f"Canary {args.operation} held: {reason}; raw diagnostics withheld",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
