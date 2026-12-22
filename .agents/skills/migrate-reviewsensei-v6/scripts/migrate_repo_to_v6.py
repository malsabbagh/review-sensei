#!/usr/bin/env python3
"""Scan and migrate third-party GitHub repositories from ReviewSensei v5 to v6."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

WORKFLOW_PATH = ".github/workflows/review-sensei-review.yml"
CONFIG_PATH = ".reviewsensei.yml"
UNINSTALL_PATH = ".github/workflows/review-sensei-uninstall.yml"
SOURCE_V6_REUSABLE_REF = (
    "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@v6"
)
STABLE_TAG = "v6-stable"
V6_REUSABLE_REF = SOURCE_V6_REUSABLE_REF + "-stable"
SELF_REPOSITORY = "malsabbagh/review-sensei"
DEFAULT_BRANCH = "chore/migrate-reviewsensei-v6"
MAX_WORKFLOW_BYTES = 262_144
PAGE_SIZE = 100
PREVIEW_SCHEMA_VERSION = "1.0"
RESOURCE_CALLER = (
    Path(__file__).resolve().parent.parent / "resources" / "review-sensei-review-v6.yml"
)

CONTRACT = json.loads(RESOURCE_CALLER.with_name("v6-setup-contract.json").read_bytes())
_MANAGED_CALLERS = frozenset(CONTRACT["managed_predecessors"].values())
_MANUAL_RUNNER_CALLERS = frozenset(CONTRACT["manual_runner_predecessors"].values())
_RUNNER_MIGRATION_NOTE = (
    "the former trigger runner did not select every hosted job; review which "
    "runner is trusted for v6 and set with.hosted_runner in an operator-reviewed caller"
)


_RECEIPT_HEADER = re.compile(
    r"\A# ReviewSensei v6 installation ID: [1-9][0-9]*\n"
    r"# ReviewSensei v6 repository ID: [1-9][0-9]*\n"
    r"# ReviewSensei v6 enrollment receipt: [A-Za-z0-9_-]{43}\n"
)
_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
_HOSTED_RUNNER_RE = re.compile(r"^\s*hosted_runner\s*:")
_INLINE_COMMENT_RE = re.compile(r"\s+#.*$")
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _digest(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


class ApiLookupError(RuntimeError):
    """Raised when a GitHub API lookup fails for reasons other than HTTP 404."""


class DiscoveryIncompleteError(RuntimeError):
    """Raised when paginated repository discovery fails or is ambiguous."""


@dataclass(frozen=True)
class RepoTarget:
    """Target repository slug, stable identity, and default branch."""

    slug: str
    default_branch: str
    repo_id: int | None = None


@dataclass(frozen=True)
class DiscoverySummary:
    """Complete paginated owner discovery result with exclusion counts."""

    owner: str
    targets: list[RepoTarget]
    pages_fetched: int
    total_visible: int
    duplicates_removed: int
    excluded_archived: int
    excluded_forks: int
    excluded_self: int
    excluded_missing_branch: int
    visibility_note: str = (
        "Discovery includes only repositories visible to the authenticated gh token."
    )


@dataclass(frozen=True)
class RepoInspection:
    """Result of inspecting or migrating a single repository."""

    repo: str
    default_branch: str
    status: str
    current_uses: list[str]
    has_config: bool
    has_uninstall: bool
    custom_overrides: list[str]
    pr_url: str | None = None
    note: str | None = None
    repo_id: int | None = None
    caller_sha256: str | None = None
    target_caller_sha256: str | None = None


def _run(
    args: list[str], *, cwd: Path | None = None, check: bool = True
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=str(cwd) if cwd is not None else None,
        check=check,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
    )


def _is_not_found_error(proc: subprocess.CompletedProcess[str]) -> bool:
    combined = f"{proc.stderr}\n{proc.stdout}"
    return "404" in combined and "Not Found" in combined


def _gh_api_content(slug: str, rel_path: str, ref: str) -> str | None:
    proc = _run(
        [
            "gh",
            "api",
            f"repos/{slug}/contents/{rel_path}?ref={ref}",
            "--jq",
            ".content",
        ],
        check=False,
    )
    if proc.returncode != 0:
        if _is_not_found_error(proc):
            return None
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise ApiLookupError(f"failed to inspect {rel_path}: {detail}")
    raw_b64 = proc.stdout.strip()
    if not raw_b64:
        return ""
    try:
        raw_bytes = base64.b64decode(raw_b64, validate=False)
        if len(raw_bytes) > MAX_WORKFLOW_BYTES:
            raise ApiLookupError(
                f"{rel_path} exceeds {MAX_WORKFLOW_BYTES} bytes ({len(raw_bytes)})"
            )
        return raw_bytes.decode("utf-8", errors="strict")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApiLookupError(f"failed to decode {rel_path}: {exc}") from exc


def _stable_caller(source_caller: str) -> str:
    return source_caller.replace(
        SOURCE_V6_REUSABLE_REF + "\n", V6_REUSABLE_REF + "\n", 1
    )


def _is_exact_v6_caller(caller: str) -> bool:
    source = _RECEIPT_HEADER.sub("", caller, count=1)
    if _digest(source) == CONTRACT["caller_sha256"]:
        return True
    return (
        caller == source
        and V6_REUSABLE_REF + "\n" in source
        and _digest(
            source.replace(V6_REUSABLE_REF + "\n", SOURCE_V6_REUSABLE_REF + "\n", 1)
        )
        == CONTRACT["caller_sha256"]
    )


def _require_v6_contract(caller: str) -> None:
    if V6_REUSABLE_REF + "\n" not in caller or not _is_exact_v6_caller(caller):
        raise ApiLookupError("v6_setup_caller_contract_mismatch")

    def read(path: str) -> dict[str, Any]:
        result = json.loads(
            _run(["gh", "api", f"repos/{SELF_REPOSITORY}/{path}"]).stdout
        )
        if not isinstance(result, dict):
            raise ApiLookupError("v6_setup_runner_identity_unverified")
        return result

    ref = read(f"git/ref/tags/{STABLE_TAG}")
    obj = ref.get("object")
    if (
        ref.get("ref") != f"refs/tags/{STABLE_TAG}"
        or not isinstance(obj, dict)
        or obj.get("type") != "tag"
        or not isinstance(obj.get("sha"), str)
        or not re.fullmatch(r"[a-f0-9]{40}", obj["sha"])
    ):
        raise ApiLookupError("v6_setup_runner_identity_unverified")
    tag = read("git/tags/" + obj["sha"])
    target = tag.get("object")
    verification = tag.get("verification")
    if (
        tag.get("tag") != STABLE_TAG
        or tag.get("sha") != obj["sha"]
        or not isinstance(verification, dict)
        or verification.get("verified") is not True
        or not isinstance(target, dict)
        or target.get("type") != "commit"
        or not isinstance(target.get("sha"), str)
        or not re.fullmatch(r"[a-f0-9]{40}", target["sha"])
        or target["sha"] == obj["sha"]
    ):
        raise ApiLookupError("v6_setup_runner_identity_unverified")
    workflow = _gh_api_content(
        SELF_REPOSITORY, CONTRACT["workflow_path"], target["sha"]
    )
    if workflow is None or _digest(workflow) != CONTRACT["workflow_sha256"]:
        raise ApiLookupError("v6_setup_runner_contract_mismatch")


def _gh_branch_exists(slug: str, branch: str) -> bool:
    proc = _run(
        ["gh", "api", f"repos/{slug}/git/ref/heads/{branch}"],
        check=False,
    )
    if proc.returncode == 0:
        return True
    if _is_not_found_error(proc):
        return False
    detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
    raise ApiLookupError(f"failed to check branch {branch}: {detail}")


def _open_pr_url(slug: str, branch: str) -> str | None:
    proc = _run(
        [
            "gh",
            "pr",
            "list",
            "--repo",
            slug,
            "--head",
            branch,
            "--state",
            "open",
            "--json",
            "url",
            "--jq",
            ".[0].url // empty",
        ],
        check=False,
    )
    if proc.returncode != 0:
        return None
    url = proc.stdout.strip()
    return url or None


def _positive_int_id(raw_id: Any) -> int | None:
    if isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id > 0:
        return raw_id
    return None


def _parse_repo_row(row: Any) -> tuple[str, int | None, str, bool, bool]:
    if not isinstance(row, dict):
        raise DiscoveryIncompleteError("repository listing entry is not a JSON object")
    slug = str(row.get("full_name") or row.get("nameWithOwner") or "").strip()
    repo_id = _positive_int_id(row.get("id"))
    if "default_branch" in row:
        branch = str(row.get("default_branch") or "").strip()
    else:
        branch = str(((row.get("defaultBranchRef") or {}).get("name")) or "").strip()
    archived = bool(row.get("archived", row.get("isArchived", False)))
    fork = bool(row.get("fork", row.get("isFork", False)))
    return slug, repo_id, branch, archived, fork


def _discover_owner_repos_paginated(
    owner: str, *, include_self: bool
) -> DiscoverySummary:
    if not _OWNER_RE.fullmatch(owner):
        raise DiscoveryIncompleteError(f"invalid owner selector: {owner!r}")

    endpoint_kind = "orgs"
    raw_rows: list[dict[str, Any]] = []
    pages_fetched = 0
    page = 1
    while True:
        path = (
            f"{endpoint_kind}/{owner}/repos?per_page={PAGE_SIZE}&page={page}&type=all"
        )
        proc = _run(["gh", "api", path], check=False)
        if proc.returncode != 0:
            if page == 1 and endpoint_kind == "orgs" and _is_not_found_error(proc):
                endpoint_kind = "users"
                continue
            detail = (
                proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
            )
            raise DiscoveryIncompleteError(
                f"incomplete discovery for {owner!r} on page {page}: {detail}"
            )
        try:
            page_rows = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise DiscoveryIncompleteError(
                f"incomplete discovery for {owner!r} on page {page}: invalid JSON"
            ) from exc
        if not isinstance(page_rows, list):
            raise DiscoveryIncompleteError(
                f"incomplete discovery for {owner!r} on page {page}: expected JSON array"
            )
        pages_fetched += 1
        raw_rows.extend(page_rows)
        if len(page_rows) < PAGE_SIZE:
            break
        page += 1

    seen_by_key: dict[
        tuple[str, int] | str, tuple[str, int | None, str, bool, bool]
    ] = {}
    seen_slugs: dict[str, tuple[str, int | None, str, bool, bool]] = {}
    duplicates_removed = 0
    excluded_archived = 0
    excluded_forks = 0
    excluded_self = 0
    excluded_missing_branch = 0
    targets: list[RepoTarget] = []

    for row in raw_rows:
        parsed = _parse_repo_row(row)
        slug, repo_id, branch, archived, fork = parsed
        norm_slug = slug.lower()
        dedup_key: tuple[str, int] | str = (
            ("id", repo_id) if repo_id is not None else norm_slug
        )
        if dedup_key in seen_by_key:
            prev_slug, prev_id, prev_branch, prev_archived, prev_fork = seen_by_key[
                dedup_key
            ]
            if (
                prev_slug.lower() != norm_slug
                or prev_id != repo_id
                or prev_branch != branch
                or prev_archived != archived
                or prev_fork != fork
            ):
                raise DiscoveryIncompleteError(
                    f"conflicting duplicate discovery entry for {slug!r} "
                    f"(repo_id={repo_id})"
                )
            duplicates_removed += 1
            continue
        if norm_slug and norm_slug in seen_slugs:
            prev_slug, prev_id, prev_branch, prev_archived, prev_fork = seen_slugs[
                norm_slug
            ]
            if (
                prev_id != repo_id
                or prev_branch != branch
                or prev_archived != archived
                or prev_fork != fork
            ):
                raise DiscoveryIncompleteError(
                    f"conflicting duplicate discovery entry for {slug!r} "
                    f"(repo_id={repo_id} vs {prev_id})"
                )
            duplicates_removed += 1
            continue
        seen_by_key[dedup_key] = parsed
        if norm_slug:
            seen_slugs[norm_slug] = parsed

        if archived:
            excluded_archived += 1
            continue
        if fork:
            excluded_forks += 1
            continue
        if not include_self and norm_slug == SELF_REPOSITORY.lower():
            excluded_self += 1
            continue
        if not slug or not branch:
            excluded_missing_branch += 1
            continue
        targets.append(RepoTarget(slug=slug, default_branch=branch, repo_id=repo_id))

    return DiscoverySummary(
        owner=owner,
        targets=targets,
        pages_fetched=pages_fetched,
        total_visible=len(seen_by_key),
        duplicates_removed=duplicates_removed,
        excluded_archived=excluded_archived,
        excluded_forks=excluded_forks,
        excluded_self=excluded_self,
        excluded_missing_branch=excluded_missing_branch,
    )


def _discover_owner_repos(owner: str, *, include_self: bool) -> list[RepoTarget]:
    """Return all eligible repositories across every visible page for ``owner``."""

    return _discover_owner_repos_paginated(owner, include_self=include_self).targets


def _resolve_explicit_repo(slug: str) -> RepoTarget:
    if not _REPO_SLUG_RE.fullmatch(slug):
        raise ValueError(f"invalid repository slug: {slug!r}")
    proc = _run(
        [
            "gh",
            "repo",
            "view",
            slug,
            "--json",
            "nameWithOwner,defaultBranchRef,databaseId",
        ]
    )
    data = json.loads(proc.stdout)
    if not isinstance(data, dict):
        raise RuntimeError(f"unexpected repository metadata for {slug}")
    resolved_slug = str(data.get("nameWithOwner") or "").strip()
    if not resolved_slug:
        raise RuntimeError(f"could not resolve repository name for {slug}")
    branch = ((data.get("defaultBranchRef") or {}).get("name") or "").strip()
    if not branch:
        raise RuntimeError(f"could not resolve default branch for {slug}")
    repo_id = _positive_int_id(
        data.get("databaseId") if "databaseId" in data else data.get("id")
    )
    if repo_id is None:
        api_proc = _run(["gh", "api", f"repos/{resolved_slug}"], check=False)
        if api_proc.returncode == 0:
            try:
                api_data = json.loads(api_proc.stdout)
            except json.JSONDecodeError:
                api_data = None
            if isinstance(api_data, dict):
                repo_id = _positive_int_id(api_data.get("id"))
    return RepoTarget(slug=resolved_slug, default_branch=branch, repo_id=repo_id)


def _active_yaml_lines(workflow_text: str) -> list[str]:
    active: list[str] = []
    for raw_line in workflow_text.splitlines():
        if raw_line.lstrip().startswith("#"):
            continue
        active.append(_INLINE_COMMENT_RE.sub("", raw_line))
    return active


def _extract_review_sensei_uses(workflow_text: str) -> list[str]:
    return [
        match.group(1)
        for line in _active_yaml_lines(workflow_text)
        if (match := _USES_RE.match(line)) is not None
        and "review-sensei" in match.group(1)
    ]


def _detect_custom_overrides(workflow_text: str) -> list[str]:
    active_lines = _active_yaml_lines(workflow_text)
    active_text = "\n".join(active_lines)
    overrides: list[str] = []
    if "ENABLE_UBICLOUD_HOSTED" in active_text or "ubicloud" in active_text.lower():
        overrides.append("ENABLE_UBICLOUD_HOSTED / ubicloud runner selection")
    if any(_HOSTED_RUNNER_RE.match(line) for line in active_lines):
        overrides.append("hosted_runner input")
    return overrides


def inspect_repo(
    target: RepoTarget, *, branch: str, target_caller_sha256: str | None = None
) -> RepoInspection:
    """Inspect a repository's current ReviewSensei setup on its default branch."""

    try:
        workflow = _gh_api_content(target.slug, WORKFLOW_PATH, target.default_branch)
        if workflow is None:
            return RepoInspection(
                repo=target.slug,
                default_branch=target.default_branch,
                status="no_workflow",
                current_uses=[],
                has_config=False,
                has_uninstall=False,
                custom_overrides=[],
                repo_id=target.repo_id,
            )
        has_config = (
            _gh_api_content(target.slug, CONFIG_PATH, target.default_branch) is not None
        )
        has_uninstall = (
            _gh_api_content(target.slug, UNINSTALL_PATH, target.default_branch)
            is not None
        )
    except ApiLookupError as exc:
        return RepoInspection(
            repo=target.slug,
            default_branch=target.default_branch,
            status="inspect_error",
            current_uses=[],
            has_config=False,
            has_uninstall=False,
            custom_overrides=[],
            note=str(exc),
            repo_id=target.repo_id,
        )

    uses_lines = _extract_review_sensei_uses(workflow)
    overrides = _detect_custom_overrides(workflow)
    digest = _digest(workflow)

    if V6_REUSABLE_REF in uses_lines or SOURCE_V6_REUSABLE_REF in uses_lines:
        return RepoInspection(
            repo=target.slug,
            default_branch=target.default_branch,
            status="already_v6"
            if _is_exact_v6_caller(workflow)
            else "unmanaged_workflow",
            current_uses=uses_lines,
            has_config=has_config,
            has_uninstall=has_uninstall,
            custom_overrides=overrides,
            repo_id=target.repo_id,
            caller_sha256=digest,
        )

    existing_pr = _open_pr_url(target.slug, branch)
    if existing_pr is not None:
        return RepoInspection(
            repo=target.slug,
            default_branch=target.default_branch,
            status="open_pr_exists",
            current_uses=uses_lines,
            has_config=has_config,
            has_uninstall=has_uninstall,
            custom_overrides=overrides,
            pr_url=existing_pr,
            repo_id=target.repo_id,
            caller_sha256=digest,
        )

    manual_runner = digest in _MANUAL_RUNNER_CALLERS
    if manual_runner:
        status = "manual_runner_migration"
    elif digest in _MANAGED_CALLERS:
        status = "ready_to_migrate"
    else:
        status = "unmanaged_workflow"
    return RepoInspection(
        repo=target.slug,
        default_branch=target.default_branch,
        status=status,
        current_uses=uses_lines,
        has_config=has_config,
        has_uninstall=has_uninstall,
        custom_overrides=overrides,
        note=_RUNNER_MIGRATION_NOTE if manual_runner else None,
        repo_id=target.repo_id,
        caller_sha256=digest,
        target_caller_sha256=(
            target_caller_sha256 if status == "ready_to_migrate" else None
        ),
    )


def _pr_body(info: RepoInspection) -> str:
    previous = ", ".join(f"`{u}`" for u in info.current_uses) or "v5 caller"
    lines = [
        "## Summary",
        f"- Migrate `.github/workflows/review-sensei-review.yml` from {previous} to official `{V6_REUSABLE_REF}`.",
        "- Preserve `.reviewsensei.yml`, `.github/workflows/review-sensei-uninstall.yml`, repository secrets, and variables untouched.",
        "- Reviews now run through ReviewSensei's v6 single-writer coordinator.",
    ]
    return "\n".join(lines)


def _clone_repo(slug: str, default_branch: str, dest: Path) -> None:
    ssh_url = f"git@github.com:{slug}.git"
    https_url = f"https://github.com/{slug}.git"
    for url in (ssh_url, https_url):
        proc = _run(
            [
                "git",
                "clone",
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.eol=lf",
                "--depth=1",
                "--branch",
                default_branch,
                url,
                str(dest),
            ],
            check=False,
        )
        if proc.returncode == 0:
            return
    raise RuntimeError(f"failed to clone {slug} over SSH or HTTPS")


def _ensure_git_identity(repo_dir: Path) -> None:
    name_proc = _run(["git", "config", "user.name"], cwd=repo_dir, check=False)
    if name_proc.returncode != 0 or not name_proc.stdout.strip():
        _run(["git", "config", "user.name", "ReviewSensei Migration"], cwd=repo_dir)
    email_proc = _run(["git", "config", "user.email"], cwd=repo_dir, check=False)
    if email_proc.returncode != 0 or not email_proc.stdout.strip():
        _run(
            [
                "git",
                "config",
                "user.email",
                "reviewsensei-migration@users.noreply.github.com",
            ],
            cwd=repo_dir,
        )


def _extract_pr_url(stdout: str, slug: str, branch: str) -> str | None:
    for line in reversed(stdout.splitlines()):
        candidate = line.strip()
        if candidate.startswith("https://") or candidate.startswith("http://"):
            return candidate
    return _open_pr_url(slug, branch)


def apply_migration(
    info: RepoInspection, *, branch: str, caller_text: str
) -> RepoInspection:
    """Create a branch with the canonical v6 workflow and open a pull request."""

    if info.status != "ready_to_migrate":
        return info
    try:
        branch_exists = _gh_branch_exists(info.repo, branch)
    except ApiLookupError as exc:
        return replace(info, status="apply_error", note=str(exc))

    if branch_exists:
        return replace(
            info,
            status="branch_exists_without_pr",
            note=f"remote branch {branch!r} already exists without an open PR",
        )

    _require_v6_contract(caller_text)
    with tempfile.TemporaryDirectory() as tmpdir:
        repo_dir = Path(tmpdir) / "repo"
        _clone_repo(info.repo, info.default_branch, repo_dir)
        wf_file = repo_dir / WORKFLOW_PATH
        if (
            any(
                path.is_symlink()
                for path in (wf_file, wf_file.parent, wf_file.parent.parent)
            )
            or not wf_file.is_file()
        ):
            return replace(info, status="unmanaged_workflow")
        existing_bytes = wf_file.read_bytes()
        target_bytes = caller_text.encode("utf-8")
        try:
            existing_text = existing_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return replace(info, status="unmanaged_workflow")
        # Short-circuit if the branch already transitioned to the exact v6 caller.
        if _is_exact_v6_caller(existing_text):
            return replace(info, status="already_v6", note=None)
        # Recheck the checked-out base. It can change between inspection and clone.
        digest = hashlib.sha256(existing_bytes).hexdigest()
        if digest in _MANUAL_RUNNER_CALLERS:
            return replace(
                info, status="manual_runner_migration", note=_RUNNER_MIGRATION_NOTE
            )
        if digest not in _MANAGED_CALLERS:
            return replace(info, status="unmanaged_workflow")
        if info.caller_sha256 is not None and digest != info.caller_sha256:
            return replace(
                info,
                status="stale_preview",
                note="caller changed between preview and clone; reinspect before apply",
            )
        _run(["git", "checkout", "-b", branch], cwd=repo_dir)
        wf_file.write_bytes(target_bytes)
        _ensure_git_identity(repo_dir)
        _run(["git", "add", WORKFLOW_PATH], cwd=repo_dir)
        _run(
            ["git", "commit", "-m", "ci: migrate ReviewSensei workflow to v6"],
            cwd=repo_dir,
        )
        push_proc = _run(
            ["git", "push", "-u", "origin", branch],
            cwd=repo_dir,
            check=False,
        )
        if push_proc.returncode != 0:
            detail = push_proc.stderr.strip() or push_proc.stdout.strip()
            return replace(
                info,
                status="branch_exists_without_pr",
                note=detail or f"failed to push branch {branch!r}",
            )
        pr_proc = _run(
            [
                "gh",
                "pr",
                "create",
                "--repo",
                info.repo,
                "--base",
                info.default_branch,
                "--head",
                branch,
                "--title",
                "ci: migrate ReviewSensei workflow to v6",
                "--body",
                _pr_body(info),
            ],
            cwd=repo_dir,
            check=False,
        )
        if pr_proc.returncode != 0:
            detail = pr_proc.stderr.strip() or pr_proc.stdout.strip()
            return replace(
                info,
                status="pr_create_failed",
                note=detail or f"pushed branch {branch!r} but gh pr create failed",
            )
        pr_url = _extract_pr_url(pr_proc.stdout, info.repo, branch)
        return replace(
            info,
            status="pr_created" if pr_url else "pr_created_unknown_url",
            pr_url=pr_url,
        )


def _write_preview_file(
    path: Path,
    *,
    branch: str,
    target_caller_sha256: str,
    discovery: DiscoverySummary | None,
    results: list[RepoInspection],
) -> None:
    payload: dict[str, Any] = {
        "schema_version": PREVIEW_SCHEMA_VERSION,
        "branch": branch,
        "target_caller_ref": V6_REUSABLE_REF,
        "target_caller_sha256": target_caller_sha256,
        "discovery": asdict(discovery) if discovery is not None else None,
        "targets": [asdict(r) for r in results],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _load_preview_file(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"invalid preview file (expected JSON object): {path}")
    if data.get("schema_version") != PREVIEW_SCHEMA_VERSION:
        raise ValueError(
            f"invalid preview schema_version: {data.get('schema_version')!r}"
        )
    branch = data.get("branch")
    if not isinstance(branch, str) or not branch.strip():
        raise ValueError("preview file is missing a non-empty 'branch'")
    top_target_sha = data.get("target_caller_sha256")
    if not _is_valid_sha256(top_target_sha):
        raise ValueError("preview file has missing or invalid 'target_caller_sha256'")
    targets = data.get("targets")
    if not isinstance(targets, list):
        raise ValueError("preview file 'targets' must be a JSON array")

    seen_by_slug: dict[str, tuple[Any, ...]] = {}
    seen_by_id: dict[int, str] = {}
    deduped_targets: list[dict[str, Any]] = []
    for index, entry in enumerate(targets):
        if not isinstance(entry, dict):
            raise ValueError(f"preview target at index {index} is not a JSON object")
        repo = entry.get("repo")
        if not isinstance(repo, str) or not _REPO_SLUG_RE.fullmatch(repo):
            raise ValueError(f"preview target at index {index} has invalid 'repo'")
        status = entry.get("status")
        if not isinstance(status, str) or not status.strip():
            raise ValueError(f"preview target {repo!r} is missing a non-empty 'status'")
        repo_id = entry.get("repo_id")
        if repo_id is not None and _positive_int_id(repo_id) is None:
            raise ValueError(f"preview target {repo!r} has invalid 'repo_id'")
        default_branch = entry.get("default_branch")
        if default_branch is not None and (
            not isinstance(default_branch, str) or not default_branch.strip()
        ):
            raise ValueError(f"preview target {repo!r} has invalid 'default_branch'")
        caller_sha = entry.get("caller_sha256")
        if caller_sha is not None and not _is_valid_sha256(caller_sha):
            raise ValueError(f"preview target {repo!r} has invalid 'caller_sha256'")
        entry_target_sha = entry.get("target_caller_sha256")
        if entry_target_sha is not None and not _is_valid_sha256(entry_target_sha):
            raise ValueError(
                f"preview target {repo!r} has invalid 'target_caller_sha256'"
            )
        if status == "ready_to_migrate":
            if not isinstance(default_branch, str) or not default_branch.strip():
                raise ValueError(
                    f"ready_to_migrate preview target {repo!r} is missing 'default_branch'"
                )
            if not _is_valid_sha256(caller_sha):
                raise ValueError(
                    f"ready_to_migrate preview target {repo!r} is missing valid 'caller_sha256'"
                )
            if entry_target_sha is not None and entry_target_sha != top_target_sha:
                raise ValueError(
                    f"ready_to_migrate preview target {repo!r} 'target_caller_sha256' "
                    "does not match top-level preview 'target_caller_sha256'"
                )

        norm_slug = repo.lower()
        identity = (repo_id, default_branch, caller_sha, status, entry_target_sha)
        if norm_slug in seen_by_slug:
            if seen_by_slug[norm_slug] != identity:
                raise ValueError(
                    f"preview file contains conflicting duplicate entries for {repo!r}"
                )
            continue
        if repo_id is not None:
            if repo_id in seen_by_id and seen_by_id[repo_id] != norm_slug:
                raise ValueError(
                    f"preview file contains conflicting entries sharing repo_id={repo_id}: "
                    f"{seen_by_id[repo_id]!r} vs {repo!r}"
                )
            seen_by_id[repo_id] = norm_slug
        seen_by_slug[norm_slug] = identity
        deduped_targets.append(entry)

    normalized = dict(data)
    normalized["targets"] = deduped_targets
    return normalized


def _preview_entry_matches(
    approved: dict[str, Any],
    live: RepoInspection,
    *,
    target_caller_sha256: str,
    preview_target_caller_sha256: str | None = None,
) -> str | None:
    if approved.get("status") != "ready_to_migrate":
        return "not approved as ready_to_migrate in preview"
    approved_id = approved.get("repo_id")
    if approved_id is not None and (
        live.repo_id is None or approved_id != live.repo_id
    ):
        return (
            "repository identity changed or unavailable since preview; "
            "reinspect before apply"
        )
    approved_branch = approved.get("default_branch")
    if not isinstance(approved_branch, str) or not approved_branch.strip():
        return "preview is missing default_branch; reinspect before apply"
    if approved_branch != live.default_branch:
        return (
            f"default branch changed from {approved_branch!r} "
            f"to {live.default_branch!r}; reinspect before apply"
        )
    approved_caller_sha = approved.get("caller_sha256")
    if not _is_valid_sha256(approved_caller_sha):
        return "preview is missing caller_sha256; reinspect before apply"
    if live.caller_sha256 != approved_caller_sha:
        return "caller revision changed since preview; reinspect before apply"
    if (
        preview_target_caller_sha256 is not None
        and preview_target_caller_sha256 != target_caller_sha256
    ):
        return (
            "intended replacement caller changed since preview; reinspect before apply"
        )
    approved_target_sha = approved.get("target_caller_sha256")
    effective_target_sha = (
        approved_target_sha
        if approved_target_sha is not None
        else preview_target_caller_sha256
    )
    if effective_target_sha is None or effective_target_sha != target_caller_sha256:
        return (
            "intended replacement caller changed since preview; reinspect before apply"
        )
    return None


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inspect or migrate third-party GitHub repos to ReviewSensei v6."
    )
    parser.add_argument(
        "--scan-owner",
        help="GitHub user or organization to scan (all visible pages; non-archived, non-fork repos).",
    )
    parser.add_argument(
        "--repo",
        action="append",
        default=[],
        help="Explicit owner/repo slug to inspect or migrate (repeatable).",
    )
    parser.add_argument(
        "--branch",
        default=DEFAULT_BRANCH,
        help=f"Branch name to create for migration PRs (default: {DEFAULT_BRANCH}).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        dest="apply",
        action="store_false",
        help="Inspect only; do not clone, push, or open pull requests (default).",
    )
    mode.add_argument(
        "--apply",
        dest="apply",
        action="store_true",
        help="Clone each ready repo, push the migration branch, and open a PR.",
    )
    parser.set_defaults(apply=False)
    parser.add_argument(
        "--preview-output",
        type=Path,
        default=None,
        help="Write a structured preview record during --dry-run for later --from-preview apply.",
    )
    parser.add_argument(
        "--from-preview",
        type=Path,
        default=None,
        help="Restrict --apply to the approved ready_to_migrate targets recorded in a preview file.",
    )
    parser.add_argument(
        "--include-self",
        action="store_true",
        help=f"Include {SELF_REPOSITORY} when running --scan-owner.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit results as JSON.",
    )
    args = parser.parse_args(argv)
    if args.apply and args.from_preview is None:
        parser.error("--apply requires --from-preview <preview.json>")
    if args.from_preview is not None and not args.apply:
        parser.error("--from-preview requires --apply")
    if args.preview_output is not None and args.apply:
        parser.error("--preview-output is only valid with --dry-run")
    if not args.scan_owner and not args.repo and args.from_preview is None:
        parser.error("provide at least one of --scan-owner, --repo, or --from-preview")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if not RESOURCE_CALLER.is_file():
        print(f"missing v6 caller template: {RESOURCE_CALLER}", file=sys.stderr)
        return 1
    caller_text = _stable_caller(RESOURCE_CALLER.read_bytes().decode("utf-8"))
    target_caller_sha256 = _digest(caller_text)

    approved_by_slug: dict[str, dict[str, Any]] | None = None
    preview_target_caller_sha256: str | None = None
    if args.from_preview is not None:
        try:
            preview_doc = _load_preview_file(args.from_preview)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"invalid preview file: {exc}", file=sys.stderr)
            return 1
        if preview_doc["branch"] != args.branch:
            print(
                f"preview branch {preview_doc['branch']!r} does not match --branch {args.branch!r}",
                file=sys.stderr,
            )
            return 1
        preview_target_caller_sha256 = preview_doc["target_caller_sha256"]
        if preview_target_caller_sha256 != target_caller_sha256:
            print(
                "preview target_caller_sha256 does not match current v6 caller template; "
                "reinspect before apply",
                file=sys.stderr,
            )
            return 1
        approved_by_slug = {
            entry["repo"].lower(): entry for entry in preview_doc["targets"]
        }

    discovery: DiscoverySummary | None = None
    targets_by_slug: dict[str, RepoTarget] = {}
    try:
        if args.scan_owner:
            discovery = _discover_owner_repos_paginated(
                args.scan_owner, include_self=args.include_self
            )
            for target in discovery.targets:
                targets_by_slug[target.slug.lower()] = target
        for slug in args.repo:
            target = _resolve_explicit_repo(slug)
            targets_by_slug[target.slug.lower()] = target
        if approved_by_slug is not None and not args.scan_owner and not args.repo:
            for entry in approved_by_slug.values():
                if entry.get("status") == "ready_to_migrate":
                    resolved = _resolve_explicit_repo(entry["repo"])
                    targets_by_slug[resolved.slug.lower()] = resolved
    except (DiscoveryIncompleteError, ValueError, RuntimeError) as exc:
        print(f"discovery failed: {exc}", file=sys.stderr)
        return 1

    results: list[RepoInspection] = []
    for norm_slug, target in targets_by_slug.items():
        if approved_by_slug is not None and norm_slug not in approved_by_slug:
            results.append(
                RepoInspection(
                    repo=target.slug,
                    default_branch=target.default_branch,
                    status="unapproved_target",
                    current_uses=[],
                    has_config=False,
                    has_uninstall=False,
                    custom_overrides=[],
                    note="repository was not in the approved preview; reinspect before apply",
                    repo_id=target.repo_id,
                )
            )
            continue

        info = inspect_repo(
            target, branch=args.branch, target_caller_sha256=target_caller_sha256
        )
        if args.apply and info.status == "ready_to_migrate":
            if approved_by_slug is not None:
                mismatch = _preview_entry_matches(
                    approved_by_slug[norm_slug],
                    info,
                    target_caller_sha256=target_caller_sha256,
                    preview_target_caller_sha256=preview_target_caller_sha256,
                )
                if mismatch is not None:
                    results.append(replace(info, status="stale_preview", note=mismatch))
                    continue
            try:
                info = apply_migration(
                    info, branch=args.branch, caller_text=caller_text
                )
            except Exception as exc:
                info = replace(info, status="apply_error", note=str(exc))
        results.append(info)

    if args.preview_output is not None:
        _write_preview_file(
            args.preview_output,
            branch=args.branch,
            target_caller_sha256=target_caller_sha256,
            discovery=discovery,
            results=results,
        )

    failed = any(
        r.status in {"inspect_error", "apply_error", "pr_create_failed"}
        for r in results
    )
    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
        return int(failed)

    if discovery is not None:
        print(
            f"# discovery owner={discovery.owner} pages={discovery.pages_fetched} "
            f"visible={discovery.total_visible} eligible={len(discovery.targets)} "
            f"duplicates={discovery.duplicates_removed} "
            f"excluded_archived={discovery.excluded_archived} "
            f"excluded_forks={discovery.excluded_forks} "
            f"excluded_self={discovery.excluded_self} "
            f"excluded_missing_branch={discovery.excluded_missing_branch}"
        )
        print(f"# {discovery.visibility_note}")
    status_counts: dict[str, int] = {}
    for item in results:
        status_counts[item.status] = status_counts.get(item.status, 0) + 1
    summary_parts = [f"total={len(results)}"] + [
        f"{status}={status_counts[status]}" for status in sorted(status_counts)
    ]
    print(f"# summary {' '.join(summary_parts)}")
    omitted_no_workflow = 0
    for item in results:
        if args.scan_owner and item.status == "no_workflow":
            omitted_no_workflow += 1
            continue
        extras: list[str] = [f"branch={item.default_branch}"]
        if item.current_uses:
            extras.append(f"uses={','.join(item.current_uses)}")
        if item.custom_overrides:
            extras.append(f"overrides={';'.join(item.custom_overrides)}")
        if item.pr_url:
            extras.append(f"pr={item.pr_url}")
        if item.note:
            extras.append(f"note={item.note}")
        print(f"[{item.status}] {item.repo} ({', '.join(extras)})")
    if omitted_no_workflow:
        noun = "repository" if omitted_no_workflow == 1 else "repositories"
        print(
            f"# omitted {omitted_no_workflow} no_workflow {noun} "
            "(use --json for full per-repository list)"
        )
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
