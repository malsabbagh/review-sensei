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


def _digest(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


class ApiLookupError(RuntimeError):
    """Raised when a GitHub API lookup fails for reasons other than HTTP 404."""


@dataclass(frozen=True)
class RepoTarget:
    """Target repository slug and default branch."""

    slug: str
    default_branch: str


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

    def read(path: str) -> dict:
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


def _discover_owner_repos(owner: str, *, include_self: bool) -> list[RepoTarget]:
    proc = _run(
        [
            "gh",
            "repo",
            "list",
            owner,
            "--limit",
            "100",
            "--json",
            "nameWithOwner,defaultBranchRef,isArchived,isFork",
        ]
    )
    rows = json.loads(proc.stdout)
    targets: list[RepoTarget] = []
    for row in rows:
        if row.get("isArchived") or row.get("isFork"):
            continue
        slug = row.get("nameWithOwner", "")
        if not include_self and slug == SELF_REPOSITORY:
            continue
        branch = ((row.get("defaultBranchRef") or {}).get("name") or "").strip()
        if slug and branch:
            targets.append(RepoTarget(slug=slug, default_branch=branch))
    return targets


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
            "nameWithOwner,defaultBranchRef",
        ]
    )
    data = json.loads(proc.stdout)
    branch = ((data.get("defaultBranchRef") or {}).get("name") or "").strip()
    if not branch:
        raise RuntimeError(f"could not resolve default branch for {slug}")
    return RepoTarget(slug=data["nameWithOwner"], default_branch=branch)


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


def inspect_repo(target: RepoTarget, *, branch: str) -> RepoInspection:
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
        )

    uses_lines = _extract_review_sensei_uses(workflow)
    overrides = _detect_custom_overrides(workflow)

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
        )

    digest = _digest(workflow)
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
        return RepoInspection(
            repo=info.repo,
            default_branch=info.default_branch,
            status="apply_error",
            current_uses=info.current_uses,
            has_config=info.has_config,
            has_uninstall=info.has_uninstall,
            custom_overrides=info.custom_overrides,
            note=str(exc),
        )

    if branch_exists:
        return RepoInspection(
            repo=info.repo,
            default_branch=info.default_branch,
            status="branch_exists_without_pr",
            current_uses=info.current_uses,
            has_config=info.has_config,
            has_uninstall=info.has_uninstall,
            custom_overrides=info.custom_overrides,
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
            return RepoInspection(
                repo=info.repo,
                default_branch=info.default_branch,
                status="already_v6",
                current_uses=info.current_uses,
                has_config=info.has_config,
                has_uninstall=info.has_uninstall,
                custom_overrides=info.custom_overrides,
            )
        # Recheck the checked-out base. It can change between inspection and clone.
        digest = hashlib.sha256(existing_bytes).hexdigest()
        if digest in _MANUAL_RUNNER_CALLERS:
            return replace(
                info, status="manual_runner_migration", note=_RUNNER_MIGRATION_NOTE
            )
        if digest not in _MANAGED_CALLERS:
            return replace(info, status="unmanaged_workflow")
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
            return RepoInspection(
                repo=info.repo,
                default_branch=info.default_branch,
                status="branch_exists_without_pr",
                current_uses=info.current_uses,
                has_config=info.has_config,
                has_uninstall=info.has_uninstall,
                custom_overrides=info.custom_overrides,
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
            return RepoInspection(
                repo=info.repo,
                default_branch=info.default_branch,
                status="pr_create_failed",
                current_uses=info.current_uses,
                has_config=info.has_config,
                has_uninstall=info.has_uninstall,
                custom_overrides=info.custom_overrides,
                note=detail or f"pushed branch {branch!r} but gh pr create failed",
            )
        pr_url = _extract_pr_url(pr_proc.stdout, info.repo, branch)
        return RepoInspection(
            repo=info.repo,
            default_branch=info.default_branch,
            status="pr_created" if pr_url else "pr_created_unknown_url",
            current_uses=info.current_uses,
            has_config=info.has_config,
            has_uninstall=info.has_uninstall,
            custom_overrides=info.custom_overrides,
            pr_url=pr_url,
        )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inspect or migrate third-party GitHub repos to ReviewSensei v6."
    )
    parser.add_argument(
        "--scan-owner",
        help="GitHub user or organization to scan (non-archived, non-fork repos).",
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
    if not args.scan_owner and not args.repo:
        parser.error("provide at least one of --scan-owner or --repo")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if not RESOURCE_CALLER.is_file():
        print(f"missing v6 caller template: {RESOURCE_CALLER}", file=sys.stderr)
        return 1
    caller_text = _stable_caller(RESOURCE_CALLER.read_bytes().decode("utf-8"))

    targets_by_slug: dict[str, RepoTarget] = {}
    if args.scan_owner:
        for target in _discover_owner_repos(
            args.scan_owner, include_self=args.include_self
        ):
            targets_by_slug[target.slug] = target
    for slug in args.repo:
        target = _resolve_explicit_repo(slug)
        targets_by_slug[target.slug] = target

    results: list[RepoInspection] = []
    for target in targets_by_slug.values():
        info = inspect_repo(target, branch=args.branch)
        if args.apply and info.status == "ready_to_migrate":
            try:
                info = apply_migration(
                    info, branch=args.branch, caller_text=caller_text
                )
            except Exception as exc:
                info = RepoInspection(
                    repo=info.repo,
                    default_branch=info.default_branch,
                    status="apply_error",
                    current_uses=info.current_uses,
                    has_config=info.has_config,
                    has_uninstall=info.has_uninstall,
                    custom_overrides=info.custom_overrides,
                    note=str(exc),
                )
        results.append(info)

    failed = any(
        r.status in {"inspect_error", "apply_error", "pr_create_failed"}
        for r in results
    )
    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
        return int(failed)

    for item in results:
        if not args.scan_owner or item.status != "no_workflow":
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
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
