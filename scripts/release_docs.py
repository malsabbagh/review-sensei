#!/usr/bin/env python3
"""Build and qualify static release docs; never execute downloaded artifacts."""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

REPOSITORY = "malsabbagh/review-sensei"
LEGACY_WORKFLOW_CHANNEL = "v5"
PUBLISHED_WORKFLOW_CHANNEL = "v6-stable"
RELEASE_WORKFLOW_CHANNELS = (LEGACY_WORKFLOW_CHANNEL, PUBLISHED_WORKFLOW_CHANNEL)
TAG = re.compile(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
ARTIFACT = "review-sensei-release-docs"
INSTALLATION_TARGETS = {
    "index.html": ("home-cli",),
    "getting-started/index.html": (
        "release-heading",
        "release-info",
        "cli-pip",
        "cli-npm",
        "fallback-cli",
    ),
}
INSTALLATION_MARKER = re.compile(
    r"<!-- release-installation:([a-z0-9-]+):(start|end) -->"
)
INSTALLATION_PATTERNS = (
    r"(pip install review-sensei==)([0-9]+\.[0-9]+\.[0-9]+)",
    r"(@reviewsensei/cli@)([0-9]+\.[0-9]+\.[0-9]+)",
    r"(REVIEWSENSEI_VERSION=)([0-9]+\.[0-9]+\.[0-9]+)",
    r"(review-sensei\s+)([0-9]+\.[0-9]+\.[0-9]+)",
    r"(Release )([0-9]+\.[0-9]+\.[0-9]+)",
)
UNPINNED_PIP = r"pip install review-sensei(?![=\w-])"
REQUIRED_JOBS = {
    "Build release documentation",
    "Publish npm packages with Trusted Publishing",
    "Publish to PyPI with Trusted Publishing",
    "Create GitHub release assets",
}
NPM_CONSUMER_POLICY = "# reviewsensei:published-npm-consumer-verification"
NPM_CONSUMER_JOBS = {
    f"Verify published npm consumer ({target})"
    for target in (
        "darwin-arm64",
        "darwin-x64",
        "linux-arm64-gnu",
        "linux-x64-gnu",
        "win32-x64",
    )
}


class ReleaseStage(Enum):
    SOURCE = "signed-source"
    BUNDLE = "python-bundle-and-attestations"
    DRAFT = "github-draft"
    FINALIZE = "github-finalize"
    RUN = "github-run-prerequisites"
    LOOKUP = "github-release-lookup"
    WRITE = "github-release-write"
    IDENTITY = "github-release-identity"
    ASSETS = "github-asset-inventory"
    UPLOAD = "github-asset-upload"
    NPM = "npm-contract-and-bundle"
    PYTHON = "matching-python-publication"
    PYTHON_RUN = "matching-python-run-terminal-success"
    CHANNEL_EVENT = "channel-record-event"
    CHANNEL_RUN = "channel-record-run"
    CHANNEL_JOBS = "channel-record-jobs"
    CHANNEL_ARTIFACTS = "channel-record-artifacts"
    CHANNEL_WRITE = "channel-record-write"


@contextmanager
def release_stage(stage: ReleaseStage) -> Iterator[None]:
    """Fixed labels, bounded numbers and timings; never exception text/output."""
    if not isinstance(stage, ReleaseStage):
        raise ValueError("release diagnostic stage must be an internal enum")
    started = time.monotonic()

    def emit(outcome: str, **fields: Any) -> None:
        print(
            json.dumps(
                {
                    "event": "release-stage",
                    "stage": stage.value,
                    "outcome": outcome,
                    "elapsed_ms": max(0, round((time.monotonic() - started) * 1000)),
                    **fields,
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )

    emit("started")
    try:
        yield
    except Exception as error:
        fields: dict[str, Any] = {"category": "unexpected"}
        if isinstance(error, subprocess.CalledProcessError):
            fields["category"] = "command"
            if type(error.returncode) is int and -255 <= error.returncode <= 255:
                fields["exit_code"] = error.returncode
            # gh's fixed HTTP suffix is the only remote diagnostic admitted.
            # Do not emit commands, paths, exception messages or response bodies.
            raw = error.stderr
            if isinstance(raw, bytes):
                raw = raw[:4096].decode("utf-8", errors="replace")
            if isinstance(raw, str):
                statuses = re.findall(r"\(HTTP ([45][0-9]{2})\)", raw[:4096])
                if len(statuses) == 1:
                    fields["http_status"] = int(statuses[0])
        elif isinstance(error, subprocess.TimeoutExpired):
            fields["category"] = "timeout"
        elif isinstance(error, OSError):
            fields["category"] = "io"
        elif isinstance(error, (KeyError, TypeError)):
            fields["category"] = "shape"
        elif isinstance(error, ValueError):
            fields["category"] = "validation"
        emit("failed", **fields)
        raise
    else:
        emit("passed")


def version_tuple(tag: str) -> tuple[int, ...]:
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError("docs require an immutable vX.Y.Z tag")
    return tuple(int(part) for part in match.groups())


def gh_run(command: list[str], stage: str, *, timeout: int = 60, text: bool = False):
    """Keep GitHub authority fixed and report failures without raw diagnostics."""
    env = {
        **os.environ,
        "GH_HOST": "github.com",
        "GH_PAGER": "cat",
        "GH_PROMPT_DISABLED": "1",
    }
    env.pop("GH_DEBUG", None)
    try:
        result = subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=text,
            timeout=timeout,
            env=env,
        )
        if result.returncode:
            raise subprocess.CalledProcessError(result.returncode, command)
        return result
    except subprocess.CalledProcessError as error:
        raise ValueError(
            f"{stage} failed (exit {error.returncode}); raw diagnostics withheld"
        ) from None
    except subprocess.TimeoutExpired:
        raise ValueError(f"{stage} timed out; raw diagnostics withheld") from None
    except OSError:
        raise ValueError(
            f"{stage} could not start; check the installed GitHub CLI"
        ) from None


def api(path: str) -> Any:
    """Use gh's authenticated GitHub API, never URLs supplied by artifacts."""
    kind = path.split("/", 1)[0]
    kind = (
        kind
        if kind in {"git", "contents", "releases", "actions", "compare"}
        else "repository"
    )
    result = gh_run(
        ["gh", "api", f"repos/{REPOSITORY}/{path}", "--hostname", "github.com"],
        f"GitHub {kind} metadata read",
        text=True,
    )
    return json.loads(result.stdout)


def api_first_page(path: str) -> tuple[Any, bool]:
    """Read one bounded inventory page and expose advertised continuation."""
    result = gh_run(
        [
            "gh",
            "api",
            f"repos/{REPOSITORY}/{path}",
            "--hostname",
            "github.com",
            "--include",
        ],
        "GitHub asset inventory read",
        text=True,
    )
    raw = result.stdout
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > 512 * 1024:
        raise ValueError("GitHub asset inventory response exceeds its bound")
    headers, separator, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = headers.splitlines()
    if (
        not separator
        or not lines
        or not re.fullmatch(r"HTTP/\S+ 200(?: .*)?", lines[0])
    ):
        raise ValueError("GitHub asset inventory response headers are unavailable")
    links = []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon:
            raise ValueError("GitHub asset inventory response headers are malformed")
        if name.lower() == "link":
            links.append(value)
    # Do not follow artifact- or server-provided URLs. Any continuation refuses
    # eligibility; this inventory must be complete in one bounded response.
    has_next = any(re.search(r'\brel\s*=\s*"?next\b', value, re.I) for value in links)
    return json.loads(body), has_next


def api_pages(path: str, key: str | None = None) -> list[dict[str, Any]]:
    result = []
    # Fail closed rather than silently making a decision from truncated history.
    for page in range(1, 101):
        separator = "&" if "?" in path else "?"
        value = api(f"{path}{separator}per_page=100&page={page}")
        items = value[key] if key else value
        result.extend(items)
        if len(items) < 100:
            return result
    raise ValueError("release history pagination limit exceeded")


def tag_identity(tag: str) -> tuple[str, str]:
    version_tuple(tag)
    return signed_python_tag_identity(tag)


def signed_python_tag_identity(tag: str) -> tuple[str, str]:
    """Verify either immutable Python tag, retaining the full signed tag name."""
    version_tuple(tag.removeprefix("github-"))
    ref = api(f"git/ref/tags/{tag}")
    if ref.get("ref") != f"refs/tags/{tag}" or ref["object"]["type"] != "tag":
        raise ValueError("release docs require an annotated tag")
    tag_sha = ref["object"]["sha"]
    signed = api(f"git/tags/{tag_sha}")
    if (
        signed.get("tag") != tag
        or signed["object"]["type"] != "commit"
        or signed.get("verification", {}).get("verified") is not True
    ):
        raise ValueError("release tag signature is not verified by GitHub")
    source_sha = signed["object"]["sha"]
    if not SHA.fullmatch(tag_sha) or not SHA.fullmatch(source_sha):
        raise ValueError("invalid release object identity")
    return tag_sha, source_sha


def validate_run(
    run: dict[str, Any], jobs: list[dict[str, Any]], *, split_npm: bool = False
) -> None:
    if (
        run.get("path") != ".github/workflows/release.yml"
        or run.get("event") != "push"
        or run.get("status") != "completed"
        or run.get("conclusion") != "success"
        or run.get("repository", {}).get("full_name") != REPOSITORY
        or run.get("head_repository", {}).get("full_name") != REPOSITORY
        or run.get("pull_requests")
    ):
        raise ValueError("docs require a successful same-repository tag Release run")
    version_tuple(run.get("head_branch", ""))
    if not SHA.fullmatch(run.get("head_sha", "")):
        raise ValueError("invalid release source SHA")
    for name in REQUIRED_JOBS - (
        {"Publish npm packages with Trusted Publishing"} if split_npm else set()
    ):
        matches = [job for job in jobs if job.get("name") == name]
        attempts = [job.get("run_attempt") for job in matches]
        if not attempts or any(
            type(attempt) is not int or not 1 <= attempt <= run["run_attempt"]
            for attempt in attempts
        ):
            raise ValueError(f"required release job attempt is invalid: {name}")
        latest_attempt = max(attempts)
        matches = [job for job in matches if job["run_attempt"] == latest_attempt]
        if len(matches) != 1 or matches[0].get("conclusion") != "success":
            raise ValueError(f"required release job did not succeed: {name}")


def channel_run(workflow: str, tag: str, source: str) -> dict[str, Any]:
    query = urlencode({"event": "push", "branch": tag})
    runs = api_pages(f"actions/workflows/{workflow}/runs?{query}", "workflow_runs")
    if len(runs) != 1:
        raise ValueError("one original run is required for each release channel")
    run = runs[0]
    if (
        run.get("path") != f".github/workflows/{workflow}"
        or run.get("event") != "push"
        or run.get("head_branch") != tag
        or run.get("head_sha") != source
        or run.get("repository", {}).get("full_name") != REPOSITORY
        or run.get("head_repository", {}).get("full_name") != REPOSITORY
        or run.get("pull_requests")
        or type(run.get("id")) is not int
        or type(run.get("run_attempt")) is not int
        or run["id"] < 1
        or run["run_attempt"] < 1
    ):
        raise ValueError("release channel version/source identity differs")
    return run


def release_file(source: str, path: str) -> bytes:
    """Read a fixed repository path at an immutable release commit as data."""
    if not SHA.fullmatch(source):
        raise ValueError("Invalid release commit")
    metadata = api(f"contents/{path}?ref={source}")
    if (
        not isinstance(metadata, dict)
        or metadata.get("type") != "file"
        or metadata.get("path") != path
        or metadata.get("encoding") != "base64"
        or type(metadata.get("size")) is not int
        or not 0 < metadata["size"] <= 128 * 1024
        or not isinstance(metadata.get("content"), str)
        or len(metadata["content"]) > 256 * 1024
        or not isinstance(metadata.get("sha"), str)
        or not SHA.fullmatch(metadata["sha"])
    ):
        raise ValueError("Invalid release file metadata")
    content = base64.b64decode("".join(metadata["content"].splitlines()), validate=True)
    if (
        len(content) != metadata["size"]
        or hashlib.sha1(f"blob {len(content)}\0".encode() + content).hexdigest()
        != metadata["sha"]
    ):
        raise ValueError("Release file blob identity differs")
    return content


def npm_consumer_policy(source: str) -> bool:
    """Read the immutable workflow's policy as bounded data, never code."""
    text = release_file(source, ".github/workflows/publish-npm.yml").decode("utf-8")
    declarations = [
        line.strip()
        for line in text.splitlines()
        if line.strip().startswith(NPM_CONSUMER_POLICY)
    ]
    if not declarations:
        if re.search(
            r"(?m)^\s+(?:verify-published|['\"]verify-published['\"])\s*:", text
        ):
            raise ValueError("Pages npm consumer policy declaration is missing")
        return False  # Historical split sources retain their original job set.
    if declarations != [NPM_CONSUMER_POLICY + ":v1"]:
        raise ValueError("Pages npm consumer policy declaration is invalid")
    return True


def uses_independent_npm_channel(jobs: list[dict[str, Any]]) -> bool:
    """Classify complete original-run history using the existing channel policy."""
    return not any(
        j.get("name") == "Publish npm packages with Trusted Publishing" for j in jobs
    )


def validate_channels(run: dict[str, Any], jobs: list[dict[str, Any]]) -> None:
    split = uses_independent_npm_channel(jobs)
    validate_run(run, jobs, split_npm=split)
    if not split:
        return  # Immutable historical combined runs retain their original policy.
    # Every split path, including direct Python/manual selection and recheck,
    # must freshly bind the unique original Python run. Historical combined
    # runs returned above and retain their original admission policy.
    original = channel_run("release.yml", run["head_branch"], run["head_sha"])
    if any(
        original.get(key) != run.get(key)
        for key in ("id", "run_attempt", "status", "conclusion")
    ):
        raise ValueError("Pages Python channel identity changed")
    npm = channel_run("publish-npm.yml", run["head_branch"], run["head_sha"])
    if npm.get("status") != "completed" or npm.get("conclusion") != "success":
        raise ValueError("Pages requires successful independent npm publication")
    npm_jobs = api_pages(f"actions/runs/{npm['id']}/jobs?filter=all", "jobs")
    required = {
        "Qualify signed prepared source and exact-head CI",
        "Assemble and validate npm package set",
        "Publish npm packages with Trusted Publishing",
        "Record independent npm channel result",
        *(
            f"Native standalone ({target})"
            for target in (
                "darwin-arm64",
                "darwin-x64",
                "linux-arm64-gnu",
                "linux-x64-gnu",
                "win32-x64",
            )
        ),
    }
    if npm_consumer_policy(run["head_sha"]):
        required |= NPM_CONSUMER_JOBS
    for name in required:
        matches = [j for j in npm_jobs if j.get("name") == name]
        attempts = [j.get("run_attempt") for j in matches]
        if not attempts or any(
            type(a) is not int or not 1 <= a <= npm["run_attempt"] for a in attempts
        ):
            raise ValueError("Pages npm prerequisite attempt is invalid")
        latest = [j for j in matches if j["run_attempt"] == max(attempts)]
        if (
            len(latest) != 1
            or latest[0].get("status") != "completed"
            or latest[0].get("conclusion") != "success"
        ):
            raise ValueError("Pages npm prerequisite has not succeeded")


def qualify(run_id: int) -> dict[str, Any]:
    run = api(f"actions/runs/{run_id}")
    if run.get("id") != run_id:
        raise ValueError("release run identity does not match the request")
    # Either channel completion can wake Pages, but the selected docs artifact
    # always belongs to the unique Python run at the same signed tag/source.
    if run.get("path") == ".github/workflows/publish-npm.yml":
        original = channel_run("publish-npm.yml", run["head_branch"], run["head_sha"])
        identity = (
            "id",
            "run_attempt",
            "path",
            "event",
            "head_sha",
            "head_branch",
            "status",
            "conclusion",
        )
        if any(original.get(key) != run.get(key) for key in identity):
            raise ValueError("Pages npm wake-up identity changed")
        run = channel_run("release.yml", run["head_branch"], run["head_sha"])
        run_id = run["id"]
    # A publisher-only retry does not rerun successful build/docs jobs. Read
    # all attempts and validate the newest execution of each required job.
    jobs = api_pages(f"actions/runs/{run_id}/jobs?filter=all", "jobs")
    validate_channels(run, jobs)
    tag = run["head_branch"]
    tag_sha, source_sha = tag_identity(tag)
    if source_sha != run["head_sha"]:
        raise ValueError("release tag moved away from the successful run")
    # Signed source must also have reached the reviewed main line.
    comparison = api(f"compare/{source_sha}...main")
    if comparison.get("status") not in {"ahead", "identical"}:
        raise ValueError("release source is not an ancestor of main")
    release = api(f"releases/tags/{tag}")
    if (
        release.get("tag_name") != tag
        or release.get("draft")
        or release.get("prerelease")
    ):
        raise ValueError("release docs require a published stable GitHub release")
    artifacts = api_pages(f"actions/runs/{run_id}/artifacts", "artifacts")
    matches = [
        a for a in artifacts if a.get("name") == ARTIFACT and not a.get("expired")
    ]
    if len(matches) != 1:
        raise ValueError("exactly one retained release docs artifact is required")
    return {
        "schema_version": "1.0",
        "repository": REPOSITORY,
        "tag": tag,
        "version": tag[1:],
        "source_sha": source_sha,
        "tag_object_sha": tag_sha,
        "release_run_id": run_id,
        "release_run_attempt": run["run_attempt"],
        "artifact_id": matches[0]["id"],
    }


def assert_latest(selection: dict[str, Any]) -> None:
    """An older rerun cannot roll back a newer successfully published cutoff."""
    candidate = version_tuple(selection["tag"])
    for release in api_pages("releases"):
        tag = release.get("tag_name", "")
        if release.get("draft") or release.get("prerelease") or not TAG.fullmatch(tag):
            continue
        if version_tuple(tag) <= candidate:
            continue
        query = urlencode({"event": "push", "branch": tag, "status": "success"})
        runs = api_pages(f"actions/workflows/release.yml/runs?{query}", "workflow_runs")
        for run in runs:
            # A successful newer Release is a high-water mark even if its
            # artifact expired or its tag was subsequently moved/deleted.
            jobs = api_pages(f"actions/runs/{run['id']}/jobs?filter=all", "jobs")
            validate_channels(run, jobs)
            raise ValueError(f"docs cannot replace newer successful release {tag}")


def load_script(root: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, root / "scripts" / f"{name}.py")
    if spec is None or spec.loader is None:
        raise ValueError(f"missing release docs helper {name}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def file_inventory(directory: Path) -> dict[str, str]:
    result = {}
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise ValueError("symlinks are forbidden in release docs")
        if path.is_file():
            result[path.relative_to(directory).as_posix()] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
    return result


def installation_spans(content: str, targets: tuple[str, ...]) -> list[tuple[int, int]]:
    """Select reviewed current-installation spans, including JS string content."""
    spans = []
    seen = set()
    opened = None
    for marker in INSTALLATION_MARKER.finditer(content):
        name, kind = marker.groups()
        if name not in targets:
            raise ValueError(f"unknown current installation target: {name}")
        if kind == "start":
            if opened is not None or name in seen:
                raise ValueError("nested or duplicate current installation target")
            opened = (name, marker.end())
            seen.add(name)
        else:
            if opened is None or opened[0] != name:
                raise ValueError("unmatched current installation target")
            spans.append((opened[1], marker.start()))
            opened = None
    if opened is not None or seen != set(targets):
        raise ValueError("missing or incomplete current installation target")
    return spans


def rewrite_installation_versions(site: Path, version: str) -> None:
    for relative, targets in INSTALLATION_TARGETS.items():
        path = site / relative
        content = path.read_text(encoding="utf-8")
        for start, end in reversed(installation_spans(content, targets)):
            snippet = re.sub(
                UNPINNED_PIP,
                f"pip install review-sensei=={version}",
                content[start:end],
            )
            for pattern in INSTALLATION_PATTERNS:
                snippet = re.sub(pattern, lambda match: match[1] + version, snippet)
            content = content[:start] + snippet + content[end:]
        path.write_text(content, encoding="utf-8", newline="\n")


def validate_installation_versions(site: Path, version: str) -> None:
    for relative, targets in INSTALLATION_TARGETS.items():
        content = (site / relative).read_text(encoding="utf-8")
        for start, end in installation_spans(content, targets):
            snippet = content[start:end]
            versions = [
                match[1]
                for pattern in INSTALLATION_PATTERNS
                for match in re.findall(pattern, snippet)
            ]
            if (
                not versions
                or any(value != version for value in versions)
                or re.search(UNPINNED_PIP, snippet)
            ):
                raise ValueError(
                    f"site installation version disagrees with tag: {relative}"
                )


def build(root: Path, output: Path, tag: str, run_id: int, attempt: int) -> None:
    version = load_script(root, "check_release_version").validate_release_tag(tag, root)
    if run_id < 1 or attempt < 1:
        raise ValueError("invalid release docs build identity")
    source_sha = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    if os.environ.get("GITHUB_SHA") != source_sha:
        raise ValueError("checkout does not match the release event SHA")
    status = subprocess.check_output(
        ["git", "-C", str(root), "status", "--porcelain=v1", "--untracked-files=all"],
        text=True,
    )
    if status:
        raise ValueError("release docs require a clean source checkout")
    tag_sha, tagged_sha = tag_identity(tag)
    local_tag = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", f"refs/tags/{tag}"], text=True
    ).strip()
    if tagged_sha != source_sha or local_tag != tag_sha:
        raise ValueError("checkout/tag does not match verified remote release source")
    pages = load_script(root, "build_site_pages")
    pages.check_site_pages(root=root)
    file_inventory(root / "docs/site")
    if output.exists():
        raise ValueError("docs build output must be absent")
    output.mkdir(parents=True)
    site = output / "site"
    shutil.copytree(root / "docs/site", site)
    # Package source is already versioned before tagging. Site release metadata
    # and installation snippets are generated after the tag, without editing
    # the immutable source or requiring a pre-tag documentation bump.
    manifest_path = site / "data/site-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["release_facts"].update(version=version, tag=tag)
    load_script(root, "validate_site_manifest").validate_site_manifest(
        manifest, root=root
    )
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    pages.build_site_pages(
        manifest_path=manifest_path,
        providers_output=site / "providers/index.html",
        releases_output=site / "releases/index.html",
    )
    rewrite_installation_versions(site, version)
    # Public docs/example links point to immutable source, including snippets
    # embedded in JS strings. Publishing a package does not promote either
    # independently qualified workflow channel.
    prefix = f"https://github.com/{REPOSITORY}/"
    for path in site.rglob("*.html"):
        content = path.read_text(encoding="utf-8")
        for kind in ("blob", "tree"):
            content = content.replace(
                f"{prefix}{kind}/main/", f"{prefix}{kind}/{source_sha}/"
            )
        content = content.replace(
            ">implemented on main<", ">implemented in this release<"
        )
        banner = (
            f'<p class="release-provenance" style="padding:12px;text-align:center">'
            f'Released docs: <a href="{prefix}releases/tag/{tag}">{tag}</a> · '
            f'<a href="{prefix}tree/{source_sha}">source {source_sha[:12]}</a> · '
            '<a href="/data/release-provenance.json">build provenance</a></p>'
        )
        content = content.replace("</main>", banner + "</main>")
        path.write_text(content, encoding="utf-8")
    validate_installation_versions(site, version)
    provenance = {
        "schema_version": "1.0",
        "repository": REPOSITORY,
        "tag": tag,
        "version": version,
        "source_sha": source_sha,
        "tag_object_sha": tag_sha,
        "release_run_id": run_id,
        "build_run_attempt": attempt,
        "source_docs": f"{prefix}tree/{source_sha}/docs",
        "source_examples": f"{prefix}tree/{source_sha}/examples",
        "workflow_channel": PUBLISHED_WORKFLOW_CHANNEL,
    }
    from jsonschema import Draft202012Validator

    schema = json.loads(
        (site / "schemas/release-provenance.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(provenance)
    (site / "data/release-provenance.json").write_text(
        json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
    )
    (output / "files.json").write_text(
        json.dumps(file_inventory(site), sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )


def verify_bundle(bundle: Path, selection: dict[str, Any]) -> None:
    if set(p.name for p in bundle.iterdir()) != {"site", "files.json"}:
        raise ValueError("unexpected docs bundle entries")
    if any(p.is_symlink() for p in bundle.iterdir()):
        raise ValueError("symlinks are forbidden in release docs")
    site = bundle / "site"
    expected = json.loads((bundle / "files.json").read_text(encoding="utf-8"))
    actual = file_inventory(site)
    if actual != expected or not actual or "index.html" not in actual:
        raise ValueError("release docs file inventory does not match")
    provenance = json.loads(
        (site / "data/release-provenance.json").read_text(encoding="utf-8")
    )
    for key in (
        "schema_version",
        "repository",
        "tag",
        "version",
        "source_sha",
        "tag_object_sha",
        "release_run_id",
    ):
        if provenance.get(key) != selection[key]:
            raise ValueError(f"release docs provenance mismatch: {key}")
    attempt = provenance.get("build_run_attempt")
    # Re-running a failed publisher keeps the earlier successful docs artifact.
    if type(attempt) is not int or not 1 <= attempt <= selection["release_run_attempt"]:
        raise ValueError("release docs build attempt is invalid")
    # The run selection predates artifact retrieval. A stored selection also
    # binds the workflow channel, which must agree with the verified bundle.
    channel = provenance.get("workflow_channel")
    if channel not in RELEASE_WORKFLOW_CHANNELS:
        raise ValueError("invalid release docs workflow channel")
    if "workflow_channel" in selection and selection["workflow_channel"] != channel:
        raise ValueError("release docs provenance mismatch: workflow_channel")
    manifest = json.loads(
        (site / "data/site-manifest.json").read_text(encoding="utf-8")
    )
    if any(manifest["release_facts"][k] != selection[k] for k in ("version", "tag")):
        raise ValueError("site manifest and qualified release disagree")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    builder = sub.add_parser("build")
    builder.add_argument("--root", type=Path, default=Path("."))
    builder.add_argument("--output", type=Path, required=True)
    builder.add_argument("--tag", required=True)
    builder.add_argument("--run-id", type=int, required=True)
    builder.add_argument("--attempt", type=int, required=True)
    select = sub.add_parser("select")
    select.add_argument("--run-id", type=int, required=True)
    select.add_argument("--output", type=Path, required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--bundle", type=Path, required=True)
    verify.add_argument("--selection", type=Path, required=True)
    recheck = sub.add_parser("recheck")
    recheck.add_argument("--selection-json", required=True)
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(
                args.root.resolve(),
                args.output.resolve(),
                args.tag,
                args.run_id,
                args.attempt,
            )
        elif args.command == "select":
            selection = qualify(args.run_id)
            assert_latest(selection)
            args.output.write_text(
                json.dumps(selection, indent=2) + "\n", encoding="utf-8"
            )
            with Path(os.environ["GITHUB_OUTPUT"]).open(
                "a", encoding="utf-8"
            ) as handle:
                handle.write(f"artifact_id={selection['artifact_id']}\n")
                handle.write(
                    f"selection={json.dumps(selection, separators=(',', ':'))}\n"
                )
        else:
            selection = json.loads(
                args.selection_json
                if args.command == "recheck"
                else args.selection.read_text(encoding="utf-8")
            )
            # Re-check the remote cutoff immediately before staging a deployment.
            if qualify(selection["release_run_id"]) != selection:
                raise ValueError("release identity changed during docs qualification")
            assert_latest(selection)
            if args.command == "verify":
                verify_bundle(args.bundle, selection)
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        print(f"release docs failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
