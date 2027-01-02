#!/usr/bin/env python3
"""Prepare reviewed release metadata on main; never create a tag or publish."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import check_release_version as versions
import release_docs as docs
import release_docs_bot as bot
from sync_release_docs import git

TRUSTED_ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ".publication/release-preparation.json"
MARKDOWN_TARGETS = {
    "README.md": ("package-npm-1",),
    "docs/installation.md": ("package-npm-1",),
    "packages/npm/cli/README.md": ("package-npm-1", "package-npm-2"),
    **{
        f"packages/npm/platforms/{name.split('/cli-', 1)[1]}/README.md": (
            "package-npm-1",
        )
        for name in versions.NPM_TARGETS
    },
}
NPM_MANIFESTS = (
    "packages/npm/cli/package.json",
    *(
        f"packages/npm/platforms/{name.split('/cli-', 1)[1]}/package.json"
        for name in versions.NPM_TARGETS
    ),
)
HOSTED_PROJECT = "packages/python/review-sensei-github/pyproject.toml"
PAYLOAD_PATHS = frozenset(
    (
        "pyproject.toml",
        HOSTED_PROJECT,
        "CHANGELOG.md",
        *MARKDOWN_TARGETS,
        *NPM_MANIFESTS,
        "docs/site/data/site-manifest.json",
        "docs/site/providers/index.html",
        "docs/site/releases/index.html",
        *("docs/site/" + path for path in docs.INSTALLATION_TARGETS),
    )
)
ALLOWED_PATHS = PAYLOAD_PATHS | {RECEIPT}
MAX_NOTE_COMMITS = 256
MAX_NOTE_BYTES = 256 * 1024
# Exact job names from ci.yml. The branch-protection aggregate still requires
# every lane. Release admission can attest the Python/platform jobs while npm
# is independently waiting, failing, or absent.
COMPATIBILITY_LANES = (
    ("3.11", "ubuntu-latest", 6),
    ("3.12", "windows-latest", 6),
    ("3.13", "macos-latest", 3),
    ("3.14", "ubuntu-latest", 2),
)
COVERAGE_SHARDS = 2
WORKER_QUALIFICATION_SHARDS = 4
CI_JOBS = frozenset(
    {
        *(
            f"Compatibility (Python {py}, {os_name}, {shard}/{shards})"
            for py, os_name, shards in COMPATIBILITY_LANES
            for shard in range(1, shards + 1)
        ),
        *(
            f"Branch coverage shard ({shard}/{COVERAGE_SHARDS})"
            for shard in range(1, COVERAGE_SHARDS + 1)
        ),
        *(
            f"Cloudflare Worker qualification ({shard}/{WORKER_QUALIFICATION_SHARDS})"
            for shard in range(1, WORKER_QUALIFICATION_SHARDS + 1)
        ),
        "Quality gates",
        "Static quality checks",
        "Schemas and Action pins",
        "Build distributions",
        "Verify distributions outside checkout",
        "Build and verify package",
        "Cloudflare Worker",
        "CodeQL (python)",
        "CodeQL (javascript-typescript)",
    }
)
NPM_CI_JOBS = frozenset(
    {
        "Node launcher and npm package contracts",
        "Linux standalone baseline (linux-arm64-gnu)",
        "Linux standalone baseline (linux-x64-gnu)",
        "Intel macOS standalone ABI and parity",
        "Additional native candidate (darwin-arm64)",
        "Additional native candidate (win32-x64)",
        "Assemble exact candidate npm tarballs",
        *(
            f"Installed candidate launcher and native ({name.removeprefix('@reviewsensei/cli-')})"
            for name in versions.NPM_TARGETS
        ),
    }
)


def inputs(version: str, date: str, sha: str) -> None:
    docs.version_tuple("v" + version)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise ValueError("release date must be YYYY-MM-DD")
    dt.date.fromisoformat(date)
    if not docs.SHA.fullmatch(sha):
        raise ValueError("release source must be an exact commit SHA")


def safe_paths(root: Path) -> None:
    for relative in ALLOWED_PATHS:
        path = root / relative
        for parent in (path, *path.parents):
            if parent == root:
                break
            if parent.is_symlink():
                raise ValueError(f"release preparation path is a symlink: {relative}")
        if relative != RECEIPT and not path.is_file():
            raise ValueError(f"release preparation file is missing: {relative}")


def file_hashes(root: Path) -> dict[str, str]:
    safe_paths(root)
    return {
        path: hashlib.sha256((root / path).read_bytes()).hexdigest()
        for path in sorted(PAYLOAD_PATHS)
    }


def changelog_parts(text: str) -> tuple[str, str, str]:
    headings = list(re.finditer(r"^## [^\n]+$", text, re.MULTILINE))
    if not headings or headings[0].group() != "## Unreleased":
        raise ValueError("changelog must begin with one Unreleased section")
    if sum(item.group() == "## Unreleased" for item in headings) != 1:
        raise ValueError("changelog has ambiguous Unreleased sections")
    first = headings[0]
    end = headings[1].start() if len(headings) > 1 else len(text)
    return text[: first.end()], text[first.end() : end].strip(), text[end:]


def released_notes(text: str, version: str, date: str) -> str:
    headings = list(re.finditer(r"^## [^\n]+$", text, re.MULTILINE))
    matching = [
        i for i, h in enumerate(headings) if h.group().startswith(f"## {version} - ")
    ]
    if len(matching) != 1 or headings[matching[0]].group() != f"## {version} - {date}":
        raise ValueError("release preparation changelog date/heading differs")
    index = matching[0]
    end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
    notes = text[headings[index].end() : end].strip()
    if not notes:
        raise ValueError("release requires reviewed changelog notes")
    return notes


def source_version(root: Path, sha: str) -> str:
    version = tomllib.loads(git(root, "show", f"{sha}:pyproject.toml"))["project"][
        "version"
    ]
    docs.version_tuple("v" + version)
    return version


def history_notes(root: Path, current: str, base: str) -> tuple[str, str, str]:
    """Render commit subjects as data from one exact first-parent release range."""
    tag = "v" + current
    docs.version_tuple(tag)
    if source_version(root, base) != current:
        raise ValueError("automatic notes source version differs from selected history")
    try:
        tag_object = git(root, "rev-parse", "--verify", f"refs/tags/{tag}")
        if git(root, "cat-file", "-t", tag_object) != "tag":
            raise ValueError(
                "automatic notes require an annotated previous release tag"
            )
        previous = git(root, "rev-parse", "--verify", f"{tag_object}^{{commit}}")
        header = git(root, "cat-file", "tag", tag_object).split("\n\n", 1)[0]
        if f"tag {tag}" not in header.splitlines():
            raise ValueError("automatic notes previous tag name differs")
        chain = git(
            root,
            "rev-list",
            "--first-parent",
            f"--max-count={MAX_NOTE_COMMITS + 1}",
            base,
        ).splitlines()
    except subprocess.CalledProcessError:
        raise ValueError(
            "automatic notes require the previous release tag and full history"
        ) from None
    if previous not in chain or source_version(root, previous) != current:
        raise ValueError(
            "automatic notes previous release is outside the bounded main history"
        )
    commits = list(reversed(chain[: chain.index(previous)]))
    if not commits:
        raise ValueError("automatic notes require changes after the previous release")
    prefix = f"https://github.com/{docs.REPOSITORY}"
    lines = [
        f"Changes since [{tag}]({prefix}/releases/tag/{tag}), from "
        f"[{previous}]({prefix}/commit/{previous}) through "
        f"[{base}]({prefix}/commit/{base}).",
        "",
        f"Previous annotated tag object: `{tag_object}`.",
        "",
    ]
    for sha in commits:
        subject = git(root, "show", "-s", "--format=%s", sha)
        if (
            not subject
            or len(subject.encode()) > 2048
            or any(
                ord(character) < 32 or ord(character) == 127 for character in subject
            )
        ):
            raise ValueError(
                "automatic notes require bounded single-line commit subjects"
            )
        # Neither commit messages nor PR titles are executable Markdown/HTML.
        label = re.sub(
            r"([\\`*_{}\[\]()#!|])", r"\\\1", html.escape(subject, quote=False)
        )
        lines.append(f"- {label} ([{sha}]({prefix}/commit/{sha})).")
    notes = "\n".join(lines)
    if len(notes.encode()) > MAX_NOTE_BYTES:
        raise ValueError("automatic release notes exceed the bounded history allowance")
    return notes, tag_object, previous


def qualify_notes_origin(root: Path, version: str, base: str) -> None:
    """Bind automatic notes to the remotely verified immutable previous tag."""
    current = source_version(root, base)
    _, pending, _ = changelog_parts(git(root, "show", f"{base}:CHANGELOG.md"))
    if pending or current == version:
        return
    _, tag_object, previous = history_notes(root, current, base)
    if docs.tag_identity("v" + current) != (tag_object, previous):
        raise ValueError("automatic notes previous release tag identity changed")


def check_site(root: Path) -> None:
    pages = docs.load_script(TRUSTED_ROOT, "build_site_pages")
    pages.check_site_pages(
        root=root,
        manifest_path=root / "docs/site/data/site-manifest.json",
        providers_output=root / "docs/site/providers/index.html",
        releases_output=root / "docs/site/releases/index.html",
    )


def rewrite_marked(path: Path, targets: tuple[str, ...], version: str) -> None:
    text = path.read_text(encoding="utf-8")
    for start, end in reversed(docs.installation_spans(text, targets)):
        snippet = text[start:end]
        if not re.search(r"@reviewsensei/cli@\d+\.\d+\.\d+", snippet):
            raise ValueError("marked package installation target lacks a version")
        snippet = re.sub(
            r"(@reviewsensei/cli@)\d+\.\d+\.\d+",
            lambda match: match[1] + version,
            snippet,
        )
        text = text[:start] + snippet + text[end:]
    path.write_text(text, encoding="utf-8", newline="\n")


def receipt_record(root: Path) -> dict[str, Any]:
    safe_paths(root)
    receipt = json.loads((root / RECEIPT).read_text(encoding="utf-8"))
    if set(receipt) != {
        "schema_version",
        "repository",
        "version",
        "tag",
        "engine_tag",
        "github_version",
        "github_tag",
        "release_date",
        "base_sha",
        "notes_sha256",
        "files",
    }:
        raise ValueError("release preparation receipt fields differ")
    inputs(receipt["version"], receipt["release_date"], receipt["base_sha"])
    if (
        receipt["schema_version"] != "1.0"
        or receipt["repository"] != docs.REPOSITORY
        or receipt["tag"] != "v" + receipt["version"]
        or receipt["engine_tag"] not in {"", receipt["tag"]}
        or not versions.GITHUB_TAG_PATTERN.fullmatch(
            "github-v" + receipt["github_version"]
        )
        or not (
            receipt["github_tag"] == ""
            or receipt["github_tag"] == "github-v" + receipt["github_version"]
        )
        or not isinstance(receipt["files"], dict)
        or set(receipt["files"]) != PAYLOAD_PATHS
        or any(
            not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
            for value in (*receipt["files"].values(), receipt["notes_sha256"])
        )
    ):
        raise ValueError("release preparation receipt identity differs")
    return receipt


def validate_payload(root: Path) -> dict[str, Any]:
    receipt = receipt_record(root)
    if receipt["files"] != file_hashes(root):
        raise ValueError("release preparation payload bytes differ")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    if receipt["engine_tag"]:
        versions.validate_release_tag(receipt["engine_tag"], root)
        notes = released_notes(changelog, receipt["version"], receipt["release_date"])
    else:
        notes = hosted_released_notes(
            changelog, receipt["github_version"], receipt["release_date"]
        )
    if receipt["github_tag"]:
        versions.validate_github_release_tag(receipt["github_tag"], root)
    if receipt["notes_sha256"] != hashlib.sha256(notes.encode()).hexdigest():
        raise ValueError("reviewed release notes differ from preparation receipt")
    manifest = json.loads((root / "docs/site/data/site-manifest.json").read_text())
    if (
        manifest["release_facts"]["version"] != receipt["version"]
        or manifest["release_facts"]["tag"] != receipt["tag"]
        or (
            receipt["engine_tag"]
            and manifest["last_updated"] != receipt["release_date"]
        )
    ):
        raise ValueError("prepared source docs do not match the release")
    check_site(root)
    docs.validate_installation_versions(root / "docs/site", receipt["version"])
    for relative, targets in MARKDOWN_TARGETS.items():
        text = (root / relative).read_text(encoding="utf-8")
        for start, end in docs.installation_spans(text, targets):
            values = re.findall(r"@reviewsensei/cli@(\d+\.\d+\.\d+)", text[start:end])
            if not values or any(value != receipt["version"] for value in values):
                raise ValueError("prepared package/documentation pin differs")
    return receipt


def hosted_released_notes(text: str, version: str, date: str) -> str:
    headings = list(re.finditer(r"^## [^\n]+$", text, re.MULTILINE))
    heading = f"## review-sensei-github {version} - {date}"
    matching = [index for index, item in enumerate(headings) if item.group() == heading]
    if len(matching) != 1:
        raise ValueError("hosted release preparation changelog date/heading differs")
    index = matching[0]
    end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
    notes = text[headings[index].end() : end].strip()
    if not notes:
        raise ValueError("hosted release requires reviewed changelog notes")
    return notes


def rewrite_hosted_project(root: Path, version: str, engine_version: str) -> None:
    path = root / HOSTED_PROJECT
    source = path.read_text(encoding="utf-8")
    updated, count = re.subn(
        r'^version = "[^"\n]+"$',
        f'version = "{version}"',
        source,
        count=1,
        flags=re.MULTILINE,
    )
    if count != 1:
        raise ValueError("hosted project version declaration is ambiguous")
    pinned, pins = re.subn(
        r"review-sensei==\d+\.\d+\.\d+",
        f"review-sensei=={engine_version}",
        updated,
        count=1,
    )
    if pins != 1:
        raise ValueError("hosted project engine pin is ambiguous")
    path.write_text(pinned, encoding="utf-8", newline="\n")


def insert_hosted_release(
    text: str, *, version: str, date: str, notes: str, after_engine: str | None
) -> str:
    heading = f"## review-sensei-github {version} - {date}"
    if re.search(rf"^{re.escape(heading)}$", text, re.MULTILINE):
        raise ValueError("hosted release version already occurs in the changelog")
    block = f"{heading}\n\n{notes}\n\n"
    if after_engine is None:
        prefix, _pending, rest = changelog_parts(text)
        return prefix + "\n\n" + block + rest
    engine_heading = f"## {after_engine} - {date}"
    headings = list(re.finditer(r"^## [^\n]+$", text, re.MULTILINE))
    matches = [item for item in headings if item.group() == engine_heading]
    if len(matches) != 1:
        raise ValueError("engine release heading is missing")
    index = headings.index(matches[0])
    insert_at = headings[index + 1].start() if index + 1 < len(headings) else len(text)
    return text[:insert_at] + block + text[insert_at:]


def hosted_pin_note(engine_version: str) -> str:
    return f"- Pin `review-sensei=={engine_version}`."


def same_version_intent(
    root: Path, version: str, date: str, github_version: str | None
) -> dict[str, Any]:
    """Retain selected publications; equal metadata alone never selects a tag."""
    previous = receipt_record(root)
    if (
        previous["version"] != version
        or previous["release_date"] != date
        or (github_version is not None and previous["github_version"] != github_version)
        or (previous["github_tag"] and github_version is None)
        or not (previous["engine_tag"] or previous["github_tag"])
    ):
        raise ValueError(
            "same-version preparation intent differs; a current version skips that package"
        )
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    notes = (
        released_notes(changelog, version, date)
        if previous["engine_tag"]
        else hosted_released_notes(changelog, previous["github_version"], date)
    )
    if hashlib.sha256(notes.encode()).hexdigest() != previous["notes_sha256"]:
        raise ValueError("same-version preparation reviewed notes differ")
    return previous


def verify_previous_preparation(
    root: Path, base: str, previous: dict[str, Any]
) -> None:
    """Prove an inherited receipt came from a bounded, valid prepared ancestor."""
    chain = git(
        root, "rev-list", "--first-parent", f"--max-count={MAX_NOTE_COMMITS}", base
    ).splitlines()
    # Limit the path query itself to the same inclusive first-parent window.
    parents = git(root, "rev-list", "--parents", "-n", "1", chain[-1]).split()
    revisions = [base, *(["^" + parents[1]] if len(parents) > 1 else [])]
    ancestor = git(
        root, "log", "--first-parent", "-1", "--format=%H", *revisions, "--", RECEIPT
    )
    if ancestor not in chain:
        raise ValueError("previous preparation is outside bounded main history")
    with tempfile.TemporaryDirectory(prefix="verify-preparation-") as temporary:
        checkout = Path(temporary) / "prepared"
        git(root, "worktree", "add", "--detach", str(checkout), ancestor)
        try:
            if verify_commit(checkout, ancestor) != previous:
                raise ValueError("inherited preparation receipt differs")
        finally:
            git(root, "worktree", "remove", "--force", str(checkout))


def generate(
    root: Path,
    version: str,
    date: str,
    base: str,
    github_version: str | None = None,
) -> dict[str, Any]:
    """Render authored notes or exact reviewed-source history without provider calls."""
    inputs(version, date, base)
    safe_paths(root)
    current = versions.project_version(root)
    check_site(root)
    # Validate every reviewed marker before modifying the disposable checkout.
    for relative, targets in MARKDOWN_TARGETS.items():
        text = (root / relative).read_text(encoding="utf-8")
        for start, end in docs.installation_spans(text, targets):
            if not re.search(r"@reviewsensei/cli@\d+\.\d+\.\d+", text[start:end]):
                raise ValueError("marked package installation target lacks a version")
    if docs.version_tuple("v" + version) < docs.version_tuple("v" + current):
        raise ValueError("release preparation cannot decrease the source version")
    current_hosted, _pin = versions.hosted_project(root)
    release_github = False
    if github_version is not None:
        if not versions.GITHUB_TAG_PATTERN.fullmatch("github-v" + github_version):
            raise ValueError("hosted release version must be X.Y.Z")
        if docs.version_tuple("v" + github_version) < docs.version_tuple(
            "v" + current_hosted
        ):
            raise ValueError("hosted release cannot decrease the package version")
        release_github = github_version != current_hosted
    previous = None
    if version == current and not release_github:
        previous = same_version_intent(root, version, date, github_version)
        if not previous["engine_tag"]:
            # Hosted-only retry: retain the existing section and core selection.
            text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
            prefix, pending, rest = changelog_parts(text)
            old_notes = hosted_released_notes(text, previous["github_version"], date)
            notes = (pending + "\n\n" + old_notes).strip() if pending else old_notes
            (root / "CHANGELOG.md").write_text(
                prefix + "\n\n" + rest.replace(old_notes, notes, 1),
                encoding="utf-8",
                newline="\n",
            )
            previous.update(
                base_sha=base,
                notes_sha256=hashlib.sha256(notes.encode()).hexdigest(),
                files=file_hashes(root),
            )
            (root / RECEIPT).write_text(
                json.dumps(previous, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            return validate_payload(root)
    if release_github and version == current:
        return render_hosted_only(
            root, version, date, base, github_version, current_hosted
        )
    text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    prefix, pending, rest = changelog_parts(text)
    if current == version:
        assert previous is not None
        old_notes = released_notes(text, version, date)
        notes = (pending + "\n\n" + old_notes).strip() if pending else old_notes
        rest = rest.replace(old_notes, notes, 1)
    else:
        if re.search(rf"^## {re.escape(version)} - ", rest, re.MULTILINE):
            raise ValueError("release version already occurs in the changelog")
        notes = pending or history_notes(root, current, base)[0]
        rest = f"## {version} - {date}\n\n{notes}\n\n" + rest
    (root / "CHANGELOG.md").write_text(
        prefix + "\n\n" + rest, encoding="utf-8", newline="\n"
    )
    project = root / "pyproject.toml"
    source = project.read_text(encoding="utf-8")
    section = re.search(r"(?ms)^\[project\]\n.*?(?=^\[|\Z)", source)
    if section is None:
        raise ValueError("project metadata section is missing")
    updated, count = re.subn(
        r'^version = "[^"\n]+"$',
        f'version = "{version}"',
        section.group(),
        flags=re.MULTILINE,
    )
    if count != 1:
        raise ValueError("project version declaration is ambiguous")
    project.write_text(
        source[: section.start()] + updated + source[section.end() :],
        encoding="utf-8",
        newline="\n",
    )
    for relative in NPM_MANIFESTS:
        path = root / relative
        value = json.loads(path.read_text(encoding="utf-8"))
        value["version"] = version
        if relative == NPM_MANIFESTS[0]:
            value["optionalDependencies"] = {
                name: version for name in versions.NPM_TARGETS
            }
        path.write_text(
            json.dumps(value, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    for relative, targets in MARKDOWN_TARGETS.items():
        rewrite_marked(root / relative, targets, version)
    manifest_path = root / "docs/site/data/site-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["release_facts"].update(version=version, tag="v" + version)
    manifest["last_updated"] = date
    manifest_path.write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    docs.load_script(TRUSTED_ROOT, "build_site_pages").build_site_pages(
        manifest_path=manifest_path,
        providers_output=root / "docs/site/providers/index.html",
        releases_output=root / "docs/site/releases/index.html",
    )
    docs.rewrite_installation_versions(root / "docs/site", version)
    recorded_github = current_hosted
    github_tag = previous["github_tag"] if previous is not None else ""
    if release_github:
        assert github_version is not None
        changelog = root / "CHANGELOG.md"
        changelog.write_text(
            insert_hosted_release(
                changelog.read_text(encoding="utf-8"),
                version=github_version,
                date=date,
                notes=hosted_pin_note(version),
                after_engine=version,
            ),
            encoding="utf-8",
            newline="\n",
        )
        rewrite_hosted_project(root, github_version, version)
        recorded_github = github_version
        github_tag = "github-v" + github_version
    receipt = {
        "schema_version": "1.0",
        "repository": docs.REPOSITORY,
        "version": version,
        "tag": "v" + version,
        "engine_tag": "v" + version,
        "github_version": recorded_github,
        "github_tag": github_tag,
        "release_date": date,
        "base_sha": base,
        "notes_sha256": hashlib.sha256(notes.encode()).hexdigest(),
        "files": file_hashes(root),
    }
    (root / RECEIPT).parent.mkdir(parents=True, exist_ok=True)
    (root / RECEIPT).write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return validate_payload(root)


def render_hosted_only(
    root: Path,
    version: str,
    date: str,
    base: str,
    github_version: str,
    current_hosted: str,
) -> dict[str, Any]:
    """Prepare a hosted release without bumping or tagging the engine."""

    if docs.version_tuple("v" + version) <= docs.version_tuple(
        "v" + versions.PRE_SEAM_ENGINE
    ):
        raise ValueError(
            "hosted release must pin an engine released with hosted_hooks; "
            f"{versions.PRE_SEAM_ENGINE} predates that seam, so the first hosted "
            "release has to ship with a new engine version"
        )
    if github_version == current_hosted:
        raise ValueError(
            "pass a new engine or hosted version; a current version skips that package"
        )
    text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    _prefix, pending, _rest = changelog_parts(text)
    notes = pending or hosted_pin_note(version)
    if pending and hosted_pin_note(version) not in pending:
        notes = f"{pending}\n{hosted_pin_note(version)}"
    (root / "CHANGELOG.md").write_text(
        insert_hosted_release(
            text,
            version=github_version,
            date=date,
            notes=notes,
            after_engine=None,
        ),
        encoding="utf-8",
        newline="\n",
    )
    rewrite_hosted_project(root, github_version, version)
    notes = hosted_released_notes(
        (root / "CHANGELOG.md").read_text(encoding="utf-8"), github_version, date
    )
    receipt = {
        "schema_version": "1.0",
        "repository": docs.REPOSITORY,
        "version": version,
        "tag": "v" + version,
        "engine_tag": "",
        "github_version": github_version,
        "github_tag": "github-v" + github_version,
        "release_date": date,
        "base_sha": base,
        "notes_sha256": hashlib.sha256(notes.encode()).hexdigest(),
        "files": file_hashes(root),
    }
    (root / RECEIPT).parent.mkdir(parents=True, exist_ok=True)
    (root / RECEIPT).write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return validate_payload(root)


def validate_index(root: Path) -> None:
    changed = set(
        filter(None, git(root, "diff", "--cached", "--name-only", "-z").split("\0"))
    )
    if not changed or RECEIPT not in changed or not changed.issubset(ALLOWED_PATHS):
        raise ValueError("release preparation attempted a non-generated change")
    git(root, "diff", "--cached", "--check")
    for relative in ALLOWED_PATHS:
        entry = git(root, "ls-files", "--stage", "--", relative)
        header, path = entry.split("\t")
        mode, sha, stage = header.split()
        if mode != "100644" or stage != "0" or path != relative:
            raise ValueError("prepared Git index requires exact regular files")
        if git(root, "hash-object", "--no-filters", "--", relative) != sha:
            raise ValueError("Git storage filters changed prepared bytes")


def verify_commit(root: Path, sha: str) -> dict[str, Any]:
    if not docs.SHA.fullmatch(sha) or git(root, "rev-parse", "HEAD") != sha:
        raise ValueError("preparation checkout does not match exact source")
    if git(root, "status", "--porcelain=v1", "--untracked-files=all"):
        raise ValueError("prepared source checkout must be clean")
    receipt = validate_payload(root)
    parents = git(root, "rev-list", "--parents", "-n", "1", sha).split()
    if parents != [sha, receipt["base_sha"]]:
        raise ValueError("preparation commit must have the exact reviewed parent")
    current = source_version(root, receipt["base_sha"])
    _, pending, _ = changelog_parts(
        git(root, "show", f"{receipt['base_sha']}:CHANGELOG.md")
    )
    if not pending and current != receipt["version"]:
        expected = history_notes(root, current, receipt["base_sha"])[0]
        if (
            released_notes(
                (root / "CHANGELOG.md").read_text(encoding="utf-8"),
                receipt["version"],
                receipt["release_date"],
            )
            != expected
        ):
            raise ValueError("automatic release notes differ from exact source history")
    changed = set(
        filter(
            None,
            git(root, "diff", "--name-only", "-z", receipt["base_sha"], sha).split(
                "\0"
            ),
        )
    )
    if RECEIPT not in changed or not changed.issubset(ALLOWED_PATHS):
        raise ValueError("preparation commit changed source outside the allowlist")
    return receipt


def remote_main() -> str:
    sha = docs.api("branches/main")["commit"]["sha"]
    if not docs.SHA.fullmatch(sha):
        raise ValueError("main source identity is invalid")
    return sha


def absent_github(path: str) -> None:
    # Only an actual 404 proves absence; network/auth/rate-limit errors stop.
    result = subprocess.run(
        ["gh", "api", "--include", f"repos/{docs.REPOSITORY}/{path}"],
        capture_output=True,
        text=True,
    )
    status = re.search(r"^HTTP/\S+ (\d{3})", result.stdout, re.MULTILINE)
    if not status or status[1] != "404":
        raise ValueError(
            "release tag/object already exists or absence could not be verified"
        )


def absent_registry(url: str) -> None:
    try:
        with urllib.request.urlopen(url, timeout=15):
            raise ValueError("release version already exists in a package registry")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise ValueError("registry absence could not be verified") from None
    except urllib.error.URLError:
        raise ValueError("registry absence could not be verified") from None


def unused_github(version: str) -> None:
    if not versions.GITHUB_TAG_PATTERN.fullmatch("github-v" + version):
        raise ValueError("hosted release version must be X.Y.Z")
    absent_github(f"git/ref/tags/github-v{version}")
    absent_github(f"releases/tags/github-v{version}")
    absent_registry(f"https://pypi.org/pypi/review-sensei-github/{version}/json")


def unused(version: str) -> None:
    absent_github(f"git/ref/tags/v{version}")
    absent_github(f"releases/tags/v{version}")
    absent_registry(f"https://pypi.org/pypi/review-sensei/{version}/json")


def ci_jobs_ready(run: dict[str, Any], *, npm: bool, active: bool) -> bool:
    """Require the newest execution of every job belonging to this admission."""
    attempt = run["run_attempt"]
    jobs = docs.api_pages(f"actions/runs/{run['id']}/jobs?filter=all", "jobs")
    if attempt > 1 and not any(job.get("run_attempt") == attempt for job in jobs):
        if active:
            return False
        raise ValueError("current CI attempt has no job evidence")
    names = {job["name"] for job in jobs}
    combined = NPM_CI_JOBS | {"Required checks"}
    required = CI_JOBS | combined if npm else CI_JOBS
    if not required.issubset(names):
        if active:
            return False
        raise ValueError("exact-head CI is missing required jobs")
    # Unknown jobs remain blocking. Only explicitly enumerated npm jobs and
    # their combined branch aggregate are independent of a Python release.
    selected = names if npm else names - combined
    for name in selected:
        matches = [job for job in jobs if job["name"] == name]
        attempts = [job.get("run_attempt") for job in matches]
        if any(type(n) is not int or not 1 <= n <= attempt for n in attempts):
            raise ValueError("CI job attempt identity is invalid")
        latest = [job for job in matches if job["run_attempt"] == max(attempts)]
        if len(latest) != 1:
            raise ValueError("latest exact-head CI job identity is ambiguous")
        job = latest[0]
        if active and job.get("status") != "completed":
            return False
        if job.get("status") != "completed" or job.get("conclusion") != "success":
            raise ValueError(f"latest required CI job did not succeed: {name}")
    if active and attempt > 1:
        # An all-jobs retry can expose prior successes before replacement
        # executions have materialized. Use GitHub's current execution view
        # before admitting an in-flight retry.
        effective = docs.api_pages(
            f"actions/runs/{run['id']}/jobs?filter=latest", "jobs"
        )
        effective_names = [
            job["name"]
            for job in effective
            if job["name"] in selected
            and type(job.get("run_attempt")) is int
            and 1 <= job["run_attempt"] <= attempt
            and job.get("status") == "completed"
            and job.get("conclusion") == "success"
        ]
        if (
            not any(j.get("run_attempt") == attempt for j in effective)
            or len(effective_names) != len(selected)
            or set(effective_names) != selected
        ):
            return False
    return True


def ci_once(sha: str, *, npm: bool = False) -> dict[str, Any] | None:
    if not docs.SHA.fullmatch(sha):
        raise ValueError("CI requires exact source SHA")
    query = f"actions/workflows/ci.yml/runs?head_sha={sha}&event=push&branch=main"
    runs = docs.api_pages(query, "workflow_runs")
    if not runs:
        return None
    if any(type(item.get("id")) is not int or item["id"] < 1 for item in runs):
        raise ValueError("invalid CI run identity")
    run = max(runs, key=lambda value: value["id"])
    if (
        run.get("head_sha") != sha
        or run.get("head_branch") != "main"
        or run.get("path") != ".github/workflows/ci.yml"
        or run.get("event") != "push"
        or run.get("repository", {}).get("full_name") != docs.REPOSITORY
        or run.get("head_repository", {}).get("full_name") != docs.REPOSITORY
        or run.get("pull_requests")
    ):
        raise ValueError("CI run does not match the exact main push")
    attempt = run.get("run_attempt")
    if type(attempt) is not int or attempt < 1:
        raise ValueError("CI run attempt identity is invalid")
    active = run.get("status") in {
        "queued",
        "requested",
        "waiting",
        "pending",
        "in_progress",
    }
    if active:
        if run.get("conclusion") is not None:
            raise ValueError("active CI run has an unexpected conclusion")
        if npm or run["status"] != "in_progress":
            return None
    elif run.get("status") != "completed" or run.get("conclusion") not in (
        {"success"} if npm else {"success", "failure"}
    ):
        raise ValueError("exact-head CI failed; repair/retry CI without tagging")

    if not ci_jobs_ready(run, npm=npm, active=active):
        return None
    fresh = docs.api(f"actions/runs/{run['id']}")
    # An independent npm job may finish between reads on the same attempt.
    finished = (
        active
        and fresh.get("status") == "completed"
        and fresh.get("conclusion") in {"success", "failure"}
    )
    if (
        not finished
        and (fresh.get("status"), fresh.get("conclusion"))
        != (run.get("status"), run.get("conclusion"))
    ) or any(
        fresh.get(key) != run.get(key)
        for key in (
            "id",
            "head_sha",
            "head_branch",
            "path",
            "event",
            "repository",
            "head_repository",
            "pull_requests",
            "run_attempt",
        )
    ):
        raise ValueError("CI advanced during qualification; retry the check")
    if finished:
        # The terminal inventory can include jobs created after our active read.
        # Reapply the same positive contract before accepting its conclusion.
        ci_jobs_ready(fresh, npm=npm, active=False)
    latest_runs = docs.api_pages(query, "workflow_runs")
    latest = max(latest_runs, key=lambda item: item["id"], default={})
    if (latest.get("id"), latest.get("run_attempt")) != (run["id"], attempt):
        raise ValueError("CI advanced during qualification; retry the check")
    return fresh


def workflow_context() -> None:
    if (
        os.environ.get("GITHUB_REPOSITORY") != docs.REPOSITORY
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
        or os.environ.get("GITHUB_ACTOR") != "malsabbagh"
        or os.environ.get("GITHUB_TRIGGERING_ACTOR") != "malsabbagh"
    ):
        raise ValueError(
            "preparation requires an owner dispatch/rerun from public main"
        )


def prepare(
    root: Path,
    version: str,
    date: str,
    base: str,
    github_version: str | None = None,
) -> str:
    inputs(version, date, base)
    workflow_context()
    if (
        git(root, "remote", "get-url", "origin").removesuffix(".git")
        != f"https://github.com/{docs.REPOSITORY}"
    ):
        raise ValueError("preparation origin must be the fixed release repository")
    committer = bot.check(
        os.environ.get("RELEASE_DOCS_APP_ID", ""),
        os.environ.get("RELEASE_DOCS_APP_SLUG", ""),
    )
    release_engine = version != source_version(root, base)
    current_hosted = tomllib.loads(git(root, "show", f"{base}:{HOSTED_PROJECT}"))[
        "project"
    ]["version"]
    release_github = github_version is not None and github_version != current_hosted
    with tempfile.TemporaryDirectory(prefix="prepare-release-") as temporary:
        checkout = Path(temporary) / "main"
        git(root, "fetch", "--no-tags", "origin", "refs/heads/main")
        observed = git(root, "rev-parse", "FETCH_HEAD")
        if observed != remote_main():
            raise ValueError(
                "main advanced during fetch; dispatch again from fresh main"
            )
        git(root, "worktree", "add", "--detach", str(checkout), observed)
        try:
            if git(checkout, "status", "--porcelain=v1", "--untracked-files=all"):
                raise ValueError("preparation checkout must be clean")
            if version == versions.project_version(checkout) and (
                github_version is None
                or github_version == versions.hosted_project(checkout)[0]
            ):
                previous_intent = same_version_intent(
                    checkout, version, date, github_version
                )
                verify_previous_preparation(checkout, observed, previous_intent)
                release_engine = bool(previous_intent["engine_tag"])
                release_github = bool(previous_intent["github_tag"])
            if release_engine:
                unused(version)
            if release_github:
                assert github_version is not None
                unused_github(github_version)
            if (checkout / RECEIPT).exists():
                try:
                    previous = verify_commit(checkout, observed)
                except ValueError:
                    previous = None
                if previous and previous["version"] == version:
                    if (
                        previous["release_date"] != date
                        or base not in {observed, previous["base_sha"]}
                        or (
                            github_version is not None
                            and previous["github_version"] != github_version
                        )
                    ):
                        raise ValueError("same-version preparation intent differs")
                    return observed
            if observed != base:
                raise ValueError(
                    "reviewed main advanced; select fresh source before preparing"
                )
            if ci_once(base) is None:
                raise ValueError("reviewed main CI is not terminal success")
            qualify_notes_origin(checkout, version, base)
            generate(checkout, version, date, base, github_version)
            git(checkout, "add", "--", *sorted(ALLOWED_PATHS))
            validate_index(checkout)
            if release_github and not release_engine:
                message = f"release: prepare github-v{github_version}"
            elif release_github:
                message = f"release: prepare v{version} and github-v{github_version}"
            else:
                message = f"release: prepare v{version}"
            git(
                checkout,
                "-c",
                f"user.name={committer['name']}",
                "-c",
                f"user.email={committer['email']}",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-s",
                "-m",
                message,
            )
            sha = git(checkout, "rev-parse", "HEAD")
            verify_commit(checkout, sha)
            if release_engine:
                unused(version)
            if release_github:
                assert github_version is not None
                unused_github(github_version)
            if remote_main() != base or ci_once(base) is None:
                raise ValueError(
                    "reviewed main/CI advanced before push; dispatch again"
                )
            qualify_notes_origin(checkout, version, base)
            if (
                bot.check(
                    os.environ.get("RELEASE_DOCS_APP_ID", ""),
                    os.environ.get("RELEASE_DOCS_APP_SLUG", ""),
                )
                != committer
            ):
                raise ValueError("release App identity changed before push")
            result = subprocess.run(
                [
                    "git",
                    "-C",
                    str(checkout),
                    "-c",
                    "credential.helper=",
                    "-c",
                    "credential.helper=!gh auth git-credential",
                    "push",
                    "origin",
                    "HEAD:refs/heads/main",
                ],
                capture_output=True,
                text=True,
            )
            # A dropped response may follow a successful push. Reconcile only
            # this exact commit; never force or regenerate on a different main.
            if result.returncode and remote_main() != sha:
                raise ValueError("non-force release push failed; inspect fresh main")
            if remote_main() != sha:
                raise ValueError(
                    "main advanced after preparation; requalify fresh source"
                )
            return sha
        finally:
            git(root, "worktree", "remove", "--force", str(checkout))


def wait_ci(
    root: Path, sha: str, timeout: int, version: str | None, date: str | None
) -> dict[str, Any]:
    if not 1 <= timeout <= 3600:
        raise ValueError("CI timeout must be between 1 and 3600 seconds")
    deadline = time.monotonic() + timeout
    while True:
        if remote_main() != sha:
            raise ValueError(
                "main advanced; dispatch preparation again from the selected new source"
            )
        run = ci_once(sha)
        if run is not None:
            break
        if time.monotonic() >= deadline:
            raise ValueError(
                "exact-head CI timed out; retry preparation without tagging"
            )
        time.sleep(min(15, max(0, deadline - time.monotonic())))
    if version is not None:
        if date is None:
            raise ValueError("prepared CI requires release date")
        inputs(version, date, sha)
        with tempfile.TemporaryDirectory(prefix="qualify-preparation-") as temporary:
            checkout = Path(temporary) / "main"
            git(root, "fetch", "--no-tags", "origin", "refs/heads/main")
            if git(root, "rev-parse", "FETCH_HEAD") != sha:
                raise ValueError("prepared main advanced during CI qualification")
            git(root, "worktree", "add", "--detach", str(checkout), sha)
            try:
                receipt = verify_commit(checkout, sha)
                if receipt["version"] != version or receipt["release_date"] != date:
                    raise ValueError("qualified release preparation intent differs")
                if not receipt["engine_tag"] and not receipt["github_tag"]:
                    raise ValueError("prepared handoff selects no new publication")
                if receipt["engine_tag"]:
                    unused(receipt["version"])
                if receipt["github_tag"]:
                    unused_github(receipt["github_version"])
                qualify_notes_origin(checkout, version, receipt["base_sha"])
            finally:
                git(root, "worktree", "remove", "--force", str(checkout))
        if remote_main() != sha or ci_once(sha) is None:
            raise ValueError("prepared main/CI advanced before signed-tag handoff")
    return run


def qualify_tag(root: Path, tag: str, *, npm: bool = False) -> None:
    tag_object, sha = docs.tag_identity(tag)
    if (
        git(root, "rev-parse", "HEAD") != sha
        or os.environ.get("GITHUB_SHA") != sha
        or git(root, "rev-parse", f"refs/tags/{tag}") != tag_object
    ):
        raise ValueError("tag/event/local source identities differ")
    receipt = verify_commit(root, sha)
    if receipt["tag"] != tag:
        raise ValueError("signed tag differs from the prepared version")
    if docs.api(f"compare/{sha}...main").get("status") not in {"ahead", "identical"}:
        raise ValueError("prepared tag source must be on main")
    # The signed tag can arrive while the asynchronous native candidate is
    # still building. Only the npm lane waits for full engineering CI.
    deadline = time.monotonic() + 3600
    while ci_once(sha, npm=npm) is None:
        if not npm or time.monotonic() >= deadline:
            raise ValueError("tagged preparation lacks successful required CI jobs")
        time.sleep(min(15, max(0, deadline - time.monotonic())))
    if docs.tag_identity(tag) != (tag_object, sha):
        raise ValueError("release tag identity changed during qualification")


def prepare_github(root: Path) -> dict[str, str]:
    """Report the hosted release identity without tagging or publishing.

    The operator signs ``github-vX.Y.Z`` only after registering the PyPI
    project and the ``pypi-github`` Trusted Publisher. This command does not
    create that tag.
    """

    import tomllib

    def _load(path: Path) -> dict[str, Any]:
        with path.open("rb") as handle:
            project = tomllib.load(handle).get("project", {})
        if not isinstance(project, dict):
            raise ValueError("project metadata is invalid")
        return project

    engine = _load(root / "pyproject.toml")
    hosted = _load(
        root / "packages" / "python" / "review-sensei-github" / "pyproject.toml"
    )
    engine_version = engine.get("version")
    hosted_version = hosted.get("version")
    dependencies = hosted.get("dependencies")
    if not isinstance(engine_version, str) or not isinstance(hosted_version, str):
        raise ValueError("release versions are missing")
    if (
        not isinstance(dependencies, list)
        or f"review-sensei=={engine_version}" not in dependencies
    ):
        raise ValueError("review-sensei-github does not pin the current engine")
    return {
        "engine_version": engine_version,
        "github_version": hosted_version,
        "tag": f"github-v{hosted_version}",
        "environment": "pypi-github",
        "tag_created": "false",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("render", "prepare"):
        item = sub.add_parser(name)
        item.add_argument("--root", type=Path, default=TRUSTED_ROOT)
        item.add_argument("--version", required=True)
        item.add_argument("--date", required=True)
        item.add_argument("--base-sha", required=True)
        item.add_argument("--github-version")
    item = sub.add_parser("wait-ci")
    item.add_argument("--sha", required=True)
    item.add_argument("--version")
    item.add_argument("--date")
    item.add_argument("--timeout", type=int, default=3600)
    item = sub.add_parser("qualify-tag")
    item.add_argument("--tag", required=True)
    item = sub.add_parser("prepare-github")
    item.add_argument("--root", type=Path, default=TRUSTED_ROOT)
    args = parser.parse_args()
    try:
        if args.command == "render":
            generate(
                args.root.resolve(),
                args.version,
                args.date,
                args.base_sha,
                args.github_version,
            )
            print("Rendered local release candidate; no network, tag or publication")
        elif args.command == "prepare":
            sha = prepare(
                args.root.resolve(),
                args.version,
                args.date,
                args.base_sha,
                args.github_version,
            )
            output = os.environ.get("GITHUB_OUTPUT")
            if output:
                with Path(output).open("a", encoding="utf-8") as handle:
                    handle.write(f"source_sha={sha}\n")
            print(
                json.dumps(
                    {"source_sha": sha, "version": args.version, "tag_created": False}
                )
            )
        elif args.command == "wait-ci":
            run = wait_ci(TRUSTED_ROOT, args.sha, args.timeout, args.version, args.date)
            print(
                f"Exact source {args.sha}: required Python and platform jobs passed in CI {run['id']} (whole run: {run['status']}/{run['conclusion']})."
            )
            summary = os.environ.get("GITHUB_STEP_SUMMARY")
            if args.version and summary:
                with Path(summary).open("a", encoding="utf-8") as handle:
                    handle.write(
                        f"## Prepared v{args.version}\n\nSource: `{args.sha}`. "
                        f"[Required Python and platform CI jobs](https://github.com/{docs.REPOSITORY}/actions/runs/{run['id']}) passed (whole run: {run['status']}/{run['conclusion']}).\n\n"
                        "This qualification created no tag or package. Complete "
                        "readers-first qualification before signing. With `sign_tag=true`, "
                        "the separate job signs this exact source using only the dedicated "
                        "release GPG key. Otherwise retain this SHA for the authorized "
                        "local signing handoff. Never place a personal SSH key in Actions.\n\n"
                        "Hold if main/CI advances or this tag exists. Release builds "
                        "Python/npm from this exact signed source. Channel/Worker changes remain separate.\n"
                    )
        elif args.command == "prepare-github":
            print(json.dumps(prepare_github(args.root.resolve())))
        elif args.command == "qualify-tag":
            qualify_tag(TRUSTED_ROOT, args.tag)
            print("Signed tag, generated source receipt and exact-head CI qualified")
        else:
            raise ValueError("unknown release command")
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError):
        # Do not expose captured subprocess output or network response bodies.
        # ValueError messages in this helper contain only validated public data.
        exc = sys.exc_info()[1]
        detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        print(f"release preparation stopped: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
