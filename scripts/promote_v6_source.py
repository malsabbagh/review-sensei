#!/usr/bin/env python3
"""Admit exact protected-main CI and advance only the signed bare v6 source tag."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any

import major_tag_gate as gate
import prepare_release as prep
import qualify_v6_candidate
import release_docs as docs
import release_docs_bot as bot
import sign_release as signer
from qualify_published_cli import ENGINE, HOSTED_MANIFEST, exact_version, hosted_version

REPO_ID = 1336322077
CI_ID = 337032349
CI_PATH = ".github/workflows/ci.yml"
WORKFLOW_REF = (
    f"{docs.REPOSITORY}/.github/workflows/promote-v6-source.yml@refs/heads/main"
)
REPOSITORY_URL = f"https://github.com/{docs.REPOSITORY}.git"
TAG = "v6"
TAG_REF = "refs/tags/v6"
ACTIVATE = "V6_SOURCE_AUTO_PROMOTION"
MAX_EVENT_BYTES = 2 * 1024 * 1024
CORE_MANIFEST = "pyproject.toml"
WORKFLOW_SURFACE = frozenset(
    {
        ".github/workflows/review-sensei-review.yml",
        ".github/workflows/review-sensei-v6.yml",
    }
)
SURFACE = WORKFLOW_SURFACE | {CORE_MANIFEST, HOSTED_MANIFEST}


class Refused(ValueError):
    """Public fixed failure label, never raw remote metadata or secrets."""


@dataclass(frozen=True)
class SourceRun:
    source: str
    run_id: int
    run_attempt: int


def _repository(repository: Any) -> bool:
    return (
        isinstance(repository, dict)
        and repository.get("full_name") == docs.REPOSITORY
        and repository.get("id") == REPO_ID
    )


def ci_identity(run: dict[str, Any]) -> SourceRun:
    if (
        run.get("workflow_id") != CI_ID
        or run.get("path") != CI_PATH
        or run.get("event") != "push"
        or run.get("head_branch") != "main"
        or not _repository(run.get("repository"))
        or not _repository(run.get("head_repository"))
        or run.get("pull_requests") != []
        or run.get("status") != "completed"
        or run.get("conclusion") != "success"
        or type(run.get("id")) is not int
        or run["id"] < 1
        or type(run.get("run_attempt")) is not int
        or run["run_attempt"] < 1
    ):
        raise Refused("the source run is not a successful canonical main push CI")
    return SourceRun(gate.sha(run.get("head_sha")), run["id"], run["run_attempt"])


def event_identity(event: dict[str, Any], env: dict[str, str]) -> SourceRun:
    repository = event.get("repository")
    workflow = event.get("workflow")
    run = event.get("workflow_run")
    if (
        env.get("GITHUB_EVENT_NAME") != "workflow_run"
        or env.get("GITHUB_REPOSITORY") != docs.REPOSITORY
        or env.get("GITHUB_REPOSITORY_ID") != str(REPO_ID)
        or env.get("GITHUB_REF") != "refs/heads/main"
        or env.get("GITHUB_WORKFLOW_REF") != WORKFLOW_REF
        or env.get("GITHUB_RUN_ATTEMPT") != "1"
        or event.get("action") != "completed"
        or not _repository(repository)
        or repository.get("default_branch") != "main"
        or not isinstance(workflow, dict)
        or workflow.get("id") != CI_ID
        or workflow.get("path") != CI_PATH
        or not isinstance(run, dict)
    ):
        raise Refused("unsupported bare v6 promotion event")
    source = ci_identity(run)
    if source.source != env.get("GITHUB_SHA") or source.source != env.get(
        "GITHUB_WORKFLOW_SHA"
    ):
        raise Refused("CI did not complete for this protected workflow revision")
    return source


def load_event(env: dict[str, str]) -> SourceRun:
    with Path(env["GITHUB_EVENT_PATH"]).open("rb") as handle:
        data = handle.read(MAX_EVENT_BYTES + 1)
    if len(data) > MAX_EVENT_BYTES:
        raise Refused("promotion event exceeds its input limit")
    event = json.loads(data)
    if not isinstance(event, dict):
        raise Refused("promotion event is invalid")
    return event_identity(event, env)


def protected_main(source: str) -> None:
    branch = docs.api("branches/main")
    if (
        branch.get("name") != "main"
        or branch.get("protected") is not True
        or (branch.get("commit") or {}).get("sha") != source
    ):
        raise Refused("protected main no longer matches the qualified source")


def require_exact_ci(selected: SourceRun) -> dict[str, Any]:
    run = prep.ci_once(selected.source, npm=True)
    if run is None or ci_identity(run) != selected:
        raise Refused("the exact completed full CI attempt is no longer current")
    return run


def surface_files(source: str) -> dict[str, bytes]:
    return {path: gate.source_file(source, path) for path in sorted(SURFACE)}


def manifest_versions(files: dict[str, bytes]) -> tuple[str, str]:
    try:
        core = tomllib.loads(files[CORE_MANIFEST].decode("utf-8"))["project"]
        if core["name"] != ENGINE:
            raise ValueError("unexpected engine project")
        version = exact_version(core["version"])
        return version, hosted_version(files[HOSTED_MANIFEST].decode("utf-8"), version)
    except (argparse.ArgumentTypeError, KeyError, TypeError, ValueError) as exc:
        raise Refused(
            "bare v6 candidate requires a valid matched Python package pair"
        ) from exc


def replace_release_value(raw: bytes, old: str, new: str) -> bytes:
    if old == new:
        return raw
    before = old.encode("utf-8")
    if raw.count(before) != 1:
        raise Refused("ambiguous release field; qualify the manual cutover")
    return raw.replace(before, new.encode("utf-8"), 1)


def require_automatic_surface(
    previous: str, candidate: str, *, receipt_hashes: dict[str, str] | None = None
) -> None:
    current = surface_files(candidate)
    if receipt_hashes is not None and receipt_hashes != {
        path: sha256(raw).hexdigest() for path, raw in current.items()
    }:
        raise Refused("the bare v6 candidate receipt does not bind the exact surface")
    prior = surface_files(previous)
    if any(current[path] != prior[path] for path in WORKFLOW_SURFACE):
        raise Refused("caller or callable changed; qualify the manual cutover")

    # Only permit the exact manifest edits made by ordinary Release Marshal
    # preparation. Do not admit changed dependency declarations, build
    # backends, entry points or executable workflow steps on the basis of CI.
    old_core, old_hosted = manifest_versions(prior)
    new_core, new_hosted = manifest_versions(current)
    expected_core = replace_release_value(
        prior[CORE_MANIFEST],
        f'\nversion = "{old_core}"\n',
        f'\nversion = "{new_core}"\n',
    )
    expected_hosted = replace_release_value(
        prior[HOSTED_MANIFEST],
        f'\nversion = "{old_hosted}"\n',
        f'\nversion = "{new_hosted}"\n',
    )
    expected_hosted = replace_release_value(
        expected_hosted, f'"{ENGINE}=={old_core}"', f'"{ENGINE}=={new_core}"'
    )
    if (current[CORE_MANIFEST], current[HOSTED_MANIFEST]) != (
        expected_core,
        expected_hosted,
    ):
        raise Refused("non-version package manifest change; qualify the manual cutover")


def verify_forward(previous: str, source: str) -> None:
    compare = docs.api(f"compare/{gate.sha(previous)}...{gate.sha(source)}?per_page=1")
    if (
        compare.get("status") != "ahead"
        or compare.get("behind_by") != 0
        or type(compare.get("ahead_by")) is not int
        or compare["ahead_by"] < 1
        or (compare.get("base_commit") or {}).get("sha") != previous
        or (compare.get("merge_base_commit") or {}).get("sha") != previous
    ):
        raise Refused("automatic bare v6 promotion cannot replace unrelated history")


def require_lease(old: str, previous: str) -> None:
    if gate.signed_major(TAG) != (old, previous):
        raise Refused("the original signed bare v6 lease changed")


def admit(selected: SourceRun, output: Path) -> dict[str, Any]:
    protected_main(selected.source)
    require_exact_ci(selected)
    old, previous = gate.signed_major(TAG)
    if previous == selected.source:
        return {**asdict(selected), "eligible": False, "status": "already-current"}
    verify_forward(previous, selected.source)
    receipt = qualify_v6_candidate.qualify(selected.source, old, output)
    ci = receipt["installed_ci"]
    candidate_hashes = receipt["source_data_sha256"]
    if (
        receipt.get("status") != "PASS"
        or receipt.get("channel") != TAG
        or receipt.get("mode") != "v6-candidate"
        or receipt.get("source_sha") != selected.source
        or receipt.get("tag_object") != old
        or receipt.get("previous_source_sha") != previous
        or (ci["run_id"], ci["attempt"]) != (selected.run_id, selected.run_attempt)
        or set(candidate_hashes) != SURFACE
    ):
        raise Refused("the bare v6 candidate receipt does not bind the exact run")
    require_automatic_surface(
        previous, selected.source, receipt_hashes=candidate_hashes
    )
    require_lease(old, previous)
    protected_main(selected.source)
    return {
        **asdict(selected),
        "eligible": True,
        "status": "qualified",
        "old_object": old,
        "old_source": previous,
    }


def leased_push(root: Path, tag_object: str, old: str, env: dict[str, str]) -> None:
    """One ref, one attempt. Caller always reconciles the exact signed readback."""
    tag_object, old = gate.sha(tag_object), gate.sha(old)
    if old == tag_object or "0" * 40 in {old, tag_object}:
        raise Refused("bare v6 requires a new object and its existing signed lease")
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
                "--no-follow-tags",
                f"--force-with-lease={TAG_REF}:{old}",
                REPOSITORY_URL,
                f"{tag_object}:{TAG_REF}",
            ],
            env={**env, "GIT_TERMINAL_PROMPT": "0", "GH_HOST": "github.com"},
            capture_output=True,
            timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError):
        # A lost push result is not permission to push again or roll back.
        pass


def promote(
    root: Path,
    selected: SourceRun,
    old: str,
    previous: str,
    environ: dict[str, str],
    *,
    signing_secrets: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    if environ.get(ACTIVATE) != "true":
        raise Refused("automatic bare v6 promotion is disabled")
    if signer.git(root, "rev-parse", "HEAD^{commit}") != selected.source or signer.git(
        root, "remote", "get-url", "origin"
    ).removesuffix(".git") != REPOSITORY_URL.removesuffix(".git"):
        raise Refused("the trusted signing checkout is not the exact source")
    old, previous = gate.sha(old), gate.sha(previous)
    run = require_exact_ci(selected)
    observed = gate.signed_major(TAG)
    if observed[1] == selected.source:
        protected_main(selected.source)
        return {
            **asdict(selected),
            "status": "already-current",
            "tag_object": observed[0],
        }
    if observed != (old, previous):
        raise Refused("the original signed bare v6 lease changed")
    verify_forward(previous, selected.source)
    # The preflight job is useful for refusing bad events before key access,
    # but its outputs alone cannot authorize the current promotion.
    qualify_v6_candidate.installed_entry_smoke(run, selected.source)
    require_automatic_surface(previous, selected.source)
    protected_main(selected.source)

    app_id = environ.get("RELEASE_DOCS_APP_ID", "")
    app_slug = environ.get("RELEASE_DOCS_APP_SLUG", "")
    fingerprint, email = signer.signing_identity()
    bot.check(app_id, app_slug)
    signer.registered_identity(fingerprint, email)
    with signer.local_signed_tags(
        root,
        selected.source,
        [(TAG, f"ReviewSensei v6 source {selected.source}")],
        fingerprint,
        email,
        signing_secrets={} if signing_secrets is None else signing_secrets,
    ) as (child_env, tags):
        if len(tags) != 1 or tags[0][0] != TAG:
            raise Refused("the local signer returned an unexpected tag")
        tag_object = gate.sha(tags[0][1])
        # All authority is refreshed after signing; current-main is the last
        # remote read before the old-object leased write.
        bot.check(app_id, app_slug)
        signer.registered_identity(fingerprint, email)
        require_exact_ci(selected)
        require_lease(old, previous)
        protected_main(selected.source)
        leased_push(root, tag_object, old, child_env)
        if gate.signed_major(TAG) != (tag_object, selected.source):
            raise Refused(
                "bare v6 did not read back as the exact signed promoted object"
            )
    return {**asdict(selected), "status": "promoted", "tag_object": tag_object}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    preflight = commands.add_parser("admit")
    preflight.add_argument("--output", required=True, type=Path)
    publish = commands.add_parser("promote")
    publish.add_argument("--root", required=True, type=Path)
    publish.add_argument("--old-object", required=True)
    publish.add_argument("--old-source", required=True)
    args = parser.parse_args()
    # GitHub provides these to the signing step. Keep them out of every
    # incidental Git/gh subprocess, including authority checks before signing.
    signing_secrets = {
        key: os.environ.pop(key, "") for key in signer.SIGNING_SECRET_NAMES
    }
    env = dict(os.environ)
    try:
        selected = load_event(env)
        if args.command == "admit":
            result = admit(selected, args.output)
            eligible = result["eligible"]
            with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as handle:
                handle.write(f"eligible={str(eligible).lower()}\n")
                if eligible:
                    handle.write(f"old_object={result['old_object']}\n")
                    handle.write(f"old_source={result['old_source']}\n")
        else:
            result = promote(
                args.root.resolve(),
                selected,
                args.old_object,
                args.old_source,
                env,
                signing_secrets=signing_secrets,
            )
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as exc:
        reason = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        print(f"bare v6 promotion held: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
