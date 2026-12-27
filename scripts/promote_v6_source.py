#!/usr/bin/env python3
"""Admit exact protected-main CI and advance only the signed bare v6 source tag."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import tomllib
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from typing import Any

import major_tag_gate as gate
import prepare_release as prep
import qualify_v6_candidate
import release_docs as docs
import release_docs_bot as bot
import sign_release as signer
import v6_workflow_compatibility as compatibility
from qualify_published_cli import (
    ENGINE,
    HOSTED,
    HOSTED_MANIFEST,
    exact_version,
    require_hosted_pin,
)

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
WORKFLOW_SURFACE = frozenset({compatibility.CALLER, compatibility.CALLABLE})
SURFACE = WORKFLOW_SURFACE | {CORE_MANIFEST, HOSTED_MANIFEST}


class Refused(ValueError):
    """Public fixed failure label, never raw remote metadata or secrets."""


class WorkflowHold(Refused):
    def __init__(self, status: str, paths: list[str]):
        self.status = status
        self.paths = paths
        super().__init__(f"{status}; qualify the manual cutover")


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


def manifest_without_release_fields(
    files: dict[str, bytes],
) -> dict[str, dict[str, Any]]:
    """Mask only verified release fields; leave all other TOML data in place."""
    try:
        manifests = {
            path: tomllib.loads(files[path].decode("utf-8"), parse_float=Decimal)
            for path in (CORE_MANIFEST, HOSTED_MANIFEST)
        }
        core = manifests[CORE_MANIFEST]["project"]
        hosted = manifests[HOSTED_MANIFEST]["project"]
        if (core["name"], hosted["name"]) != (ENGINE, HOSTED):
            raise ValueError("unexpected distribution name")
        version = exact_version(core.pop("version"))
        exact_version(hosted.pop("version"))
        dependencies = hosted["dependencies"]
        if not isinstance(dependencies, list) or any(
            not isinstance(dependency, str) for dependency in dependencies
        ):
            raise ValueError("invalid hosted dependencies")
        require_hosted_pin(dependencies, version)
        # TOML cannot contain None: mask the exact pin without dropping its slot
        # or overlooking a change to the remaining entries.
        dependencies[dependencies.index(f"{ENGINE}=={version}")] = None
        return manifests
    except (argparse.ArgumentTypeError, KeyError, TypeError, ValueError) as exc:
        raise Refused(
            "bare v6 candidate requires a valid matched Python package pair"
        ) from exc


def same_manifest_values(prior: Any, current: Any) -> bool:
    if type(prior) is not type(current):
        return False
    if isinstance(prior, dict):
        return prior.keys() == current.keys() and all(
            same_manifest_values(value, current[key]) for key, value in prior.items()
        )
    if isinstance(prior, list):
        return len(prior) == len(current) and all(
            same_manifest_values(old, new)
            for old, new in zip(prior, current, strict=True)
        )
    if isinstance(prior, Decimal):
        # Compare without floating-point rounding or NaN equality.
        return prior.as_tuple() == current.as_tuple()
    # TOML date/time values are not needed for the current manifests. Do not
    # guess equivalence for unfamiliar scalar types in a changed manifest.
    return (prior is None or isinstance(prior, (str, bool, int))) and prior == current


def require_automatic_surface(
    previous: str, candidate: str, *, diagnose: bool = False
) -> tuple[dict[str, str], dict[str, str]]:
    current = surface_files(candidate)
    prior = surface_files(previous)
    proofs = {}
    unresolved = []
    status = "workflow-compatibility-unproven"
    for path in sorted(WORKFLOW_SURFACE):
        proof = compatibility.prove(path, prior[path], current[path])
        if diagnose and proof != "unchanged":
            # Only the read-only admission job uses the pinned YAML
            # parser. The signer independently requires the lexical proof.
            from major_tag_surface import workflow_data, yaml

            try:
                old, new = (
                    workflow_data(files[path].decode("utf-8"))
                    for files in (prior, current)
                )
            except (ValueError, yaml.YAMLError):
                proof = None
                status = "workflow-contract-analysis-unavailable"
            else:
                if proof is not None and not compatibility.parsed_proof_matches(
                    proof, old, new
                ):
                    proof = None
                    status = "workflow-contract-analysis-unavailable"
                elif (
                    proof is None
                    and path == compatibility.CALLABLE
                    and compatibility.proven_incompatible(old, new)
                ):
                    status = "workflow-contract-incompatible"
        if proof is None:
            unresolved.append(path)
        else:
            proofs[path] = proof
    if unresolved:
        raise WorkflowHold(status, unresolved)

    # The signer does not execute candidate workflows or load build packages.
    prior_manifests = manifest_without_release_fields(prior)
    current_manifests = manifest_without_release_fields(current)
    if any(
        prior[path] != current[path]
        and not same_manifest_values(prior_manifests[path], current_manifests[path])
        for path in prior_manifests
    ):
        raise Refused("non-version package manifest change; qualify the manual cutover")
    return proofs, {path: sha256(raw).hexdigest() for path, raw in current.items()}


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
    proofs, expected_hashes = require_automatic_surface(
        previous, selected.source, diagnose=True
    )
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
    if candidate_hashes != expected_hashes:
        raise Refused("the bare v6 candidate receipt does not bind the exact surface")
    require_lease(old, previous)
    protected_main(selected.source)
    return {
        **asdict(selected),
        "eligible": True,
        "status": "qualified",
        "workflow_compatibility": proofs,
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
    proofs, _ = require_automatic_surface(previous, selected.source)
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
        observed = gate.signed_major(TAG)

    # Recheck only the exact pre-push pair, after the signer has cleaned up.
    # Never repeat the write or wait through a competing update.
    for _ in range(2):
        if observed != (old, previous):
            break
        time.sleep(15)
        protected_main(selected.source)
        observed = gate.signed_major(TAG)
    if observed == (old, previous):
        raise Refused(
            "bare v6 still reports the previous signed object after three reads"
        )
    if observed != (tag_object, selected.source):
        raise Refused("bare v6 did not read back as the exact signed promoted object")
    return {
        **asdict(selected),
        "status": "promoted",
        "tag_object": tag_object,
        "workflow_compatibility": proofs,
    }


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
    except WorkflowHold as exc:
        # Public, bounded diagnosis. A hold is still a failed admission and
        # cannot yield a signer lease or authorize an automatic retry.
        result = {
            **asdict(selected),
            "status": exc.status,
            "workflow_paths": exc.paths,
        }
        print(json.dumps(result, sort_keys=True))
        print(f"bare v6 promotion held: {exc}", file=sys.stderr)
        return 1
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
