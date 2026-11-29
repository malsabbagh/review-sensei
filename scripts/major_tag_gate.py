#!/usr/bin/env python3
"""Bind a major-channel event to signed release data; never execute tagged source."""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import sys
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path

import pypi_channel_publication as pypi
import release_docs as docs
from qualify_published_cli import HOSTED_MANIFEST, exact_version, hosted_version

MAJOR = re.compile(r"v(?:0|[1-9][0-9]*)\Z")
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
MAX_FILE = 512 * 1024
MAX_WHEEL_METADATA = 64 * 1024
MAX_WHEEL_ENTRIES = 4096
SBOM = "review-sensei-sbom.spdx.json"


def sha(value):
    if not isinstance(value, str) or not docs.SHA.fullmatch(value):
        raise ValueError("invalid object/source SHA")
    return value


def event_identity(event, name, env):
    if (
        env.get("GITHUB_REPOSITORY") != docs.REPOSITORY
        or event.get("repository", {}).get("full_name") != docs.REPOSITORY
    ):
        raise ValueError("major validation requires the same public repository")
    if name == "push":
        ref = event.get("ref", "")
        tag = ref.removeprefix("refs/tags/")
        if not ref.startswith("refs/tags/") or not MAJOR.fullmatch(tag):
            return None
        if event.get("deleted") is not False or event.get("after") == "0" * 40:
            return None
        if env.get("GITHUB_REF") != ref:
            raise ValueError("event/context ref differs")
        return {
            "channel": tag,
            "event_sha": sha(env.get("GITHUB_SHA")),
            "after": sha(event.get("after")),
            "mode": "push",
        }
    if name == "workflow_dispatch":
        inputs = event.get("inputs", {})
        tag = inputs.get("channel", "")
        if not MAJOR.fullmatch(tag):
            raise ValueError(
                "dispatch requires a lowercase canonical numeric-major tag"
            )
        if (
            env.get("GITHUB_REF")
            != "refs/heads/" + event["repository"]["default_branch"]
        ):
            raise ValueError("object-bound dispatch must execute on the default branch")
        return {
            "channel": tag,
            "tag_object": sha(inputs.get("tag_object")),
            "source_sha": sha(inputs.get("source_sha")),
            "event_sha": sha(env.get("GITHUB_SHA")),
            "mode": "object-bound-dispatch",
        }
    raise ValueError("unsupported major-channel event")


def signed_major(tag):
    if not MAJOR.fullmatch(tag):
        raise ValueError("invalid major channel")
    ref = docs.api(f"git/ref/tags/{tag}")
    if (
        ref.get("ref") != f"refs/tags/{tag}"
        or ref.get("object", {}).get("type") != "tag"
    ):
        raise ValueError("major channel must be an annotated signed tag")
    object_sha = sha(ref["object"]["sha"])
    value = docs.api(f"git/tags/{object_sha}")
    # Same trust policy as release_docs.tag_identity: GitHub must verify the
    # annotated tag signature, and nesting/lightweight tags are not accepted.
    if (
        value.get("sha") != object_sha
        or value.get("tag") != tag
        or value.get("object", {}).get("type") != "commit"
        or value.get("verification", {}).get("verified") is not True
    ):
        raise ValueError("major tag signature/object is not verified by GitHub")
    if tag == "v6":
        # GitHub verifies the signature against the tagger's account. Resolve
        # that account on the exact object, never on a floating ref or by name/email.
        query = """query($oid: GitObjectID!) {
          repository(owner: "malsabbagh", name: "review-sensei") {
            object(oid: $oid) { ... on Tag { oid tagger { user { login } } } }
          }
        }"""
        result = docs.gh_run(
            [
                "gh",
                "api",
                "graphql",
                "--hostname",
                "github.com",
                "-f",
                "query=" + query,
                "-f",
                "oid=" + object_sha,
            ],
            "GitHub v6 release owner verification",
            text=True,
        )
        owner = json.loads(result.stdout)["data"]["repository"]["object"]
        if (
            owner.get("oid") != object_sha
            or (owner.get("tagger", {}).get("user") or {}).get("login")
            != docs.REPOSITORY.split("/")[0]
        ):
            raise ValueError("verified v6 tag must be signed by the release owner")
    return object_sha, sha(value["object"]["sha"])


def bind_event(selection, tag_object, source):
    if selection["mode"] in {"v5-candidate", "v6-candidate"}:
        if (
            selection["mode"] != selection["channel"] + "-candidate"
            or sha(selection["tag_object"]) != tag_object
        ):
            raise ValueError(
                "reviewed channel lease changed before candidate qualification"
            )
        return {
            **selection,
            "source_sha": sha(selection["source_sha"]),
            "previous_source_sha": source,
            "event_binding": "tag-object",
            "event_object_bound": True,
        }
    if selection["mode"] == "push":
        # GitHub may expose a peeled commit in the push/context SHA. When it
        # exposes the tag object, bind that too; never resolve a different head.
        if selection["after"] not in {tag_object, source} or selection[
            "event_sha"
        ] not in {tag_object, source}:
            raise ValueError("stale promotion: current tag differs from the event")
        binding = (
            "tag-object"
            if tag_object in {selection["after"], selection["event_sha"]}
            else "peeled-source"
        )
    else:
        if (selection["tag_object"], selection["source_sha"]) != (tag_object, source):
            raise ValueError("stale object-bound promotion dispatch")
        binding = "tag-object"
    return {
        **selection,
        "tag_object": tag_object,
        "source_sha": source,
        "event_binding": binding,
        "event_object_bound": binding == "tag-object",
    }


def source_file(source, relative):
    data = docs.api(f"contents/{relative}?ref={sha(source)}")
    if (
        data.get("type") != "file"
        or data.get("encoding") != "base64"
        or type(data.get("size")) is not int
        or not 0 < data["size"] <= MAX_FILE
    ):
        raise ValueError("source file is unavailable, unsupported or oversized")
    raw = base64.b64decode("".join(data["content"].split()), validate=True)
    if len(raw) != data["size"]:
        raise ValueError("source file size differs")
    return raw


def release_binding(release, version, tag_object, source):
    tag = "v" + version
    if (
        type(release.get("id")) is not int
        or release["id"] < 1
        or release.get("tag_name") != tag
        or release.get("target_commitish") != source
        or release.get("draft") is not False
        or release.get("prerelease") is not False
        or release.get("name") != f"ReviewSensei {tag}"
    ):
        raise ValueError("published stable release identity differs")
    body = release.get("body", "")
    if not isinstance(body, str) or len(body.encode()) > MAX_FILE:
        raise ValueError("unbounded release body")
    matches = re.findall(r"<!-- reviewsensei-release:(.*?) -->", body)
    if len(matches) != 1:
        raise ValueError("one authoritative release binding is required")
    binding = json.loads(matches[0])
    if not isinstance(binding, dict):
        raise ValueError("release binding is not a JSON object")
    if (
        type(binding.get("schema")) is not int
        or binding.get("schema") != 1
        or binding.get("repository") != docs.REPOSITORY
        or binding.get("tag") != tag
        or binding.get("tag_object") != tag_object
        or binding.get("source") != source
        or type(binding.get("run_id")) is not int
        or binding["run_id"] < 1
    ):
        raise ValueError("release provenance binding differs")
    expected = {
        f"review_sensei-{version}-py3-none-any.whl",
        f"review_sensei-{version}.tar.gz",
        "SHA256SUMS",
        SBOM,
    }
    assets = binding.get("assets")
    if (
        not isinstance(assets, dict)
        or set(assets) != expected
        or any(
            not isinstance(v, str) or not DIGEST.fullmatch(v) for v in assets.values()
        )
    ):
        raise ValueError("release asset inventory/digests differ")
    return binding


def published_assets(release_id, binding):
    # Five requested entries suffice to prove or reject this exact four-item
    # inventory. A fifth item fails before any later page can be fetched.
    assets, has_next = docs.api_first_page(
        f"releases/{release_id}/assets?per_page=5&page=1"
    )
    if has_next or not isinstance(assets, list) or len(assets) > 4:
        raise ValueError(
            "published release asset inventory exceeds the exact four-item bound"
        )
    result = {}
    for item in assets:
        name = item.get("name")
        if (
            name not in binding["assets"]
            or name in result
            or type(item.get("id")) is not int
            or item["id"] < 1
            or item.get("state") != "uploaded"
            or type(item.get("size")) is not int
            or not 0 < item["size"] <= 32 * 1024 * 1024
            or item.get("digest") != "sha256:" + binding["assets"][name]
        ):
            raise ValueError("published release assets are incomplete or differ")
        result[name] = item
    if set(result) != set(binding["assets"]):
        raise ValueError("published release assets are incomplete")
    return result


def validate_wheel_metadata(raw, version):
    """Read bounded wheel metadata as data, before eligibility or installation."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            metadata = [
                entry
                for entry in entries
                if entry.filename.endswith(".dist-info/METADATA")
            ]
            if len(entries) > MAX_WHEEL_ENTRIES or len(metadata) != 1:
                raise ValueError("wheel metadata inventory differs")
            entry = metadata[0]
            if (
                entry.filename != f"review_sensei-{version}.dist-info/METADATA"
                or not 0 < entry.file_size <= MAX_WHEEL_METADATA
            ):
                raise ValueError("wheel metadata path or size differs")
            with archive.open(entry) as stream:
                data = stream.read(MAX_WHEEL_METADATA + 1)
            if len(data) != entry.file_size or len(data) > MAX_WHEEL_METADATA:
                raise ValueError("wheel metadata size differs")
            fields = BytesParser().parsebytes(data, headersonly=True)
            names, versions = fields.get_all("Name", []), fields.get_all("Version", [])
            if (
                len(names) != 1
                or re.sub(r"[-_.]+", "-", names[0]).lower() != "review-sensei"
                or versions != [version]
            ):
                raise ValueError("wheel metadata package/version differs")
    except (zipfile.BadZipFile, RuntimeError, OSError) as error:
        raise ValueError("wheel metadata is unavailable or malformed") from error


def verify_wheel(asset, binding, version, output):
    # Read by validated numeric API id, never by an artifact-provided URL.
    fetched = docs.gh_run(
        [
            "gh",
            "api",
            f"repos/{docs.REPOSITORY}/releases/assets/{asset['id']}",
            "-H",
            "Accept: application/octet-stream",
            "--hostname",
            "github.com",
        ],
        "GitHub release wheel download",
    )
    digest = hashlib.sha256(fetched.stdout).hexdigest()
    name = f"review_sensei-{version}-py3-none-any.whl"
    if len(fetched.stdout) != asset["size"] or digest != binding["assets"][name]:
        raise ValueError("release wheel bytes differ from authoritative digest")
    validate_wheel_metadata(fetched.stdout, version)
    wheel = output / name
    wheel.write_bytes(fetched.stdout)
    docs.gh_run(
        [
            "gh",
            "attestation",
            "verify",
            str(wheel),
            "--repo",
            docs.REPOSITORY,
            "--signer-workflow",
            f"{docs.REPOSITORY}/.github/workflows/release.yml",
            "--source-digest",
            binding["source"],
            "--source-ref",
            f"refs/tags/v{version}",
            "--deny-self-hosted-runners",
            "--format",
            "json",
            "--hostname",
            "github.com",
        ],
        "GitHub wheel attestation verification",
    )
    return digest


def require_reviewed_source(source):
    if docs.api(f"compare/{sha(source)}...main").get("status") not in {
        "ahead",
        "identical",
    }:
        raise ValueError("selected source is not an ancestor of reviewed main")


def assert_current(receipt, *, before_move=False):
    if (
        (receipt.get("mode") in {"v5-candidate", "v6-candidate"}) != before_move
        or ("previous_source_sha" in receipt) != before_move
        or (before_move and receipt["mode"] != receipt["channel"] + "-candidate")
    ):
        raise ValueError(
            "pre-move and promoted-channel receipts cannot be interchanged"
        )
    if receipt["channel"] == "v6":
        if receipt.get("qualification") != "workflow-source":
            raise ValueError("v6 requires workflow-source evidence")
        require_reviewed_source(receipt["source_sha"])
    if signed_major(receipt["channel"]) != (
        receipt["tag_object"],
        receipt["previous_source_sha"] if before_move else receipt["source_sha"],
    ):
        raise ValueError(
            "major tag changed during validation; no current-channel qualification"
        )
    if receipt["channel"] == "v6":
        return
    if receipt.get("qualification") == "workflow-source":
        raise ValueError("workflow-source qualification is exclusive to v6")
    if docs.tag_identity(receipt["release_tag"]) != (
        receipt["release_tag_object"],
        receipt.get("release_source_sha", receipt["source_sha"]),
    ):
        raise ValueError("immutable release tag changed during validation")
    fresh = docs.api(f"releases/tags/{receipt['release_tag']}")
    binding = release_binding(
        fresh,
        receipt["version"],
        receipt["release_tag_object"],
        receipt.get("release_source_sha", receipt["source_sha"]),
    )
    if binding != receipt["release_binding"]:
        raise ValueError("published release binding changed during validation")
    published_assets(fresh["id"], binding)
    pypi.assert_current(receipt["pypi_publication"])
    if receipt["pypi_publication"]["source"] != receipt["source_sha"]:
        raise ValueError("Python qualification differs from selected workflow source")
    project = receipt["pypi_publication"].get("projects", {}).get("review-sensei")
    if project is not None and project.get(
        "source", receipt["source_sha"]
    ) != receipt.get("release_source_sha", receipt["source_sha"]):
        raise ValueError("Python/GitHub core release sources differ")


def published_evidence(source, version, github_version, snapshot, output):
    facts = json.loads((snapshot / "docs/site/data/site-manifest.json").read_text())[
        "release_facts"
    ]
    if (facts["version"], facts["tag"]) != (version, "v" + version):
        raise ValueError("site/package release manifests differ")
    immutable_object, immutable_source = docs.tag_identity("v" + version)
    release = docs.api(f"releases/tags/v{version}")
    binding = release_binding(release, version, immutable_object, immutable_source)
    publication = pypi.qualify(source, version, github_version, output / "pypi")
    engine = publication["projects"]["review-sensei"]
    if engine.get("source", source) != immutable_source:
        raise ValueError("GitHub and PyPI core release sources differ")
    if engine["run_id"] != binding["run_id"]:
        raise ValueError("published release run/source differs from PyPI publication")
    assets = published_assets(release["id"], binding)
    wheel_digest = verify_wheel(
        assets[f"review_sensei-{version}-py3-none-any.whl"], binding, version, output
    )
    if (
        wheel_digest
        != engine["artifacts"][f"review_sensei-{version}-py3-none-any.whl"]["sha256"]
    ):
        raise ValueError("GitHub and PyPI wheel digests differ")
    github_wheel_digest = publication["projects"]["review-sensei-github"]["artifacts"][
        f"review_sensei_github-{github_version}-py3-none-any.whl"
    ]["sha256"]
    return {
        "release_tag": "v" + version,
        "release_tag_object": immutable_object,
        "release_source_sha": immutable_source,
        "release_run_id": binding["run_id"],
        "release_binding": binding,
        "wheel_sha256": wheel_digest,
        "github_wheel_sha256": github_wheel_digest,
        "pypi_publication": publication,
    }


def snapshot_file(snapshot, source, relative, hashes):
    raw = source_file(source, relative)
    path = snapshot / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    hashes[relative] = hashlib.sha256(raw).hexdigest()


def qualify(selection, output, *, reserved=False):
    from major_tag_surface import validate_surface, validate_v6_source_surface

    if not reserved:
        output.mkdir(parents=True, exist_ok=False)
    selected = bind_event(selection, *signed_major(selection["channel"]))
    source = selected["source_sha"]
    require_reviewed_source(source)
    snapshot = output / "source-data"
    hashes = {}
    caller = ".github/workflows/review-sensei-review.yml"
    for relative in ("pyproject.toml", HOSTED_MANIFEST, caller):
        snapshot_file(snapshot, source, relative, hashes)
    project = tomllib.loads((snapshot / "pyproject.toml").read_text())["project"]
    version = project["version"]
    if project.get("name") != "review-sensei":
        raise ValueError("tagged package manifest names a different distribution")
    github_version = hosted_version((snapshot / HOSTED_MANIFEST).read_text(), version)
    if selected["channel"] == "v6":
        exact_version(version)
        snapshot_file(
            snapshot, source, ".github/workflows/review-sensei-v6.yml", hashes
        )
        evidence = {"qualification": "workflow-source"}
        validate = validate_v6_source_surface
    else:
        docs.version_tuple("v" + version)
        relatives = [
            "docs/site/data/site-manifest.json",
            ".github/workflows/review-sensei-run.yml",
        ]
        if "review-sensei-v6.yml" in (snapshot / caller).read_text(encoding="utf-8"):
            relatives.extend(
                [
                    ".github/workflows/review-sensei-v6.yml",
                    "examples/github-actions/review-sensei-review.yml",
                ]
            )
        for relative in relatives:
            snapshot_file(snapshot, source, relative, hashes)
        evidence = published_evidence(source, version, github_version, snapshot, output)
        validate = validate_surface
    try:
        surface = validate(snapshot)
    except ValueError as error:
        surface = {"status": "ERROR", "data_only": True, "error": str(error)}
    receipt = {
        **selected,
        **evidence,
        "version": version,
        "github_version": github_version,
        "source_data_sha256": hashes,
        "surface": surface,
        "status": "PASS" if surface["status"] == "PASS" else "ERROR",
        "gaps": [
            "No live provider, broker or PR publication execution",
            "Push payloads exposing only a peeled source cannot identify a same-source re-sign before admission; dispatch binds the exact object",
            "Installed CLI limits are representative; native/npm package execution is outside the installed CLI lane",
        ],
    }
    if surface["status"] != "PASS":
        receipt["error"] = surface["error"]
    assert_current(
        receipt, before_move=selected["mode"] in {"v5-candidate", "v6-candidate"}
    )
    return receipt


def workflow_outputs(receipt):
    if (
        receipt.get("mode") in {"v5-candidate", "v6-candidate"}
        or "previous_source_sha" in receipt
    ):
        raise ValueError("pre-move evidence cannot emit promoted-channel outputs")
    values = {"eligible": str(receipt["status"] == "PASS").lower()}
    if receipt["status"] == "PASS":
        keys = ["version", "github_version", "source_sha", "tag_object", "channel"]
        if receipt["channel"] == "v6":
            if receipt.get("qualification") != "workflow-source":
                raise ValueError("v6 requires workflow-source evidence")
        else:
            keys.extend(["wheel_sha256", "github_wheel_sha256"])
        values.update({key: receipt[key] for key in keys})
    if any(
        not isinstance(value, str) or "\n" in value or "\r" in value
        for value in values.values()
    ):
        raise ValueError("workflow output must be a single-line string")
    return "".join(key + "=" + value + "\n" for key, value in values.items())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--recheck", type=Path)
    args = parser.parse_args()
    receipt = {"status": "ERROR"}
    owned_output = False
    try:
        # Reserve a fresh namespace before any reads. Never replace prior evidence,
        # including when the input is invalid or a recheck fails.
        args.output.mkdir(parents=True, exist_ok=False)
        owned_output = True
        if args.recheck:
            receipt = json.loads(args.recheck.read_text())
            if receipt.get("status") != "PASS":
                raise ValueError("cannot recheck an unqualified receipt")
            assert_current(receipt)
            receipt = {**receipt, "current_identity_rechecked": True}
            if "CLI_RESULT" in os.environ:
                receipt["cli_lanes_result"] = os.environ["CLI_RESULT"]
                if receipt["cli_lanes_result"] != "success":
                    receipt["status"] = "ERROR"
                    receipt["error"] = "at least one installed CLI lane did not succeed"
        else:
            event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
            selected = event_identity(
                event, os.environ["GITHUB_EVENT_NAME"], os.environ
            )
            receipt = (
                qualify(selected, args.output, reserved=True)
                if selected
                else {
                    "status": "IGNORED",
                    "reason": "not a live canonical numeric-major tag push",
                }
            )
        if os.environ.get("GITHUB_OUTPUT"):
            lines = workflow_outputs(receipt)
            with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
                stream.write(lines)
    except Exception as error:
        # subprocess diagnostics can include authentication details: never copy them.
        receipt = {
            "status": "ERROR",
            "error": (
                "output must be a new directory; existing evidence left unchanged"
                if isinstance(error, FileExistsError) and not owned_output
                else str(error)
                if isinstance(error, ValueError)
                else type(error).__name__
            ),
        }
        if os.environ.get("GITHUB_OUTPUT"):
            try:
                with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
                    stream.write("eligible=false\n")
            except (OSError, ValueError):
                print("workflow refusal output could not be written", file=sys.stderr)
    if owned_output:
        (args.output / "gate.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))
    return receipt["status"] not in {"PASS", "IGNORED"}


if __name__ == "__main__":
    sys.exit(main())
