"""Offline website claims against a reviewed, immutable evidence cutoff.

The site manifest cannot select a trust root, artifact path, or network URL.
This lock is a reviewed extraction of external verification results, NOT a
signature minting service. Re-check original signatures when changing the pin.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

REPOSITORY = "malsabbagh/review-sensei"
CUTOFF_SHA256 = "7b16a6b6fe254e0c0dbaf75c18ff58d92f12e763191b7ab9cd7945e8fde0bea0"
IDENTITY = ("role", "adapter", "profile", "model", "destination", "credential_ref")


class EvidenceError(ValueError):
    pass


def _read(path: Path, digest: str, maximum: int) -> bytes:
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise EvidenceError("invalid retained evidence digest")
    # Digest-addressed, repository-local inputs only. Refuse special files
    # before reading, including when the directory entry changes during open.
    try:
        declared = path.lstat()
        if not stat.S_ISREG(declared.st_mode):
            raise EvidenceError("retained evidence is not a regular file")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        with os.fdopen(os.open(path, flags), "rb") as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(
                declared, opened
            ):
                raise EvidenceError("retained evidence changed while opening")
            raw = handle.read(maximum + 1)
    except OSError as exc:
        raise EvidenceError("missing retained evidence") from exc
    if len(raw) > maximum or hashlib.sha256(raw).hexdigest() != digest:
        raise EvidenceError("retained evidence bytes differ")
    return raw


def _blob(folder: Path, digest: str) -> bytes:
    from review_sensei_github.openrouter_qualification import (
        MAX_EVIDENCE_ARTIFACT_BYTES,
    )

    if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
        raise EvidenceError("invalid retained report address")
    return _read(folder / (digest + ".json"), digest, MAX_EVIDENCE_ARTIFACT_BYTES)


def _check_origins(snapshot, lock, folder):
    # The detached Sigstore bundle was signature-verified before its pin was
    # admitted. Offline CI re-reads its signed payload, not a site-authored flag.
    if snapshot["wheel"] is not None:
        w = lock["wheel"]
        bundle = json.loads(
            _read(folder / "wheel.sigstore.json", w["bundle_sha256"], 128 * 1024)
        )
        envelope = bundle["dsseEnvelope"]
        statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
        build = statement["predicate"]["buildDefinition"]
        run = statement["predicate"]["runDetails"]
        source = f"https://github.com/{REPOSITORY}"
        ref = f"refs/tags/v{snapshot['wheel']['version']}"
        if (
            statement["predicateType"] != "https://slsa.dev/provenance/v1"
            or w["attested_subject"] not in statement["subject"]
            or run["builder"]["id"] != w["signer"]
            or run["metadata"]["invocationId"] != w["release_run"]
            or build["externalParameters"]["workflow"]
            != {
                "repository": source,
                "path": ".github/workflows/release.yml",
                "ref": ref,
            }
            or build["internalParameters"]["github"]["runner_environment"]
            != "github-hosted"
            or {
                "uri": f"git+{source}@{ref}",
                "digest": {"gitCommit": w["source_commit"]},
            }
            not in build["resolvedDependencies"]
        ):
            raise EvidenceError(
                "release subject, signer or source differs from the pinned attestation"
            )
    if snapshot["workflow"] is not None:
        gate = json.loads(
            _read(
                folder / "gate.json",
                lock["workflow_evidence"]["gate_sha256"],
                128 * 1024,
            )
        )
        if gate != lock["workflow_gate"]:
            raise EvidenceError("retained signed workflow gate differs")


def _verify_quality(folder, package, expected):
    # Only the primary OpenRouter path currently has an independent quality gate.
    from review_sensei_github.openrouter_qualification import (
        OpenRouterQualificationTarget,
        load_supported_openrouter_qualification,
    )

    from review_sensei.errors import ReviewInputError

    obs = package["observation"]
    if (obs["role"], obs["adapter"]) != ("primary", "openrouter"):
        raise EvidenceError("no checked quality evidence loader for this role")
    target = OpenRouterQualificationTarget(
        obs["model"], expected["upstream"], obs["destination"]
    )
    try:
        reports = [_blob(folder, digest) for digest in package["reports"]]
        proof = load_supported_openrouter_qualification(
            json.loads(_blob(folder, package["record"])),
            [json.loads(raw) for raw in reports],
            report_artifacts=reports,
            expected_target=target,
            expected_evaluated_at=expected["evaluated_at"],
            expected_reproducibility=expected["reproducibility"],
        )
        if (
            any(
                getattr(proof.promotion, field) != expected[field]
                for field in (
                    "engine_digest",
                    "prompt_digest",
                    "configuration_digest",
                    "corpus_digest",
                )
            )
            or proof.qualification_target.routing_policy_digest()
            != expected["policy_digest"]
        ):
            raise EvidenceError("qualification release or policy differs")
    except (ReviewInputError, UnicodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(
            "independent quality evidence rejected: " + str(exc)
        ) from exc


def _check(document: dict[str, Any], lock: dict[str, Any], folder: Path) -> None:
    """Compare the website to external facts, never to other mutable claims."""
    snapshot = document["support_snapshot"]
    wheel, workflow = snapshot["wheel"], snapshot["workflow"]
    dist = lock["wheel"]
    if wheel is not None:
        version = wheel["version"]
        if (
            wheel["filename"] != dist["filename"]
            or wheel["sha256"] != dist["sha256"]
            or dist["attested_subject"]
            != {"name": wheel["filename"], "digest": {"sha256": wheel["sha256"]}}
            or dist["signer"]
            != f"https://github.com/{REPOSITORY}/.github/workflows/release.yml@refs/tags/v{version}"
            or dist["pypi_url"] != f"https://pypi.org/pypi/review-sensei/{version}/json"
        ):
            raise EvidenceError(
                "published wheel differs from the inspected attested distribution"
            )
    if workflow is not None:
        gate = lock["workflow_gate"]
        caller = ".github/workflows/review-sensei-review.yml"
        if (
            gate["status"] != "PASS"
            or gate["surface"]["status"] != "PASS"
            or gate["qualification"] != "workflow-source"
            or gate["event_object_bound"] is not True
            or gate["surface"]["data_only"] is not True
            or (workflow["tag"], workflow["tag_object"], workflow["commit"])
            != (gate["channel"], gate["tag_object"], gate["source_sha"])
            or gate["surface"]["caller_references"]
            != [f"{REPOSITORY}/{workflow['path']}@{workflow['tag']}"]
            or not all(
                re.fullmatch("[a-f0-9]{64}", gate["source_data_sha256"].get(p, ""))
                for p in (caller, workflow["path"])
            )
        ):
            raise EvidenceError(
                "signed workflow or caller differs from the accepted gate"
            )
    for row in document["providers"]:
        qualified, observed = row["qualification"], row.get("deployment")
        if (
            row["wheel_contains_route"] is not None
            or row["hosted_route"] != "unverified"
        ):
            route = {field: row[field] for field in IDENTITY}
            plans = [p for p in lock["plans"] if p["route"] == route]
            if len(plans) != 1:
                raise EvidenceError(f"no matching inspected route for {row['id']}")
            if row["wheel_contains_route"] is not None and (
                wheel is None
                or row["wheel_contains_route"]
                != (row["adapter"] in dist["registry"][row["role"]])
            ):
                raise EvidenceError(
                    "wheel registry does not support the claimed status"
                )
            if row["hosted_route"] != "unverified":
                # "local" is a supported self-hosted workflow runner, not an
                # external hosted provider. New runner kinds require inspection.
                route_states = {
                    "local": "eligible",
                    "hosted": "eligible",
                    None: "not-routed",
                }
                runner = plans[0]["runner"]
                if (
                    workflow is None
                    or runner not in route_states
                    or row["hosted_route"] != route_states[runner]
                ):
                    raise EvidenceError(
                        "signed runner contract does not support the claimed status"
                    )
        if observed is None and qualified is None:
            continue
        if workflow is None:
            raise EvidenceError("no installed deployment without a signed workflow")
        dep = lock["deployments"].get(row["id"])
        if (
            observed is None
            or not dep
            or row["hosted_route"] != "eligible"
            or observed != dep["observation"]
            or observed["workflow_commit"] != workflow["commit"]
            or any(observed[k] != row[k] for k in IDENTITY)
            or dep["tag_object"] != workflow["tag_object"]
            or dep["caller_sha256"] != gate["source_data_sha256"][caller]
            or not re.fullmatch("[a-f0-9]{40}", dep["installed_source"])
            or dep["installed_source"] != workflow["commit"]
            or not re.fullmatch(
                "[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", dep["worker_version"]
            )
        ):
            raise EvidenceError(
                "no independently retained matching installed deployment"
            )
        # Keep the operator's independently frozen deployment contract separate
        # from what that observed installed run reported. A green job, a mock
        # or a preflight plan alone cannot supply an installed-run receipt.
        receipt = json.loads(_blob(folder, dep["receipt"]))
        if receipt != {
            "kind": "observed-installed-v6",
            "repository": REPOSITORY,
            "observation": observed,
            "tag_object": dep["tag_object"],
            "caller_sha256": dep["caller_sha256"],
            "installed_source": dep["installed_source"],
            "worker_version": dep["worker_version"],
        }:
            raise EvidenceError(
                "retained installed run differs from its expected deployment"
            )
        if qualified is not None:
            proof = lock["qualifications"].get(row["id"])
            if (
                not proof
                or qualified != observed
                or proof["observation"] != observed
                or proof["deployment_receipt"] != dep["receipt"]
            ):
                raise EvidenceError(
                    "no independently retained matching model qualification"
                )
            _verify_quality(folder, proof, dep["evaluation"])


def validate(document: dict[str, Any], root: Path) -> None:
    if (
        document["support_snapshot"]["wheel"] is None
        and document["support_snapshot"]["workflow"] is None
        and all(
            row["qualification"] is None and row.get("deployment") is None
            for row in document["providers"]
        )
    ):
        # Manifest structure/consistency was checked first. Nothing beyond source is claimed.
        return
    folder = root.resolve() / "scripts" / "site_evidence"
    if folder.resolve() != folder:
        raise EvidenceError("retained evidence directory must be repository-local")
    lock = json.loads(_read(folder / "cutoff.json", CUTOFF_SHA256, 128 * 1024))
    try:
        _check_origins(document["support_snapshot"], lock, folder)
        _check(document, lock, folder)
    except (KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, EvidenceError):
            raise
        raise EvidenceError("invalid retained website evidence") from exc
