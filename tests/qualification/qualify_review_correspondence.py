"""Compare a pinned local CLI capture and a separate V6 App capture, offline.

This source-only pilot check consumes authenticated observations. It cannot
authenticate a GitHub actor, discover newer reviews or publish an approval.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from review_sensei_github.checks import REVIEW_CHECK_NAME
from review_sensei_github.v6_blob_diff import BlobLineEvidence
from review_sensei_github.v6_recovery_ledger import canonical_sha256

from review_sensei.diff import analyze_diff, analyze_materialized_file_diff
from review_sensei.diff_inventory import build_diff_inventory
from review_sensei.models import ReviewResult
from review_sensei.outcomes import RunOutcome
from review_sensei.primary_diff_planner import compute_hunk_id
from review_sensei.review_decision_contract import strict_json
from review_sensei.review_envelopes import (
    _canonical_sha256 as envelope_canonical_sha256,
)
from review_sensei.review_envelopes import (
    validate_review_request_envelope,
    validate_review_result_envelope,
    verify_installed_inventory_capability,
)
from review_sensei.schemas import validate_public_document

LIMIT = 1 << 20
_LIVE_PROVIDER_ADAPTERS = {
    "local-ollama": "ollama",
    "cloud-ollama": "ollama",
    "gemini": "gemini",
    "openrouter": "openrouter",
    "openai-compatible": "openai-compatible",
}


class Hold(ValueError):
    """A fixed diagnostic, never a path or evidence payload."""


def require(ok, reason):
    if not ok:
        raise Hold(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, expected=None):
    require(path.is_file() and not path.is_symlink(), "missing-artifact")
    with path.open("rb") as file:
        raw = file.read(LIMIT + 1)
    require(0 < len(raw) <= LIMIT, "artifact-size")
    if expected is not None:
        require(digest(raw) == expected, "artifact-digest")
    return raw


def document(raw):
    data = strict_json(raw.decode("utf-8"))
    require(type(data) is dict, "document")
    return data


def exact(actual, expected, reason):
    # Distinguish JSON booleans, integers and floating-point numbers.
    require(canonical_sha256(actual) == canonical_sha256(expected), reason)


def _validate_subject(s):
    refs = {"base_sha", "merge_base_sha", "head_sha", "tree_sha"}
    require(
        type(s) is dict
        and set(s)
        == refs
        | {"repository", "repository_id", "pull_request_number", "candidate_sha256"}
        and re.fullmatch(
            r"[A-Za-z0-9_-]{1,39}/(?!\.\.?$)[A-Za-z0-9_.-]{1,100}", s["repository"]
        )
        and all(re.fullmatch("[0-9a-f]{40}", s[k]) for k in refs)
        and type(s["repository_id"]) is int
        and s["repository_id"] > 0
        and type(s["pull_request_number"]) is int
        and s["pull_request_number"] > 0
        and re.fullmatch("[0-9a-f]{64}", s["candidate_sha256"]),
        "subject",
    )
    return s


def binding(raw):
    pins = document(raw)
    ids = {"app_id", "bot_user_id", "review_id", "check_id", "run_id"}
    hashes = {
        "cli_policy_sha256",
        "hosted_policy_sha256",
        "request_sha256",
        "receipt_sha256",
        "wheel_sha256",
        "hosted_sha256",
        "context_sha256",
    }
    require(
        set(pins)
        == ids
        | hashes
        | {
            "schema",
            "subject",
            "provider",
            "model",
            "candidate_repository",
            "profile",
            "categories",
            "budget",
            "evidence_policy",
        }
        and pins["schema"] == "review-correspondence/1"
        and pins["evidence_policy"] in ("confirmed", "legacy"),
        "binding",
    )
    _validate_subject(pins["subject"])
    require(
        all(type(pins[k]) is int and pins[k] > 0 for k in ids)
        and all(re.fullmatch("[0-9a-f]{64}", pins[k]) for k in hashes)
        and all(
            type(pins[k]) is str and pins[k].strip()
            for k in ("provider", "model", "candidate_repository")
        ),
        "binding",
    )
    return pins


def binding_v2(raw):
    pins = document(raw)
    mode = pins.get("mode")
    require(mode in ("fixture", "live"), "binding")
    ids = {"app_id", "bot_user_id", "review_id", "check_id", "run_id"}
    hashes = {
        "cli_policy_sha256",
        "hosted_policy_sha256",
        "hosted_sha256",
        "invocation_id",
        "request_envelope_sha256",
        "result_envelope_sha256",
        "evidence_request_sha256",
        "capabilities_sha256",
    }
    if mode == "live":
        hashes.add("config_sha256")
    strings = {
        "candidate_repository",
        "provider",
        "model",
        "stage",
        "generation_profile",
    }
    require(
        set(pins)
        == ids
        | hashes
        | strings
        | {
            "schema",
            "subject",
            "mode",
            "requested_categories",
            "budget",
            "task_context_sha256",
            "capture",
        }
        and pins["schema"] == "review-correspondence/2",
        "binding",
    )
    _validate_subject(pins["subject"])
    cats = pins["requested_categories"]
    budget = pins["budget"]
    capture = pins["capture"]
    ctx = pins["task_context_sha256"]
    capture_hashes = ("result", "outcome", "typed")
    require(
        all(type(pins[k]) is int and pins[k] > 0 for k in ids)
        and all(
            type(pins[k]) is str and re.fullmatch("[0-9a-f]{64}", pins[k])
            for k in hashes
        )
        and (ctx is None or (type(ctx) is str and re.fullmatch("[0-9a-f]{64}", ctx)))
        and all(type(pins[k]) is str and pins[k].strip() for k in strings)
        and (
            mode == "fixture"
            or (
                pins["provider"].strip().lower() != "fixture"
                and pins["model"].strip().lower() != "fixture-v1"
            )
        )
        and type(cats) is list
        and bool(cats)
        and all(type(c) is str and c.strip() for c in cats)
        and len(cats) == len(set(cats))
        and type(budget) is dict
        and set(budget) == {"max_calls", "max_retries", "timeout_seconds"}
        and type(budget["max_calls"]) is int
        and 1 <= budget["max_calls"] <= 100
        and type(budget["max_retries"]) is int
        and 0 <= budget["max_retries"] <= 10
        and type(budget["timeout_seconds"]) is int
        and 1 <= budget["timeout_seconds"] <= 3600
        and type(capture) is dict
        and set(capture) == {*capture_hashes, "exit_code"}
        and type(capture["exit_code"]) is int
        and capture["exit_code"] == 0
        and all(
            type(capture[k]) is str and re.fullmatch("[0-9a-f]{64}", capture[k])
            for k in capture_hashes
        ),
        "binding",
    )
    return pins


def git(repo, *args):
    # Only immutable object IDs and fixed switches; never check out or apply a patch.
    env = {
        k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TMPDIR") if k in os.environ
    }
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_ALLOW_PROTOCOL="",
        GIT_TERMINAL_PROMPT="0",
    )
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(
            [
                "git",
                "--no-optional-locks",
                "-c",
                "core.hooksPath=" + os.devnull,
                "-c",
                "core.fsmonitor=false",
                "-C",
                str(repo),
                *args,
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdout=output,
            timeout=10,
            check=False,
        )
        # Do not parse Git stderr: it can include arbitrary paths or source.
        if result.returncode:
            raise Hold(
                {
                    "cat-file": "git-blob",
                    "diff-tree": "git-tree",
                    "merge-base": "git-merge-base",
                    "rev-parse": "git-repository",
                }[args[0]]
            )
        require(output.tell() <= LIMIT, "git-output-limit")
        output.seek(0)
        return output.read()


def verify_source(repo, subject, local, hosted, *, snapshot=None):
    """Reconcile each serialization against every changed blob, not patch-id."""
    base, merge, head = (subject[k] for k in ("base_sha", "merge_base_sha", "head_sha"))
    require(
        git(repo, "rev-parse", "--is-shallow-repository").strip() == b"false"
        and git(repo, "merge-base", "--all", base, head).splitlines()
        == [merge.encode()]
        and git(repo, "rev-parse", "--verify", head + "^{tree}").strip().decode()
        == subject["tree_sha"],
        "git-subject",
    )
    metadata = (
        git(
            repo,
            "diff-tree",
            "-r",
            "-z",
            "--raw",
            "--no-commit-id",
            "--no-abbrev",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            "-M",
            "-l32",
            merge,
            head,
            "--",
        )
        .decode()
        .split("\0")
    )
    require(
        3 <= len(metadata) <= 65 and metadata[-1] == "" and len(metadata) % 2 == 1,
        "change-limit",
    )
    remaining = LIMIT * 8

    def blob(oid):
        nonlocal remaining
        if oid == "0" * 40:
            return None
        size = int(git(repo, "cat-file", "-s", oid))
        require(0 <= size <= min(remaining, LIMIT), "blob-limit")
        remaining -= size
        data = git(repo, "cat-file", "blob", oid)
        require(
            len(data) == size
            and b"\0" not in data
            and hashlib.sha1(
                f"blob {size}\0".encode() + data, usedforsecurity=False
            ).hexdigest()
            == oid,
            "blob",
        )
        return data.decode()

    seen = set()
    postimage_paths = set()
    for i in range(0, len(metadata) - 1, 2):
        before, after, old, new, kind = metadata[i].removeprefix(":").split()
        path = metadata[i + 1]
        require(
            kind in ("A", "D", "M")
            and path not in seen
            and path in local
            and path in hosted,
            "changed-path",
        )
        seen.add(path)
        mode = after if kind != "D" else before
        require(
            mode in ("100644", "100755") and (kind != "M" or before == after), "mode"
        )
        old_blob = blob(old)
        new_blob = blob(new)
        if snapshot is not None and new_blob is not None:
            postimage_paths.add(path)
            require(
                path in snapshot and snapshot[path] == new_blob,
                "typed-snapshot",
            )
        witness = BlobLineEvidence(old_blob, new_blob)
        a, b = local[path], hosted[path]
        for record in (a, b):
            require(
                record.old_path == (None if kind == "A" else path)
                and record.new_path == (None if kind == "D" else path)
                and witness.matches(record),
                "blob-mismatch",
            )
            # Compare may use abbreviated IDs. Blob reconstruction omits mode
            # and index lines; in that case the tree above supplies both.
            lines = record.header.rstrip("\n").split("\n")
            require(
                len(lines) >= 3
                and lines[-2].startswith("--- ")
                and lines[-1].startswith("+++ "),
                "metadata",
            )
            extra = lines[1:-2]
            if extra or record is a:
                if kind != "M":
                    prefix = "new" if kind == "A" else "deleted"
                    require(
                        extra and extra.pop(0) == f"{prefix} file mode {mode}", "mode"
                    )
                require(len(extra) == 1, "metadata")
                match = re.fullmatch(
                    r"index ([0-9a-f]{4,40})\.\.([0-9a-f]{4,40})"
                    + (" " + mode if kind == "M" else ""),
                    extra[0],
                )
                require(
                    match and old.startswith(match[1]) and new.startswith(match[2]),
                    "blob-id",
                )
        # Ambiguous alignments of repeated lines and extra no-op edits hold.
        require(
            a.added_lines == b.added_lines and a.deleted_lines == b.deleted_lines,
            "edit-map",
        )
    # The two coverage captures each bind their own ordered paths. Git can
    # enumerate them in a third order: match across sources by exact path.
    require(seen == local.keys() == hosted.keys(), "changed-path")
    if snapshot is not None:
        require(set(snapshot) == postimage_paths, "typed-snapshot")


def records(text):
    # Both V6 materialization routes preserve the Git section header. Only
    # blob_unified_diff omits index/mode metadata; bare unified bodies hold.
    analysis = analyze_diff(text)
    rows = {r.canonical_path: r for r in analysis.file_records}
    require(
        analysis.enumeration_complete
        and not analysis.binary_paths
        and not analysis.renamed_paths
        and len(rows) == len(analysis.file_records)
        and "".join(r.text for r in rows.values()) == text
        and all(
            r.hunks
            and r.header.startswith("diff --git ")
            and all(h.added_lines or h.deleted_lines for h in r.hunks)
            for r in rows.values()
        ),
        "unsupported-diff",
    )
    return rows


def cli_facts(root, pins, local):
    subject = pins["subject"]
    raw = {
        name: read(root / (name + ".json"))
        for name in ("result", "inventory", "outcome")
    }
    request = document(read(root / "request.json", pins["request_sha256"]))
    budget = request["budget"]
    require(
        (request["profile"], pins["provider"])
        in (
            ("fixture", "fixture"),
            ("local-ollama", "ollama"),
            ("deep-verification", "ollama"),
        )
        and re.fullmatch("[0-9a-f]{64}", request["context_sha256"])
        and type(request["categories"]) is list
        and request["categories"]
        and all(type(c) is str and c.strip() for c in request["categories"])
        and len(request["categories"]) == len(set(request["categories"]))
        and type(budget) is dict
        and set(budget) == {"max_provider_calls", "max_input_bytes", "deadline_seconds"}
        and all(type(n) is int and n > 0 for n in budget.values()),
        "cli-route",
    )
    exact(
        request,
        {
            "schema": "review-sensei.qualification.request/1",
            **{
                k: subject[k]
                for k in (
                    "base_sha",
                    "merge_base_sha",
                    "head_sha",
                    "tree_sha",
                    "candidate_sha256",
                )
            },
            **{k: pins[k] for k in ("wheel_sha256", "provider", "model")},
            **{
                k: pins[k]
                for k in ("profile", "categories", "context_sha256", "budget")
            },
            "generation_profile": "git-diff-binary-v1",
            "diff_sha256": digest(local.encode()),
            "inventory_sha256": digest(raw["inventory"]),
            "policy_sha256": pins["cli_policy_sha256"],
        },
        "cli-request",
    )
    receipt = document(read(root / "receipt.json", pins["receipt_sha256"]))
    exact(
        receipt,
        {
            "schema": "review-sensei.qualification.receipt/1",
            "request_sha256": pins["request_sha256"],
            "result_sha256": digest(raw["result"]),
            "outcome_sha256": digest(raw["outcome"]),
            "exit_code": 0,
            "recovery": "none",
            "obligations": [],
            "effect": "not_requested",
            "publication": None,
        },
        "cli-receipt",
    )
    inventory = document(raw["inventory"])
    validate_public_document(inventory, "diff-inventory")
    exact(inventory, build_diff_inventory(local), "cli-inventory")
    outcome = document(raw["outcome"])
    validate_public_document(outcome, "run-outcome")
    native = RunOutcome(**{k: v for k, v in outcome.items() if k != "schema_version"})
    require(
        native.status == "reviewed"
        and native.provider_calls <= budget["max_provider_calls"]
        and native.prompt_bytes <= budget["max_input_bytes"]
        and native.elapsed_ms <= 1000 * budget["deadline_seconds"]
        and outcome["diagnostic"] is None
        and outcome["stage_summary"]
        and set(outcome["stage_summary"].values()) == {"complete"}
        and native.base_sha == subject["merge_base_sha"]
        and native.head_sha == subject["head_sha"]
        and all(
            outcome.get(k) in (None, subject[k])
            for k in ("repository", "pull_request_number")
        ),
        "cli-outcome",
    )
    data = document(raw["result"])
    validate_public_document(data, "review-result")
    result = ReviewResult.from_dict(data)
    require(
        result.review_status == "complete"
        and result.coverage_mode == "full"
        and result.provider == pins["provider"]
        and result.model == pins["model"]
        and not result.comments
        and not result.finding_lifecycles
        and not result.decision_pass
        and data.get("evidence_policy") == pins["evidence_policy"]
        and not result.bounded_work_receipt
        and result.persistence_status is None
        and not result.transaction,
        "cli-result",
    )
    verdict = cli_verdict(result, pins["cli_policy_sha256"])
    coverage = cli_coverage(result, inventory)
    return {
        "receipt": receipt,
        "request": request,
        "review_verdict": verdict.to_dict(),
        "finding_verification": "not-applicable-empty",
        "evidence_policy": result.evidence_policy,
        "outcome": native.status,
        "provider_calls": native.provider_calls,
        "review_status": result.review_status,
        "inventory": inventory,
        "coverage": coverage.to_dict(),
        "unresolved_findings": 0,
    }


def cli_verdict(result, policy):
    verdict = result.review_verdict
    require(
        verdict is not None
        and verdict.policy_digest == policy
        and not verdict.unselected_human_decision
        and not verdict.unselected_blocking_defect,
        "cli-result",
    )
    return verdict


def cli_coverage(result, inventory):
    coverage = result.coverage
    require(
        coverage
        and coverage.fully_reviewed
        and all(row.reason is None for row in (*coverage.files, *coverage.hunks))
        and list(coverage.enumerated_paths) == inventory["paths"]
        and [f.path for f in coverage.files] == inventory["paths"]
        and [{"index": h.index, "path": h.path} for h in coverage.hunks]
        == inventory["hunks"],
        "cli-coverage",
    )
    return coverage


def typed_fixture_facts(root, *, admission, capture):
    """Read one local fixture. The trusted runner supplies admission and terminal pins.

    These are analysis and verification facts only. This profile has neither
    a qualification receipt nor a hosted binding and never enters compare().
    """
    try:
        return _typed_fixture(root, admission, capture)
    except Hold:
        raise
    except (
        OSError,
        KeyError,
        TypeError,
        ValueError,
        IndexError,
        OverflowError,
        RecursionError,
    ) as exc:
        raise Hold("typed-fixture") from exc


def _typed_evidence(root, admission, capture, *, mode="fixture", config_sha256=None):
    from review_sensei.typed_review import POLICY, STAGE_NAME, canonical

    # An intended exit in the sidecar is never proof that the process finished.
    names = ("result", "outcome", "typed")
    require(
        type(capture) is dict
        and set(capture) == {*names, "exit_code"}
        and type(capture["exit_code"]) is int
        and capture["exit_code"] == 0
        and all(
            type(capture[k]) is str and re.fullmatch("[0-9a-f]{64}", capture[k])
            for k in names
        ),
        "typed-capture",
    )
    original, outcome, record = (
        document(read(root / (name + ".json"), capture[name])) for name in names
    )
    if mode == "fixture":
        inventory, stage, fixture_size = _fixture_inputs(root, admission)
        response_sha256 = admission["fixture_sha256"]
        result_provider = admission["provider"]
    else:
        require(
            type(config_sha256) is str and re.fullmatch("[0-9a-f]{64}", config_sha256),
            "typed-admission",
        )
        inventory = _live_inputs(root, admission, config_sha256)
        stage = record.get("stage_output")
        response_sha256 = record.get("response_sha256")
        require(
            type(stage) is dict
            and set(stage) == {"summary", "candidates"}
            and stage["candidates"] == []
            and type(stage["summary"]) is str
            and stage["summary"].strip()
            and type(response_sha256) is str
            and re.fullmatch("[0-9a-f]{64}", response_sha256),
            "typed-evidence",
        )
        fixture_size = None
        result_provider = _LIVE_PROVIDER_ADAPTERS.get(
            admission["provider"], admission["provider"]
        )
    native = _fixture_outcome(outcome, admission, fixture_size, STAGE_NAME)
    verified = record["verification"]["result"]
    coverage, verdict = _fixture_results(
        original,
        verified,
        inventory,
        stage,
        admission,
        POLICY.digest(),
        expected_provider=result_provider,
    )
    exact(
        record,
        {
            "schema": "review-sensei.evidence/1",
            "admission": admission,
            "inventory": inventory,
            "coverage": original["coverage"],
            "stage": STAGE_NAME,
            "stage_output": stage,
            "stage_output_sha256": digest(canonical(stage)),
            "response_sha256": response_sha256,
            "result_sha256": capture["result"],
            "outcome_sha256": capture["outcome"],
            "exit_code": capture["exit_code"],
            "verification": {
                "result": verified,
                "policy_sha256": POLICY.digest(),
                "decisions": [],
                "unpublished": 0,
            },
        },
        "typed-evidence",
    )
    return {
        "capture": dict(capture),
        "inventory": record["inventory"],
        "outcome": native.status,
        "provider_calls": native.provider_calls,
        "analysis": {
            "coverage": coverage.to_dict(),
            "evidence_policy": original["evidence_policy"],
        },
        "verification": {
            "review_verdict": verdict.to_dict(),
            "evidence_policy": verified["evidence_policy"],
        },
    }


def _typed_fixture(root, admission, capture):
    return _typed_evidence(root, admission, capture, mode="fixture")


def _typed_live_facts(root, *, admission, capture, config_sha256):
    try:
        return _typed_evidence(
            root, admission, capture, mode="live", config_sha256=config_sha256
        )
    except Hold:
        raise
    except (
        OSError,
        KeyError,
        TypeError,
        ValueError,
        IndexError,
        OverflowError,
        RecursionError,
    ) as exc:
        raise Hold("typed-live") from exc


def _live_inputs(root, admission, expected_config_sha256):
    from review_sensei.typed_review import validate_snapshot

    diff = read(root / "input.diff").decode()
    request = document(read(root / "request.json"))
    read(root / "config.yml", expected_config_sha256)
    require(
        type(admission.get("invocation_id")) is str
        and re.fullmatch("[0-9a-f]{64}", admission["invocation_id"])
        and all(
            type(admission.get(k)) is str and re.fullmatch("[0-9a-f]{40}", admission[k])
            for k in ("base_sha", "head_sha")
        )
        and admission["base_sha"] != admission["head_sha"]
        and type(admission.get("provider")) is str
        and admission["provider"].strip()
        and admission["provider"].strip().lower() != "fixture"
        and type(admission.get("model")) is str
        and admission["model"].strip()
        and admission["model"].strip().lower() != "fixture-v1",
        "typed-request",
    )
    inventory = build_diff_inventory(diff)
    snapshot = request["snapshot"]
    require(type(snapshot) is dict, "typed-snapshot")
    exact(
        admission,
        {
            "schema": "review-sensei.evidence-request/1",
            "invocation_id": admission["invocation_id"],
            "base_sha": admission["base_sha"],
            "head_sha": admission["head_sha"],
            "provider": admission["provider"],
            "model": admission["model"],
            "fixture_sha256": None,
            "config_sha256": expected_config_sha256,
            "diff_sha256": inventory["diff_sha256"],
            "snapshot_sha256": validate_snapshot(analyze_diff(diff), snapshot),
        },
        "typed-admission",
    )
    exact(request, {**admission, "snapshot": snapshot}, "typed-request")
    return inventory


def _fixture_inputs(root, admission):
    from review_sensei.typed_review import validate_snapshot

    diff = read(root / "input.diff").decode()
    request = document(read(root / "request.json"))
    fixture = read(root / "fixture.json")
    stage = document(fixture)
    require(
        set(stage) == {"summary", "candidates"}
        and stage["candidates"] == []
        and type(stage["summary"]) is str
        and stage["summary"].strip()
        and read(root / "config.yml") == b"schema: 1\n"
        and re.fullmatch("[0-9a-f]{64}", admission["invocation_id"])
        and all(
            re.fullmatch("[0-9a-f]{40}", admission[k]) for k in ("base_sha", "head_sha")
        )
        and admission["base_sha"] != admission["head_sha"],
        "typed-request",
    )
    inventory = build_diff_inventory(diff)
    snapshot = request["snapshot"]
    require(type(snapshot) is dict, "typed-snapshot")
    exact(
        admission,
        {
            "schema": "review-sensei.evidence-request/1",
            "invocation_id": admission["invocation_id"],
            "base_sha": admission["base_sha"],
            "head_sha": admission["head_sha"],
            "provider": "fixture",
            "model": "fixture-v1",
            "fixture_sha256": digest(fixture),
            "config_sha256": digest(b"schema: 1\n"),
            "diff_sha256": inventory["diff_sha256"],
            "snapshot_sha256": validate_snapshot(analyze_diff(diff), snapshot),
        },
        "typed-admission",
    )
    exact(request, {**admission, "snapshot": snapshot}, "typed-request")
    return inventory, stage, len(fixture)


def _fixture_outcome(outcome, admission, fixture_size, stage_name):
    validate_public_document(outcome, "run-outcome")
    native = RunOutcome(**{k: v for k, v in outcome.items() if k != "schema_version"})
    # A field default in an older outcome is not an observed typed counter.
    exact(outcome, native.to_dict(), "typed-outcome")
    require(
        native.status == "reviewed"
        and native.diagnostic is None
        and native.base_sha == admission["base_sha"]
        and native.head_sha == admission["head_sha"]
        and native.provider_calls == 1
        and native.retry_attempts == native.structural_retries == 0
        and native.prompt_bytes > 0
        and (
            native.response_bytes > 0
            if fixture_size is None
            else native.response_bytes == fixture_size
        )
        and native.stage_summary == {stage_name: "complete"}
        and native.repository is None
        and native.pull_request_number is None,
        "typed-outcome",
    )
    return native


def _fixture_results(
    original,
    verified,
    inventory,
    stage,
    admission,
    policy,
    *,
    expected_provider=None,
):
    # Read the two native results separately. Never copy coverage onto the derivative.
    validate_public_document(original, "review-result")
    validate_public_document(verified, "review-result")
    analysis = ReviewResult.from_dict(original)
    verification = ReviewResult.from_dict(verified)
    exact(original, analysis.to_dict(), "typed-original")
    exact(verified, verification.to_dict(), "typed-verification")
    provider = admission["provider"] if expected_provider is None else expected_provider
    common = {
        "summary",
        "comments",
        "provider",
        "model",
        "review_status",
        "learning_proposals",
    }
    require(
        set(original)
        == common | {"evidence_policy", "coverage", "continuation_scope_digest"}
        and re.fullmatch("[0-9a-f]{64}", original["continuation_scope_digest"])
        and set(verified) == common | {"evidence_policy", "review_verdict"}
        and all(original[k] == verified[k] for k in common)
        and original["summary"] == stage["summary"].strip()
        and original["provider"] == provider
        and original["model"] == admission["model"]
        and original["comments"] == original["learning_proposals"] == []
        and analysis.review_status == "complete"
        and analysis.evidence_policy == "legacy"
        and verification.evidence_policy == "confirmed",
        "typed-result",
    )
    return cli_coverage(analysis, inventory), cli_verdict(verification, policy)


def app_facts(root, pins, hosted, rows):
    app = document(read(root / "hosted.json", pins["hosted_sha256"]))
    subject = pins["subject"]
    repo, pr, head = (
        subject["repository"],
        subject["pull_request_number"],
        subject["head_sha"],
    )
    review, check, run = pins["review_id"], pins["check_id"], pins["run_id"]
    inventory = app["inventory"]
    require(type(inventory) is list and len(rows) == len(inventory), "hosted-inventory")
    reviewed = []
    for (path, record), item in zip(rows.items(), inventory, strict=True):
        file_hunks = analyze_materialized_file_diff(record.text).hunk_records
        reviewed.extend(compute_hunk_id(path, h) for h in file_hunks)
        reason = item["reason"]
        require(reason in ("compare_reconciled", "blob_unified_diff"), "hosted-source")
        hunks = record.hunks if reason == "compare_reconciled" else file_hunks
        status = (
            "added"
            if record.old_path is None
            else "removed"
            if record.new_path is None
            else "modified"
        )
        exact(
            item,
            {
                "path": path,
                "status": status,
                "disposition": "text",
                "reason": reason,
                "hunk_ids": [compute_hunk_id(path, h) for h in hunks],
            },
            "hosted-inventory",
        )
    exact(
        app,
        {
            "subject": subject,
            "generation_profile": "v6-materialized-v1",
            "policy_sha256": pins["hosted_policy_sha256"],
            "combined_diff_sha256": digest(hosted),
            "inventory": inventory,
            "inventory_sha256": canonical_sha256(inventory),
            "reviewed_hunk_ids": reviewed,
            "coverage_complete": True,
            "unresolved_findings": 0,
            "review": {
                "id": review,
                "app_id": pins["app_id"],
                "bot_user_id": pins["bot_user_id"],
                "commit_id": head,
                "state": "APPROVED",
                "html_url": f"https://github.com/{repo}/pull/{pr}#pullrequestreview-{review}",
            },
            "check": {
                "id": check,
                "app_id": pins["app_id"],
                "name": REVIEW_CHECK_NAME,
                "head_sha": head,
                "conclusion": "success",
                "url": f"https://api.github.com/repos/{repo}/check-runs/{check}",
            },
            "run": {
                "id": run,
                "head_sha": head,
                "html_url": f"https://github.com/{repo}/actions/runs/{run}",
            },
        },
        "hosted-capture",
    )
    return app


def _verify_candidate(evidence, pins, local):
    subject = pins["subject"]
    candidate = document(read(evidence / "candidate.json", subject["candidate_sha256"]))
    require(
        all(
            re.fullmatch("[0-9a-f]{64}", candidate[k])
            for k in ("fixture_sha256", "environment_sha256")
        ),
        "candidate",
    )
    exact(
        candidate,
        {
            "schema": "sensei.candidate/1.0",
            "repository": pins["candidate_repository"],
            "base_commit": subject["merge_base_sha"],
            "commit": subject["head_sha"],
            "tree": subject["tree_sha"],
            "dirty": False,
            "untracked_sha256": digest(b"[]"),
            "diff_sha256": digest(local),
            "fixture_sha256": candidate["fixture_sha256"],
            "environment_sha256": candidate["environment_sha256"],
        },
        "candidate",
    )


def envelope_typed_cli_facts(evidence, pins, local, local_text):
    """Validate #772 closed envelopes bound to a 0.9.5 split typed-CLI capture."""
    subject = pins["subject"]
    capabilities = document(
        read(evidence / "capabilities.json", pins["capabilities_sha256"])
    )
    try:
        capability_result = verify_installed_inventory_capability(capabilities)
    except ValueError as exc:
        raise Hold("cli-capability") from exc

    request_env = document(
        read(evidence / "request-envelope.json", pins["request_envelope_sha256"])
    )
    try:
        validate_review_request_envelope(request_env)
    except ValueError as exc:
        raise Hold("request-envelope") from exc

    expected_candidate = {
        "base_sha": subject["base_sha"],
        "merge_base_sha": subject["merge_base_sha"],
        "head_sha": subject["head_sha"],
        "diff_sha256": digest(local),
    }
    expected_route = {
        "provider": pins["provider"],
        "model": pins["model"],
        "stage": pins["stage"],
        "mode": pins["mode"],
    }
    exact(request_env["candidate"], expected_candidate, "request-envelope")
    exact(request_env["qualified_route"], expected_route, "request-envelope")
    exact(
        request_env["requested_categories"],
        pins["requested_categories"],
        "request-envelope",
    )
    exact(request_env["budget"], pins["budget"], "request-envelope")
    require(
        request_env["generation_profile"] == pins["generation_profile"]
        and request_env["policy_sha256"] == pins["cli_policy_sha256"]
        and request_env["task_context_sha256"] == pins["task_context_sha256"],
        "request-envelope",
    )
    rebuilt_inventory = build_diff_inventory(local_text)
    exact(request_env["inventory"], rebuilt_inventory, "cli-inventory")

    result_env = document(
        read(evidence / "result-envelope.json", pins["result_envelope_sha256"])
    )
    try:
        validate_review_result_envelope(result_env, request_envelope=request_env)
    except ValueError as exc:
        raise Hold("result-envelope") from exc

    capture = pins["capture"]
    require(
        result_env["exit_code"] == 0
        and result_env["coverage_complete"] is True
        and result_env["covered_paths"] == request_env["inventory"]["paths"]
        and result_env["covered_hunks"] == len(request_env["inventory"]["hunks"])
        and result_env["findings"] == []
        and result_env["verification"]["status"] == "verified"
        and result_env["verification"]["unresolved_blocking"] == 0
        and result_env["verdict"] == "approved"
        and result_env["obligations"] == []
        and result_env["publication_status"] == "not_requested"
        and result_env["effect_certainty"] == "none"
        and result_env["recovery_state"] == "none"
        and result_env["result_sha256"] == capture["result"]
        and result_env["outcome_sha256"] == capture["outcome"]
        and result_env["policy_sha256"] == pins["cli_policy_sha256"],
        "result-envelope",
    )

    require(read(evidence / "input.diff") == local, "typed-diff")
    typed_request = document(
        read(evidence / "request.json", pins["evidence_request_sha256"])
    )
    snapshot = typed_request.get("snapshot")
    require(type(snapshot) is dict, "typed-snapshot")
    admission = {k: v for k, v in typed_request.items() if k != "snapshot"}
    require(
        admission.get("invocation_id") == pins["invocation_id"]
        and admission.get("base_sha") == subject["merge_base_sha"]
        and admission.get("head_sha") == subject["head_sha"]
        and admission.get("provider") == pins["provider"]
        and admission.get("model") == pins["model"]
        and admission.get("diff_sha256") == digest(local),
        "typed-admission",
    )

    if pins["mode"] == "fixture":
        typed_facts = typed_fixture_facts(
            evidence, admission=admission, capture=capture
        )
    else:
        require(
            admission.get("config_sha256") == pins["config_sha256"]
            and admission.get("fixture_sha256") is None,
            "typed-admission",
        )
        typed_facts = _typed_live_facts(
            evidence,
            admission=admission,
            capture=capture,
            config_sha256=pins["config_sha256"],
        )
    typed_record = document(read(evidence / "typed.json", capture["typed"]))
    exact(typed_facts["inventory"], request_env["inventory"], "cli-inventory")
    require(
        typed_facts["verification"]["review_verdict"]["policy_digest"]
        == pins["cli_policy_sha256"]
        and result_env["inventory_sha256"]
        == envelope_canonical_sha256(typed_record["inventory"])
        and result_env["verification"]["decisions_sha256"]
        == envelope_canonical_sha256(typed_record["verification"]["decisions"]),
        "result-envelope",
    )
    cli = {
        "assessment": {
            "verdict": result_env["verdict"],
            "verification_status": result_env["verification"]["status"],
            "review_status": "complete",
            "exit_code": result_env["exit_code"],
            "outcome": typed_facts["outcome"],
            "provider_calls": typed_facts["provider_calls"],
            "recovery_state": result_env["recovery_state"],
            "publication_status": result_env["publication_status"],
            "effect_certainty": result_env["effect_certainty"],
            "obligations": result_env["obligations"],
            "evidence_policy": typed_facts["verification"]["evidence_policy"],
            "analysis_evidence_policy": typed_facts["analysis"]["evidence_policy"],
            "finding_verification": "not-applicable-empty",
            "review_verdict": typed_facts["verification"]["review_verdict"],
        },
        "head_sha": subject["head_sha"],
        "coverage": {
            "complete": result_env["coverage_complete"],
            "covered_paths": result_env["covered_paths"],
            "covered_hunks": result_env["covered_hunks"],
            "analysis": typed_facts["analysis"]["coverage"],
        },
        "unresolved_findings": result_env["verification"]["unresolved_blocking"],
        "generation_profile": request_env["generation_profile"],
        "inventory": request_env["inventory"],
        "request_envelope_sha256": pins["request_envelope_sha256"],
        "result_envelope_sha256": pins["result_envelope_sha256"],
        "typed_capture": typed_facts["capture"],
        "capabilities": capability_result,
        "envelopes": {
            "request": request_env,
            "result": result_env,
        },
    }
    return cli, snapshot


def _compare_envelope_typed(repo, raw, evidence):
    pins = binding_v2(raw)
    subject = pins["subject"]
    local = read(evidence / "candidate.patch")
    hosted = read(evidence / "hosted.patch")
    _verify_candidate(evidence, pins, local)
    local_text = local.decode()
    cli, snapshot = envelope_typed_cli_facts(evidence, pins, local, local_text)
    rows = records(hosted.decode())
    app = app_facts(evidence, pins, hosted, rows)
    verify_source(repo, subject, records(local_text), rows, snapshot=snapshot)
    mapping = "identical" if local == hosted else "same-blob-edits"
    return {
        "schema": pins["schema"],
        "binding_sha256": digest(raw),
        "subject": subject,
        "mapping": mapping,
        "status": "corresponds",
        "cli": cli,
        "hosted": app,
        "facts": {
            "corresponds": True,
            "mapping": mapping,
            "head_sha": subject["head_sha"],
            "cli_assessment": {
                "verdict": cli["assessment"]["verdict"],
                "verification_status": cli["assessment"]["verification_status"],
                "analysis_evidence_policy": cli["assessment"][
                    "analysis_evidence_policy"
                ],
                "verification_evidence_policy": cli["assessment"]["evidence_policy"],
                "exit_code": cli["assessment"]["exit_code"],
                "provider_calls": cli["assessment"]["provider_calls"],
            },
            "app_review": {
                "id": app["review"]["id"],
                "verdict": app["review"]["state"],
                "commit_id": app["review"]["commit_id"],
                "html_url": app["review"]["html_url"],
            },
            "check_run": {
                "check_id": app["check"]["id"],
                "check_name": app["check"]["name"],
                "check_head_sha": app["check"]["head_sha"],
                "check_conclusion": app["check"]["conclusion"],
                "run_id": app["run"]["id"],
                "run_head_sha": app["run"]["head_sha"],
                "run_html_url": app["run"]["html_url"],
            },
            "coverage": {
                "cli_complete": cli["coverage"]["complete"],
                "cli_paths": cli["coverage"]["covered_paths"],
                "cli_hunks": cli["coverage"]["covered_hunks"],
                "hosted_complete": app["coverage_complete"],
                "hosted_hunk_ids": app["reviewed_hunk_ids"],
            },
            "unresolved_findings": {
                "cli": cli["unresolved_findings"],
                "hosted": app["unresolved_findings"],
            },
        },
    }


def compare_envelope_typed(repo, trusted, evidence):
    """Compare #772 closed envelopes + 0.9.5 split typed CLI against hosted V6 App."""
    return _compare_envelope_typed(repo, read(trusted), evidence)


def compare(repo, trusted, evidence):
    raw = read(trusted)
    header = document(raw)
    if header.get("schema") == "review-correspondence/2":
        return _compare_envelope_typed(repo, raw, evidence)
    pins = binding(raw)
    subject = pins["subject"]
    local = read(evidence / "candidate.patch")
    hosted = read(evidence / "hosted.patch")
    _verify_candidate(evidence, pins, local)
    local_text = local.decode()
    cli = cli_facts(evidence, pins, local_text)
    rows = records(hosted.decode())
    app = app_facts(evidence, pins, hosted, rows)
    verify_source(repo, subject, records(local_text), rows)
    return {
        "schema": pins["schema"],
        "binding_sha256": digest(raw),
        "subject": subject,
        "mapping": "identical" if local == hosted else "same-blob-edits",
        "cli": cli,
        "hosted": app,
        "status": "corresponds",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "trusted", "evidence"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        report = json.dumps(
            compare(args.repo, args.trusted, args.evidence),
            sort_keys=True,
            allow_nan=False,
        )
        require(len(report) <= 4 * LIMIT, "report-size")
    except (
        OSError,
        OverflowError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        RecursionError,
        subprocess.SubprocessError,
    ) as exc:
        print(
            json.dumps(
                {
                    "status": "held",
                    "reason": str(exc) if isinstance(exc, Hold) else "invalid-evidence",
                }
            )
        )
        return 2
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
