"""Offline v1 projection check for independently admitted Review captures.

The trusted caller supplies both raw envelope hashes from separate records.
A matching projection is not a grant to run, publish, import or approve.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import zipfile
from importlib import metadata
from pathlib import Path

from jsonschema import Draft202012Validator, SchemaError

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "docs/protocol/review/v1"
MIB = 1 << 20


class Hold(ValueError):
    """A bounded reason, never native evidence or a path."""


def require(ok, reason):
    if not ok:
        raise Hold(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def exact(actual, expected, reason):
    require(canonical(actual) == canonical(expected), reason)


def raw(load, name, expected):
    value = load(name)
    require(
        type(value) is bytes
        and 0 < len(value) <= (2 * MIB if name == "result.json" else MIB),
        "size",
    )
    require(sha(value) == expected, "digest")
    return value


def document(load, name, expected):
    from review_sensei.review_decision_contract import strict_json

    value = strict_json(raw(load, name, expected).decode("utf-8"))
    require(type(value) is dict, "document")
    canonical(value)  # Also refuse non-finite numbers such as 1e999.
    return value


def wire(load, name, expected):
    data = document(load, name + ".json", expected)
    schema = json.loads((SCHEMAS / (name + ".schema.json")).read_bytes())
    Draft202012Validator.check_schema(schema)
    require(Draft202012Validator(schema).is_valid(data), "schema")

    # Draft 2020-12 integers include 1.0; the byte protocol does not.
    def scalar(v):
        if isinstance(v, dict):
            return all(scalar(x) for x in v.values())
        if isinstance(v, list):
            return all(scalar(x) for x in v)
        if isinstance(v, str):
            return v.isprintable() and bool(v.strip()) and len(v.encode()) <= 4096
        return type(v) is not float

    require(scalar(data), "wire-value")
    return data


def request(load, expected):
    """Rebuild the native request only from the pinned, closed projection."""
    from review_sensei.models import ReviewRequest
    from review_sensei.review_decision_contract import strict_json
    from review_sensei.schemas import validate_public_document
    from review_sensei.validation import ReviewLimits, TotalWorkBudget

    req = wire(load, "request", expected)
    candidate = document(load, "candidate.json", req["candidate_sha256"])
    exact(candidate, req["candidate"], "candidate")
    require(
        candidate["base_commit"] == req["merge_base_sha"]
        and candidate["commit"] not in (req["base_sha"], req["merge_base_sha"])
        and "0" * 40
        not in (
            req["base_sha"],
            req["merge_base_sha"],
            candidate["commit"],
            candidate["tree"],
        )
        and (
            req["repository"] is None
            or req["repository"].split("/")[-1] not in (".", "..")
        )
        and (req["repository"] is None) == (req["pull_request_number"] is None)
        and len({req["operation_id"], req["admission_id"], req["invocation_id"]}) == 3,
        "subject",
    )
    route = req["route"]
    target = (
        req["purpose"],
        route["profile"],
        route["provider"],
        route["resolved_provider"],
        route["destination"],
    )
    require(
        target == ("qualification", "fixture", "fixture", "fixture", "fixture")
        and route["model"] == "fixture-v1"
        or target
        == ("independent-cli", "local-ollama", "local-ollama", "ollama", "loopback")
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]*", route["model"])
        and ":cloud" not in route["model"].lower()
        and not route["model"].lower().endswith("-cloud")
        or target
        == (
            "independent-cli",
            "deep-verification",
            "cloud-ollama",
            "ollama",
            "https://ollama.com/api",
        )
        and route["model"] == "deepseek-v4.1-flash:cloud",
        "route",
    )
    # These are admitted producer inputs, not settings to load or execute.
    raw(load, "config.yml", req["config_sha256"])
    context = strict_json(raw(load, "context.json", req["context_sha256"]).decode())
    require(type(context) in (list, dict), "context")
    canonical(context)
    patch = raw(load, "candidate.patch", candidate["diff_sha256"]).decode()
    inventory = document(load, "inventory.json", req["inventory_sha256"])
    from review_sensei.diff_inventory import build_diff_inventory

    require(callable(build_diff_inventory), "capability")
    validate_public_document(inventory, "diff-inventory")
    exact(inventory, build_diff_inventory(patch), "inventory")
    exact(inventory, req["inventory"], "inventory")
    budget = req["budget"]
    require(
        budget["request_deadline_seconds"] <= budget["deadline_seconds"], "deadline"
    )
    native = ReviewRequest(
        diff=patch,
        repository=req["repository"],
        pull_request_number=req["pull_request_number"],
        base_sha=req["merge_base_sha"],
        head_sha=candidate["commit"],
        model=route["model"],
        active_category_ids=tuple(req["categories"]),
        limits=ReviewLimits(max_prompt_bytes=budget["max_input_bytes"]),
        work_budget=TotalWorkBudget(max_provider_calls=budget["max_provider_calls"]),
        propose_learnings=False,
    )
    return req, native


def outcome(load, stamp, native, budget):
    from review_sensei.outcomes import RunOutcome
    from review_sensei.schemas import validate_public_document

    if stamp is None:
        return None
    data = document(load, "outcome.json", stamp)
    validate_public_document(data, "run-outcome")
    observed = RunOutcome(**{k: v for k, v in data.items() if k != "schema_version"})
    exact(observed.to_dict(), data, "outcome")
    require(
        observed.repository == native.repository
        and observed.pull_request_number == native.pull_request_number
        and observed.base_sha == native.base_sha
        and observed.head_sha == native.head_sha,
        "snapshot",
    )
    require(
        observed.provider_calls <= budget["max_provider_calls"]
        and observed.prompt_bytes <= budget["max_input_bytes"]
        and observed.elapsed_ms <= budget["deadline_seconds"] * 1000,
        "budget",
    )
    return observed


def assessment(load, receipt, req):
    from review_sensei.models import ReviewResult
    from review_sensei.schemas import validate_public_document

    stamp = receipt["result_sha256"]
    if stamp is None:
        require(
            not receipt["findings"]
            and all(
                receipt[key] is None
                for key in ("coverage_sha256", "verdict_sha256", "evidence_policy")
            ),
            "missing-result",
        )
        return None
    data = document(load, "result.json", stamp)
    validate_public_document(data, "review-result")
    result = ReviewResult.from_dict(data)
    if result.coverage:
        exact(result.coverage.to_dict(), data["coverage"], "coverage")
    require(
        data.get("evidence_policy")
        == receipt["evidence_policy"]
        == req["evidence_policy"]
        and result.provider == req["route"]["resolved_provider"]
        and result.model == req["route"]["model"],
        "result",
    )
    for target, source in (
        ("coverage_sha256", "coverage"),
        ("verdict_sha256", "review_verdict"),
    ):
        val = data.get(source)
        require(
            receipt[target] == (sha(canonical(val)) if val is not None else None),
            "projection",
        )
    if result.review_verdict:
        require(result.review_verdict.policy_digest == req["policy_sha256"], "policy")
        result.review_verdict.restore_comments(result.comments)
    return result


def check_coverage(result, inventory):
    # 0.9.4 can sort per-file summaries independently of patch order.
    # The original enumeration and 1-based hunk sequence remain ordered.
    coverage = result.coverage
    require(
        coverage
        and result.coverage_mode == "full"
        and coverage.fully_reviewed
        and list(coverage.enumerated_paths) == inventory["paths"]
        and sorted(f.path for f in coverage.files) == sorted(inventory["paths"])
        and all(row.reason is None for row in (*coverage.files, *coverage.hunks)),
        "coverage",
    )
    exact(
        [{"index": h.index, "path": h.path} for h in coverage.hunks],
        inventory["hunks"],
        "coverage",
    )


def findings(load, rows, native, result, snapshot):
    """Bind the selected findings; replay the native verifier, not a model."""
    from review_sensei.context import finding_lifecycle_for_comment
    from review_sensei.convergence import ReviewConvergencePolicy
    from review_sensei.diff import analyze_diff
    from review_sensei.human_assessment import finding_instance_fingerprint
    from review_sensei.models import ReviewResult
    from review_sensei.review_verdict import comment_admission
    from review_sensei.schemas import validate_public_document
    from review_sensei.verifier import CandidateFinding, prepare_publishable_review

    require(
        len(rows) == len(result.comments) == len(result.finding_lifecycles),
        "finding-count",
    )
    if not rows:
        return
    require(snapshot and result.evidence_policy == "confirmed", "finding-evidence")
    policy = ReviewConvergencePolicy(quality="high-signal", enforcement="publication")
    result.review_verdict.require_policy(policy)
    candidates = []
    decisions = []
    for i, row in enumerate(rows, 1):
        candidate = document(load, f"finding-{i}.json", row["candidate_finding_sha256"])
        validate_public_document(candidate, "candidate-finding")
        candidates.append(CandidateFinding.from_dict(candidate))
        verification = document(
            load, f"verification-{i}.json", row["verification_result_sha256"]
        )
        validate_public_document(verification, "verification-result")
        decisions.append(verification)
    diff = analyze_diff(native.diff)
    prepared = prepare_publishable_review(
        ReviewResult(
            "Replay", (), result.provider, result.model, review_status="complete"
        ),
        candidates=candidates,
        snapshot=snapshot,
        snapshot_sha256=sha(canonical(snapshot)),
        evidence_policy="confirmed",
        changed_lines=diff.changed_lines,
        deleted_lines=diff.deleted_lines,
        convergence_policy=policy,
    )
    require(
        not prepared.unpublished and prepared.result.review_status == "complete",
        "verification",
    )
    require(
        comment_admission(prepared.result.comments)
        == result.review_verdict.selected_admission,
        "admission",
    )
    instances = set()
    for row, expected, decision, comment, original, lifecycle in zip(
        rows,
        decisions,
        prepared.verifications,
        prepared.result.comments,
        result.comments,
        result.finding_lifecycles,
        strict=True,
    ):
        exact(expected, decision.to_dict(), "verification")
        exact(comment.to_dict(), original.to_dict(), "finding")
        instance = finding_instance_fingerprint(comment)
        require(
            decision.evaluation_complete
            and decision.disposition == row["disposition"] == "confirmed"
            and instance == row["instance_sha256"]
            and instance not in instances
            and finding_lifecycle_for_comment(comment).fingerprint
            == lifecycle.fingerprint
            == row["fingerprint"]
            and lifecycle.state == "new",
            "finding-identity",
        )
        instances.add(instance)


def check_snapshot(snapshot, patch):
    """Check post-images against the Git inventory in the admitted patch.

    Abbreviated Git blob IDs are consistency checks, not trust anchors. The
    independent request digest binds the full snapshot and candidate bytes.
    """
    from review_sensei.diff import analyze_diff

    rows = analyze_diff(patch).file_records
    require(
        set(snapshot) == {r.new_path for r in rows if r.new_path}, "snapshot-source"
    )
    for row in rows:
        if row.new_path is None:
            continue
        body = snapshot[row.new_path]
        require(type(body) is str and "\0" not in body, "snapshot-source")
        raw_blob = body.encode()
        oid = hashlib.sha1(
            f"blob {len(raw_blob)}\0".encode() + raw_blob, usedforsecurity=False
        ).hexdigest()
        match = re.search(
            r"^index [0-9a-f]{4,40}\.\.([0-9a-f]{4,40})(?: (?:100644|100755))?$",
            row.header,
            re.MULTILINE,
        )
        require(match and oid.startswith(match[1]), "snapshot-source")


def inspect_capture(load, request_sha, review_sha):
    """Compare immutable bytes. A consistent fixture is still only a fixture."""
    from review_sensei.outcomes import review_exit_code

    req, native = request(load, request_sha)
    snapshot = None
    if req["snapshot_sha256"] is not None:
        snapshot = document(load, "snapshot.json", req["snapshot_sha256"])
        check_snapshot(snapshot, native.diff)
    receipt = wire(load, "review", review_sha)
    require(
        receipt["request_sha256"] == request_sha
        and receipt["invocation_id"] == req["invocation_id"],
        "invocation",
    )
    observed = outcome(load, receipt["outcome_sha256"], native, req["budget"])
    result = assessment(load, receipt, req)
    proof = {
        "status": "held",
        "assessment": "incomplete",
        "purpose": req["purpose"],
        "request_sha256": request_sha,
        "review_sha256": review_sha,
        "provider_calls": None if observed is None else observed.provider_calls,
        **{
            k: receipt[k]
            for k in (
                "exit_code",
                "execution_effect",
                "publication",
                "recovery",
                "evidence_policy",
            )
        },
        "obligation_count": len(receipt["obligations"]),
        "finding_count": len(receipt["findings"]),
    }
    if not observed or not result or receipt["exit_code"] is None:
        return {**proof, "reason": "interrupted"}
    verdict = result.review_verdict
    if not verdict:
        return {**proof, "reason": "missing-verdict"}
    if not (
        observed.status == "reviewed"
        and observed.diagnostic is None
        and observed.stage_summary
        and set(observed.stage_summary.values()) == {"complete"}
        and result.review_status == "complete"
        and not result.coverage_only_partial
        and result.persistence_status is None
        and result.bounded_work_receipt is None
        and result.transaction is None
        and result.decision_pass is None
        and result.publication_selection is None
        and result.source_context_coverage is None
    ):
        return {**proof, "reason": "incomplete"}
    check_coverage(result, req["inventory"])
    findings(load, receipt["findings"], native, result, snapshot)
    expected_exit = review_exit_code(
        status=observed.status,
        required_fixes="B" in verdict.selected_admission
        or verdict.unselected_blocking_defect,
        required_decisions="H" in verdict.selected_admission
        or verdict.unselected_human_decision,
    )
    require(receipt["exit_code"] == expected_exit, "exit")
    if expected_exit or receipt["findings"]:
        return {
            **proof,
            "reason": "findings",
            "assessment": "decision-required" if expected_exit == 2 else "findings",
        }
    if (
        receipt["execution_effect"] != "confirmed"
        or receipt["publication"] != "not_requested"
        or receipt["recovery"] != "none"
        or receipt["obligations"]
    ):
        return {**proof, "reason": "outstanding"}
    if receipt["evidence_policy"] != "confirmed":
        return {**proof, "reason": "legacy-evidence"}
    if req["purpose"] != "qualification":
        # 0.9.4 emits only legacy CLI evidence. Its separate publication
        # verifier does not bind complete candidate provenance and coverage.
        reason = (
            "producer-unqualified" if observed.provider_calls else "missing-submission"
        )
        return {**proof, "reason": reason}
    return {**proof, "status": "consistent", "assessment": "clean"}


def read_file(path, maximum):
    require(path.is_file() and not path.is_symlink(), "missing-file")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    require(0 < len(data) <= maximum, "size")
    return data


def installed(archive):
    """Check the selected #680 archive and installed payload, not just --version."""
    from importlib.util import find_spec

    lock = json.loads((ROOT / "docs/validation/review-0.9.4.lock.json").read_bytes())[
        "core"
    ]
    data = read_file(archive, 4 * MIB)
    require(sha(data) == lock["sha256"], "wheel")
    dist = metadata.distribution("review-sensei")
    package = Path(dist.locate_file("review_sensei"))
    spec = find_spec("review_sensei")
    require(
        dist.version == lock["version"]
        and spec
        and spec.origin
        and Path(spec.origin).resolve() == (package / "__init__.py").resolve(),
        "installed",
    )
    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        members = {name for name in wheel.namelist() if not name.endswith("/")}
        require("review_sensei/diff_inventory.py" in members, "capability")
        installed_files = {
            p.relative_to(package.parent).as_posix()
            for p in package.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        }
        require(
            installed_files == {n for n in members if n.startswith("review_sensei/")},
            "installed",
        )
        for name in members:
            if name.endswith(".dist-info/RECORD"):
                continue  # Rewritten at installation.
            source = Path(dist.locate_file(name))
            require(read_file(source, 4 * MIB) == wheel.read(name), "installed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for opt in ("bundle", "wheel"):
        parser.add_argument("--" + opt, type=Path, required=True)
    for opt in ("request-sha256", "review-sha256"):
        parser.add_argument("--" + opt, required=True)
    args = parser.parse_args(argv)
    remaining = 8 * MIB

    def load(name):
        nonlocal remaining
        # Names come only from this adapter, never from a manifest.
        limit = 2 * MIB if name == "result.json" else MIB
        data = read_file(args.bundle / name, min(limit, remaining))
        remaining -= len(data)
        return data

    try:
        installed(args.wheel)
        report = inspect_capture(load, args.request_sha256, args.review_sha256)
    except (
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        OverflowError,
        RecursionError,
        OSError,
        ImportError,
        zipfile.BadZipFile,
        SchemaError,
    ) as error:
        report = {
            "status": "held",
            "reason": str(error) if isinstance(error, Hold) else "invalid-evidence",
        }
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0 if report["status"] == "consistent" else 2


if __name__ == "__main__":
    raise SystemExit(main())
