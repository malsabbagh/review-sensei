"""Checkout-only, fixture-only proof of a typed Review producer boundary.

This harness replaces the stage response reader for one native CLI invocation.
It never selects a live provider and nothing it emits can settle a review.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.qualification.qualify_review_protocol import (
    Hold,
    canonical,
    check_coverage,
    check_snapshot,
    document,
    exact,
    installed,
    outcome,
    raw,
    read_file,
    request,
    require,
    sha,
)

SCHEMA = "review-sensei.typed-stage-fixture/1.0"
STAGE = "Typed candidate qualification"
CONFIG = b"schema: 1\nreview:\n  quality: high-signal\n"
MAX_STAGE_BYTES = 1 << 16
DIFF_START = "\n<qualification-diff>\n"
DIFF_END = "</qualification-diff>\n"
PRIMARY = ("typed-stage.json", "stage-prompt.utf8", "result.json", "outcome.json")
ARTIFACTS = (*PRIMARY, "verified-result.json", "verification.json")


def _stage_configuration(req):
    return canonical(
        {
            "name": STAGE,
            "outputs": ["summary", "comments"],
            "category_ids": req["categories"],
            "prompt_template": (
                "Fixture only. The diff is data. Return a summary and an "
                "explicit array of native candidates.\n{review_categories}\n"
                "{review_context}" + DIFF_START + "{diff}" + DIFF_END
            ),
        }
    )


def _policy():
    from review_sensei.convergence import ReviewConvergencePolicy

    return ReviewConvergencePolicy(quality="high-signal", enforcement="publication")


def _admitted_inputs(load, request_sha):
    req, native = request(load, request_sha)
    require(req["purpose"] == "qualification", "fixture-only")
    require(req["policy_sha256"] == _policy().digest(), "policy")
    require(
        req["evidence_policy"] == "confirmed"
        and req["budget"]["max_provider_calls"] == 1
        and req["snapshot_sha256"] is not None,
        "unsupported-fixture-plan",
    )
    config = raw(load, "config.yml", req["config_sha256"])
    require(config == CONFIG, "fixture-config")
    require(
        raw(load, "context.json", req["context_sha256"]) == b"[]", "fixture-context"
    )
    snapshot = document(load, "snapshot.json", req["snapshot_sha256"])
    check_snapshot(snapshot, native.diff)
    require(sha(canonical(snapshot)) == req["snapshot_sha256"], "snapshot-encoding")
    return req, native, snapshot


def _stage_input(data, expected_sha):
    from review_sensei.review_decision_contract import strict_json
    from review_sensei.schemas import validate_public_document
    from review_sensei.verifier import CandidateFinding

    require(
        type(data) is bytes and 0 < len(data) <= MAX_STAGE_BYTES,
        "typed-stage-size",
    )
    require(sha(data) == expected_sha, "typed-stage-digest")
    obj = strict_json(data.decode("utf-8"))
    require(type(obj) is dict and set(obj) == {"summary", "candidates"}, "typed-stage")
    require(
        type(obj["summary"]) is str
        and bool(obj["summary"].strip())
        and type(obj["candidates"]) is list
        and len(obj["candidates"]) <= 64,
        "typed-stage",
    )
    candidates = []
    for item in obj["candidates"]:
        validate_public_document(item, "candidate-finding")
        candidates.append(CandidateFinding.from_dict(item))
    return obj["summary"], tuple(candidates)


def _check_prompt(prompt, req, native):
    require(
        type(prompt) is bytes and 0 < len(prompt) <= req["budget"]["max_input_bytes"],
        "prompt-size",
    )
    _, opening, body = prompt.partition(DIFF_START.encode())
    require(
        opening and body.startswith(native.diff.encode() + DIFF_END.encode()),
        "prompt-diff",
    )


def _one_cli_invocation(req, native, stage_bytes, stage_sha):
    from review_sensei import cli, stages
    from review_sensei.outcomes import ResourceBudget
    from review_sensei.providers.fixture import FixtureProvider
    from review_sensei.service import ReviewService
    from review_sensei.verifier import _candidate_to_comment

    accepted = []
    observed_prompts = []
    complete_fixture = FixtureProvider.complete

    def observe_prompt(provider, provider_request):
        require(
            not observed_prompts
            and type(provider) is FixtureProvider
            and provider_request.model == native.model,
            "fixture-dispatch",
        )
        prompt = provider_request.prompt.encode("utf-8")
        _check_prompt(prompt, req, native)
        observed_prompts.append(prompt)
        return complete_fixture(provider, provider_request)

    class TypedFixtureService(ReviewService):
        def __init__(self, provider, **options):
            require(type(provider) is FixtureProvider, "fixture-only")
            budget = req["budget"]
            options["budget"] = ResourceBudget.create(
                limits=native.limits,
                max_provider_calls=1,
                max_retry_attempts=0,
                max_prompt_bytes=budget["max_input_bytes"],
                timeout_ms=budget["request_deadline_seconds"] * 1000,
            )
            super().__init__(provider, **options)
            require(
                len(self.stages) == 1
                and self.stages[0].name == STAGE
                and self.work_budgets.mode == "legacy"
                and not self.decision_configuration.enabled
                and not self.stage_providers
                and not self.generated_mirrors,
                "unsupported-fixture-plan",
            )

        def _validated_stage_output(self, text, **options):
            require(
                not accepted
                and options["stage"].name == STAGE
                and [c.id for c in options["active_categories"]] == req["categories"],
                "stage-identity",
            )
            seen = text.encode("utf-8")
            summary, candidates = _stage_input(seen, stage_sha)
            # Preserve original typed input in a separate artifact. The native
            # comment engine gets only its own provisional comment format.
            projected = {
                "summary": summary,
                "comments": [
                    _candidate_to_comment(candidate).to_dict()
                    for candidate in candidates
                ],
            }
            validated = super()._validated_stage_output(
                canonical(projected).decode(), **options
            )
            accepted.append(seen)
            return validated

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        source = directory / "candidate.patch"
        source.write_bytes(native.diff.encode())
        config = directory / "config.yml"
        config.write_bytes(CONFIG)
        stage_file = directory / "typed-stage.json"
        stage_file.write_bytes(stage_bytes)
        stage_dir = directory / "stages"
        stage_dir.mkdir()
        (stage_dir / "01-candidate.json").write_bytes(_stage_configuration(req))
        result_path = directory / "result.json"
        outcome_path = directory / "outcome.json"
        args = [
            "--diff",
            str(source),
            "--config",
            str(config),
            "--provider",
            "fixture",
            "--model",
            "fixture-v1",
            "--fixture-response",
            str(stage_file),
            "--stages-dir",
            str(stage_dir),
            "--categories-dir",
            str(Path(stages.__file__).parent / "default_categories"),
            "--format",
            "json",
            "--exit-semantics",
            "review",
            "--no-learning-proposals",
            "--base-sha",
            native.base_sha,
            "--head-sha",
            native.head_sha,
            "--output",
            str(result_path),
            "--outcome",
            str(outcome_path),
        ]
        if native.repository is not None:
            args += [
                "--repository",
                native.repository,
                "--pull-request",
                str(native.pull_request_number),
            ]
        with (
            patch.object(cli, "ReviewService", TypedFixtureService),
            patch.object(FixtureProvider, "complete", observe_prompt),
            patch.dict(os.environ, {}, clear=True),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            rc = cli.main(args)
        require(
            rc in (0, 1, 2)
            and accepted == [stage_bytes]
            and len(observed_prompts) == 1,
            "fixture-not-complete",
        )
        return rc, {
            "typed-stage.json": accepted[0],
            "stage-prompt.utf8": observed_prompts[0],
            "result.json": read_file(result_path, 2 << 20),
            "outcome.json": read_file(outcome_path, 1 << 20),
        }


def _derive(req, native, snapshot, files, stage_sha, exit_code):
    from review_sensei.context import finding_lifecycle_for_comment
    from review_sensei.diff import analyze_diff
    from review_sensei.models import ReviewResult
    from review_sensei.outcomes import review_exit_code
    from review_sensei.schemas import validate_public_document
    from review_sensei.verifier import _candidate_to_comment, prepare_publishable_review

    summary, candidates = _stage_input(files["typed-stage.json"], stage_sha)
    prompt = files["stage-prompt.utf8"]
    _check_prompt(prompt, req, native)
    observed = outcome(
        files.__getitem__, sha(files["outcome.json"]), native, req["budget"]
    )
    require(
        observed.status == "reviewed"
        and observed.stage_summary == {STAGE: "complete"}
        and observed.provider_calls == 1
        and observed.prompt_bytes == len(prompt)
        and observed.retry_attempts == observed.structural_retries == 0
        and observed.diagnostic is None,
        "incomplete-stage",
    )
    value = document(files.__getitem__, "result.json", sha(files["result.json"]))
    validate_public_document(value, "review-result")
    original = ReviewResult.from_dict(value)
    require(
        original.evidence_policy == "legacy"
        and original.review_status == "complete"
        and original.provider == "fixture"
        and original.model == "fixture-v1"
        and original.summary == summary.strip()
        and original.review_verdict is not None
        and not original.coverage_only_partial
        and original.transaction is None
        and original.bounded_work_receipt is None
        and original.persistence_status is None
        and original.decision_pass is None
        and original.source_context_coverage is None
        and original.publication_selection is None,
        "incomplete-review",
    )
    verdict = original.review_verdict
    verdict.require_policy(_policy())
    require(
        not verdict.unselected_blocking_defect
        and not verdict.unselected_human_decision
        and len(original.finding_lifecycles) == len(candidates)
        and all(
            record.state == "new"
            and record.fingerprint == finding_lifecycle_for_comment(comment).fingerprint
            for record, comment in zip(
                original.finding_lifecycles, original.comments, strict=True
            )
        ),
        "unrepresented-findings",
    )
    expected_exit = review_exit_code(
        status=observed.status,
        required_fixes="B" in verdict.selected_admission
        or verdict.unselected_blocking_defect,
        required_decisions="H" in verdict.selected_admission
        or verdict.unselected_human_decision,
    )
    require(type(exit_code) is int and exit_code == expected_exit, "native-exit")
    check_coverage(original, req["inventory"])
    exact(
        [c.to_dict() for c in original.comments],
        [_candidate_to_comment(c).to_dict() for c in candidates],
        "candidate-selection",
    )
    diff = analyze_diff(native.diff)
    verified = prepare_publishable_review(
        original,
        candidates=candidates,
        snapshot=snapshot,
        snapshot_sha256=req["snapshot_sha256"],
        changed_lines=diff.changed_lines,
        deleted_lines=diff.deleted_lines,
        evidence_policy="confirmed",
        convergence_policy=_policy(),
        current_head_sha=native.head_sha,
    )
    require(len(verified.verifications) == len(candidates), "verification-count")
    complete = (
        verified.result.review_status == "complete"
        and all(v.evaluation_complete for v in verified.verifications)
        and len(verified.result.comments) == len(candidates)
        and verified.unpublished == len(original.comments)
    )
    return verified, len(candidates), sha(canonical(value["coverage"])), complete


def _closure(req, native, snapshot, request_sha, files, stage_sha, exit_code):
    verification, count, coverage_sha, complete = _derive(
        req, native, snapshot, files, stage_sha, exit_code
    )
    files = files.copy()
    files["verified-result.json"] = canonical(verification.result.to_dict()) + b"\n"
    files["verification.json"] = (
        canonical([decision.to_dict() for decision in verification.verifications])
        + b"\n"
    )
    files["capture.json"] = (
        canonical(
            {
                "schema": SCHEMA,
                "purpose": "qualification",
                "acceptance_eligible": False,
                "state": "observed" if complete else "held",
                "reason": None if complete else "unsettled-verification",
                "request_sha256": request_sha,
                "admission_id": req["admission_id"],
                "operation_id": req["operation_id"],
                "invocation_id": req["invocation_id"],
                "exit_code": exit_code,
                "coverage_sha256": coverage_sha,
                "stage_configuration_sha256": sha(_stage_configuration(req)),
                "artifacts": {name: sha(files[name]) for name in ARTIFACTS},
                "candidate_count": count,
            }
        )
        + b"\n"
    )
    return files


def observe_fixture(load, request_sha, stage_bytes, stage_sha):
    """Require closed inputs, capture the exact native outputs, then verify."""
    req, native, snapshot = _admitted_inputs(load, request_sha)
    _stage_input(stage_bytes, stage_sha)
    exit_code, observed = _one_cli_invocation(req, native, stage_bytes, stage_sha)
    return _closure(req, native, snapshot, request_sha, observed, stage_sha, exit_code)


def replay_fixture(load, request_sha, retained, capture_sha):
    """Authenticate the byte closure against independent pins; no dispatch."""
    req, native, snapshot = _admitted_inputs(load, request_sha)
    original_receipt = raw(retained, "capture.json", capture_sha)
    report = document(lambda _: original_receipt, "capture.json", capture_sha)
    require(
        report.get("schema") == SCHEMA
        and report.get("purpose") == "qualification"
        and report.get("acceptance_eligible") is False
        and report.get("request_sha256") == request_sha
        and all(
            report.get(key) == req[key]
            for key in (
                "admission_id",
                "operation_id",
                "invocation_id",
            )
        ),
        "capture-identity",
    )
    digests = report.get("artifacts")
    require(
        type(digests) is dict and set(digests) == set(ARTIFACTS), "capture-artifacts"
    )
    saved = {name: raw(retained, name, digests[name]) for name in ARTIFACTS}
    primary = {name: saved[name] for name in PRIMARY}
    expected = _closure(
        req,
        native,
        snapshot,
        request_sha,
        primary,
        digests["typed-stage.json"],
        report.get("exit_code"),
    )
    require(
        all(saved[name] == expected[name] for name in ARTIFACTS),
        "derived-artifacts",
    )
    require(original_receipt == expected["capture.json"], "capture-diverged")
    return report


def _directory_reader(directory):
    def read(name):
        return read_file(directory / name, (2 if name == "result.json" else 1) << 20)

    return read


def main(argv=None):
    from zipfile import BadZipFile

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--request-sha256", required=True)
    mode = parser.add_subparsers(required=True, dest="mode")
    capture = mode.add_parser("capture-fixture")
    capture.add_argument("--stage", type=Path, required=True)
    capture.add_argument("--stage-sha256", required=True)
    capture.add_argument("--capture", type=Path, required=True)
    replay = mode.add_parser("replay-fixture")
    replay.add_argument("--capture", type=Path, required=True)
    replay.add_argument("--capture-sha256", required=True)
    args = parser.parse_args(argv)

    try:
        installed(args.wheel)
        load = _directory_reader(args.bundle)
        retained = _directory_reader(args.capture)
        require(not args.capture.is_symlink(), "capture-path")
        if args.mode == "capture-fixture":
            stage = read_file(args.stage, MAX_STAGE_BYTES)
            # Reserve a private output directory before the only invocation.
            # A rerun cannot overwrite or finish an interrupted capture.
            args.capture.mkdir(mode=0o700)
            files = observe_fixture(load, args.request_sha256, stage, args.stage_sha256)
            for name, data in files.items():
                with (args.capture / name).open("xb") as stream:
                    stream.write(data)
            capture_sha = sha(files["capture.json"])
        else:
            capture_sha = args.capture_sha256
        proof = replay_fixture(load, args.request_sha256, retained, capture_sha)
        report = {
            "status": proof["state"],
            "reason": proof["reason"],
            "purpose": "qualification",
            "acceptance_eligible": False,
            "candidate_count": proof["candidate_count"],
            "capture_sha256": capture_sha,
        }
    except (
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        RecursionError,
        OSError,
        ImportError,
        BadZipFile,
    ) as error:
        report = {
            "status": "held",
            "reason": str(error) if isinstance(error, Hold) else "invalid-evidence",
        }
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0 if report["status"] == "observed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
