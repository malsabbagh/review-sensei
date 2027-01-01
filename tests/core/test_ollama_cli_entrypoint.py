"""Exercise the standalone CLI against a counted synthetic Ollama executable."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from review_sensei import cli
from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.cli import review_command
from review_sensei.context import IncrementalReviewPlan, finding_lifecycle_for_comment
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.models import ReviewComment, ReviewRequest, ReviewResult
from review_sensei.providers.fixture import FixtureProvider
from review_sensei.providers.ollama_cli import OllamaCLIDecisionProvider, _OllamaCLI
from review_sensei.providers.registry import ProviderSettings, default_registry
from review_sensei.schemas import validate_public_document
from review_sensei.service import ReviewService
from review_sensei.session import LocalSessionLedger, SessionIdentity
from review_sensei.stages import Stage
from review_sensei.workspace_checkpoint import (
    PRODUCT_NAME,
    inspect_workspace_run,
    rebuild_derived_status,
)

ROOT = Path(__file__).resolve().parents[2]
BLOCKING = ROOT / "tests/fixtures/standalone-smoke/blocking-review.patch"
CLEAN = ROOT / "evaluation/v1/diffs/clean-guard.patch"
REVIEW_MODEL = "review-fixture-a:latest"
DECISION_MODEL = "decision-fixture-a:latest"

# This executable owns no server and knows nothing about the ReviewSensei
# adapter. It records actual model invocations and rejects unexpected commands.
FAKE_OLLAMA = r"""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
options = json.loads((root / "fixture.json").read_text())
args = sys.argv[1:]

if args == ["--version"]:
    print("ollama version is 0.40.26")
    raise SystemExit
command, model, *flags = args
assert model in options["models"], model
capability = options["models"][model]
if command == "show":
    print(f"  Capabilities\n    {capability}")
    if capability == "completion" and options["mode"] == "think-off":
        print("    thinking\n      levels    false, low, high")
    raise SystemExit
assert command == "run"
assert "--format=json" in flags or flags[flags.index("--format") + 1] == "json"
prompt = sys.stdin.read()
if prompt.startswith("Decode this JSON string as the review prompt."):
    serialized = prompt.split("\n", 1)[1]
    assert "logo.png" not in serialized
    prompt = json.loads(serialized)
question_options = []
for index, flag in enumerate(flags):
    key, _, value = flag.partition("=")
    if key == "--ask":
        question_options.append([])
    elif key == "--choice":
        question_options[-1].append((value or flags[index + 1]).split("=", 1)[0])

if question_options:
    assert capability == "decision"
    assert isinstance(json.loads(prompt), dict)
    role = "decision"
    answers = {}
    choices = ("behavioral_defect", "supported", "verify_further", "different_concern")
    for index, (labels, choice) in enumerate(zip(question_options, choices, strict=True), 1):
        assert choice in labels, labels
        answers[f"q{index}"] = {
            "type": "choice",
            "choice": choice,
            "probabilities": {label: float(label == choice) for label in labels},
            "confidence": 1,
        }
    if options["mode"] == "lookalike":
        response = {
            "model": model,
            "response": json.dumps({name: item["choice"] for name, item in answers.items()}),
            "done": True,
            "done_reason": "stop",
            "prompt_eval_count": 15,
            "eval_count": 8,
        }
    else:
        response = {
            "model": model,
            "answers": answers,
            "usage": {"input_tokens": 15, "output_tokens": 0},
        }
else:
    assert capability == "completion"
    packet = json.loads(prompt) if prompt.lstrip().startswith("{") else {}
    if "candidates" in packet and "instructions" in packet:
        role = "verification"
        response = {
            candidate["candidate_id"]: {
                "outcome": "supported",
                "evidence_sha256": [
                    entry if isinstance(entry, str) else entry["sha256"]
                    for entry in candidate["evidence"][:1]
                ],
            }
            for candidate in packet["candidates"]
        }
    else:
        role = "primary"
        response = {"summary": "Reviewed the supplied fixture.", "comments": []}
        if options["mode"] == "think-off":
            assert "--think=false" in flags
        if options["mode"] == "media":
            assert "a/docs/logo.png" in prompt and "b/docs/logo.png" in prompt
        if options["mode"] not in {"clean", "think-off"}:
            assert "start + page_size - 2" in prompt
            response["comments"].append({
                "path": "src/pagination.py",
                "line": 3,
                "side": "RIGHT",
                "body": "page_bounds(2, 10) returns (10, 18), omitting the last two entries.",
                "severity": "high",
                "category": "correctness",
            })

with (root / "calls.jsonl").open("a") as stream:
    stream.write(json.dumps([role, model]) + "\n")
print(json.dumps(response))
"""


@pytest.fixture
def ollama_fixture(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("the fake Ollama entry point is a POSIX executable")
    monkeypatch.chdir(tmp_path)
    for name in tuple(os.environ):
        if name.startswith(("OLLAMA_", "REVIEWSENSEI_", "SENSEI_")):
            monkeypatch.delenv(name)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable = bin_dir / "ollama"
    executable.write_text(f"#!{sys.executable}\n" + FAKE_OLLAMA, encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", os.pathsep.join((str(bin_dir), os.defpath)))
    monkeypatch.setattr(
        "socket.socket.connect", Mock(side_effect=AssertionError("network forbidden"))
    )

    def inventory(self, deadline):
        options = json.loads((bin_dir / "fixture.json").read_text(encoding="utf-8"))
        return {"models": [{"name": name, "model": name} for name in options["models"]]}

    monkeypatch.setattr(_OllamaCLI, "_inventory", inventory)

    def configure(
        mode,
        *,
        review_model=REVIEW_MODEL,
        decision_model=DECISION_MODEL,
        decision_capability="decision",
        stage_model=None,
    ):
        models = {review_model: "completion", decision_model: decision_capability}
        if stage_model is not None:
            models[stage_model] = "completion"
        (bin_dir / "fixture.json").write_text(
            json.dumps({"mode": mode, "models": models}),
            encoding="utf-8",
        )
        path = tmp_path / ".reviewsensei.yml"
        path.write_text(
            f"""schema: 1
inference:
  backend: ollama-cli
  model: {review_model}
decision:
  enabled: true
  provider: ollama-cli
  model: {decision_model}
""",
            encoding="utf-8",
        )
        return path

    def calls():
        log = bin_dir / "calls.jsonl"
        if not log.exists():
            return []
        return [tuple(json.loads(row)) for row in log.read_text().splitlines()]

    return configure, calls


@pytest.mark.parametrize("route", ["native", "mixed", "unified"])
def test_review_service_preserves_unqualified_cli_generation(
    ollama_fixture, tmp_path, route
):
    configure, calls = ollama_fixture
    configure("clean")
    provider = default_registry().create(
        ProviderSettings(name="ollama-cli", model=REVIEW_MODEL)
    )
    if route == "mixed":
        response = tmp_path / "review.json"
        response.write_text(
            '{"summary":"Fixture review.","comments":[]}', encoding="utf-8"
        )
        service = ReviewService(
            FixtureProvider(response),
            stages=(
                Stage("Native summary", "{diff}", ("summary",)),
                Stage("Fixture review", "{diff}", ("summary", "comments")),
            ),
            stage_providers={"Native summary": provider},
        )
    else:
        service = ReviewService(
            provider,
            work_budgets=ReviewWorkBudgets(mode="unified")
            if route == "unified"
            else None,
        )
    run = service.run(ReviewRequest(CLEAN.read_text(encoding="utf-8")))
    assert run.error is None
    assert run.result is not None
    assert run.result.provider == ("fixture" if route == "mixed" else "ollama-cli")
    assert run.result.review_status == "partial"
    assert run.result.provider_completion == "unqualified"
    assert run.result.comments == ()
    assert run.outcome.status == "action_required"
    assert run.outcome.provider_completion == "unqualified"
    assert calls() == [("primary", REVIEW_MODEL)]


def test_review_service_holds_unqualified_verification_only(ollama_fixture):
    configure, calls = ollama_fixture
    configure("native")
    verification = default_registry().create(
        ProviderSettings(name="ollama-cli", model=REVIEW_MODEL)
    )
    decision = DecisionConfiguration(
        enabled=True, provider="ollama-cli", model=DECISION_MODEL
    )
    service = ReviewService(
        FixtureProvider(BLOCKING.with_suffix(".json")),
        decision_configuration=decision,
        decision_provider=OllamaCLIDecisionProvider(decision),
        verification_provider=verification,
    )
    request = ReviewRequest(
        BLOCKING.read_text(encoding="utf-8"),
        repository="fixtures/review",
        pull_request_number=1,
        base_sha="a" * 40,
        head_sha="b" * 40,
    )
    previous_key = service.context_cache_key(replace(request, head_sha="c" * 40))
    assert previous_key is not None
    previous = finding_lifecycle_for_comment(
        ReviewComment(
            path="src/pagination.py",
            line=3,
            body="Negative page indexes can bypass validation.",
            symbol="page_bounds",
            defect_kind="invalid-boundary",
        )
    )
    assert previous.concern is not None
    incremental = IncrementalReviewPlan(
        previous_key=previous_key,
        previous_findings=(previous,),
        reviewed_paths=("src/pagination.py",),
        evidence_confirmed_concerns=(previous.concern,),
    )
    run = service.run(request, incremental=incremental)
    assert run.result is not None and run.result.decision_pass is not None
    assert run.result.provider == "fixture"
    assert run.result.coverage_mode == "incremental"
    assert run.result.review_status == "partial"
    assert run.result.provider_completion == "unqualified"
    assert run.result.decision_pass["status"] == "complete"
    assert run.result.decision_pass["verification_called"] is True
    assert run.outcome.status == "action_required"
    states = {
        finding.fingerprint: finding.state for finding in run.result.finding_lifecycles
    }
    assert states[previous.fingerprint] == "uncertain"
    assert calls() == [("decision", DECISION_MODEL), ("verification", REVIEW_MODEL)]


@pytest.mark.parametrize(
    ("mode", "review_model", "decision_model", "decision_capability"),
    [
        ("native", REVIEW_MODEL, DECISION_MODEL, "decision"),
        ("native", "review-fixture-b:latest", DECISION_MODEL, "decision"),
        ("native", REVIEW_MODEL, "decision-fixture-b:latest", "decision"),
        ("lookalike", REVIEW_MODEL, DECISION_MODEL, "decision"),
        ("unsupported", REVIEW_MODEL, DECISION_MODEL, "completion"),
        ("clean", REVIEW_MODEL, DECISION_MODEL, "decision"),
    ],
)
def test_standalone_ollama_runs_only_the_configured_stages(
    ollama_fixture, capsys, mode, review_model, decision_model, decision_capability
):
    configure, calls = ollama_fixture
    config = configure(
        mode,
        review_model=review_model,
        decision_model=decision_model,
        decision_capability=decision_capability,
    )
    diff = CLEAN if mode == "clean" else BLOCKING
    outcome_path = config.with_name("outcome.json")
    rc = cli.main(
        [
            "--config",
            str(config),
            "--diff",
            str(diff),
            "--format",
            "json",
            "--outcome",
            str(outcome_path),
        ]
    )
    output = capsys.readouterr()
    report = json.loads(output.out)
    outcome = json.loads(outcome_path.read_text(encoding="utf-8"))
    assert report["provider_completion"] == "unqualified"
    assert report["review_status"] == "partial"
    assert outcome["status"] == "action_required"
    assert outcome["provider_completion"] == "unqualified"
    assert "Provider completion is unqualified." in output.err
    assert rc == 2, output.err
    expected = [("primary", review_model)]
    if mode == "clean":
        assert report["comments"] == []
    else:
        assert (report["comments"][0]["path"], report["comments"][0]["line"]) == (
            "src/pagination.py",
            3,
        )
        decision = report["decision_pass"]
        assert decision["provider"] == "ollama-cli"
        if mode != "unsupported":
            expected.append(("decision", decision_model))
        if mode == "native":
            expected.append(("verification", review_model))
            assert decision["status"] == "complete"
            assert decision["verification_called"] is True
            assert decision["models"] == [
                {
                    "provider": "ollama-cli",
                    "requested_model": decision_model,
                    "actual_model": decision_model,
                    "actual_provider": None,
                    "input_tokens": 15,
                    "output_tokens": 0,
                }
            ]
        else:
            assert decision["status"] == "incomplete"
    assert calls() == expected


def test_registered_discovery_stage_uses_its_configured_ollama_model(
    ollama_fixture, tmp_path, monkeypatch, capsys
):
    configure, calls = ollama_fixture
    stage_model = "discovery-fixture:latest"
    config = configure("clean", stage_model=stage_model)
    stages = tmp_path / "stages"
    stages.mkdir()
    (stages / "discovery.json").write_text(
        json.dumps(
            {
                "id": "discovery",
                "name": "Discovery",
                "prompt_template": "{diff}",
                "outputs": ["summary", "comments"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SENSEI_REVIEW_PRIMARY_DISCOVERY_MODEL", stage_model)
    assert (
        cli.main(
            [
                "--config",
                str(config),
                "--diff",
                str(CLEAN),
                "--stages-dir",
                str(stages),
                "--format",
                "json",
            ]
        )
        == 2
    )
    assert json.loads(capsys.readouterr().out)["comments"] == []
    assert calls() == [("primary", stage_model)]


@pytest.mark.parametrize(
    ("exit_semantics", "expected_exit"), [("review", 2), ("operational", 1)]
)
def test_standalone_ollama_admits_native_think_option(
    ollama_fixture, capsys, exit_semantics, expected_exit
):
    configure, calls = ollama_fixture
    config = configure("think-off")
    code = cli.main(
        [
            "--config",
            str(config),
            "--diff",
            str(CLEAN),
            "--format",
            "json",
            "--exit-semantics",
            exit_semantics,
            "--provider-options",
            '{"ollama-cli":{"think":false}}',
        ]
    )
    output = capsys.readouterr()
    assert code == expected_exit, output.err
    report = json.loads(output.out)
    validate_public_document(report, "review-result")
    assert report["comments"] == []
    assert report["review_status"] == "partial"
    assert ReviewResult.from_dict(report).provider_completion == "unqualified"
    assert calls() == [("primary", REVIEW_MODEL)]


@pytest.mark.parametrize(
    "artifact_option",
    [
        "--recovery-artifact",
        "--configuration-context-output",
        "--admission-context-output",
    ],
)
def test_standalone_ollama_refuses_publication_artifacts_before_dispatch(
    ollama_fixture, tmp_path, capsys, artifact_option
):
    configure, calls = ollama_fixture
    config = configure("clean")
    artifact = tmp_path / "publication.json"
    assert (
        cli.main(
            [
                "--config",
                str(config),
                "--diff",
                str(CLEAN),
                "--local-session",
                "--session-ledger",
                str(tmp_path / "ledger"),
                artifact_option,
                str(artifact),
            ]
        )
        == 2
    )
    assert "cannot produce publication artifacts" in capsys.readouterr().err
    assert not artifact.exists()
    assert calls() == []


@pytest.mark.parametrize("includes_source", [True, False])
def test_standalone_ollama_media_coverage(
    ollama_fixture, tmp_path, capsys, includes_source
):
    configure, calls = ollama_fixture
    config = configure("media")
    diff = tmp_path / "media.patch"
    diff.write_text(
        "diff --git a/docs/logo.png b/docs/logo.png\n"
        "index 3e7aba0..a68261a 100644\n"
        "Binary files a/docs/logo.png and b/docs/logo.png differ\n"
        + (BLOCKING.read_text(encoding="utf-8") if includes_source else ""),
        encoding="utf-8",
    )
    outcome_path = tmp_path / "outcome.json"
    args = [
        "--config",
        str(config),
        "--diff",
        str(diff),
        "--format",
        "json",
        "--outcome",
        str(outcome_path),
    ]
    if not includes_source:
        args.append("--orchestrate-large-changes")
    code = cli.main(args)
    output = capsys.readouterr()
    assert code == 2
    outcome = json.loads(outcome_path.read_text(encoding="utf-8"))
    if includes_source:
        assert "partial_coverage" in output.err
        assert any(
            item["path"] == "src/pagination.py" and item["line"] == 3
            for item in json.loads(output.out)["comments"]
        )
        assert calls()[0] == ("primary", REVIEW_MODEL)
        assert outcome["provider_completion"] == "unqualified"
    else:
        assert "provider_completion" not in outcome
        assert "Provider completion is unqualified." not in output.err
        assert calls() == []


def test_standalone_ollama_restart_after_checkpoint_spends_no_more_calls(
    ollama_fixture, tmp_path, monkeypatch, capsys
):
    configure, calls = ollama_fixture
    config = configure("native")
    workspace = tmp_path / "workspace"
    ledger_path = tmp_path / "ledger"
    common = [
        "--config",
        str(config),
        "--diff",
        str(BLOCKING),
        "--format",
        "json",
        "--no-learning-proposals",
        "--local-session",
        "--session-ledger",
        str(ledger_path),
        "--sensei-dir",
        str(workspace),
    ]
    project = review_command._project_cli_local_workspace

    def interrupt_after_checkpoint(**kwargs):
        project(**kwargs)
        raise KeyboardInterrupt

    def outcome(attempt):
        return tmp_path / f"outcome-{attempt}.json"

    with monkeypatch.context() as interrupted:
        interrupted.setattr(
            review_command, "_project_cli_local_workspace", interrupt_after_checkpoint
        )
        assert cli.main([*common, "--outcome", str(outcome(0))]) == 130
        assert "cancelled" in capsys.readouterr().err

    initial = json.loads(outcome(0).read_text())
    assert initial["provider_calls"] == 3
    assert initial["provider_completion"] == "unqualified"
    ledger = LocalSessionLedger(ledger_path)
    identity = SessionIdentity(initial["repository"], initial["pull_request_number"])
    settled = ledger.load(identity)
    assert settled.status == "ok"
    assert settled.record is not None and settled.record.transaction is not None
    transaction = settled.record.transaction
    assert transaction.head_sha == initial["head_sha"]
    retained = ledger.load_retained_checkpoint_result(identity, transaction=transaction)
    assert retained is not None
    assert retained.provider_completion == "unqualified"
    assert retained.review_status == "partial"
    assert retained.content_digest() == transaction.result_sha256
    assert settled.record.completed_initial_reviews == 0
    status = rebuild_derived_status(workspace, verify_artifacts=True)
    assert status["issues"] == []
    runs = status["products"][PRODUCT_NAME]["runs"]
    assert len(runs) == 1
    namespace = runs[0]["run_namespace"]
    checkpoint = inspect_workspace_run(workspace, namespace)
    assert checkpoint["latest_acknowledgment_state"] == "acknowledged"
    assert checkpoint["latest_native_operation_id"] is not None
    assert checkpoint["checkpoint_count"] >= 1

    # Use the package under test even when pytest was launched with a relative
    # PYTHONPATH and the isolated replay process starts in another directory.
    replay_env = {
        **os.environ,
        "PYTHONPATH": str(Path(cli.__file__).resolve().parents[2]),
    }
    for attempt in (1, 2):
        restarted = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "review_sensei",
                *common,
                "--outcome",
                str(outcome(attempt)),
            ],
            capture_output=True,
            text=True,
            env=replay_env,
            timeout=30,
        )
        assert restarted.returncode == 2, restarted.stderr
        assert outcome(attempt).is_file(), restarted.stderr
        replay = json.loads(outcome(attempt).read_text())
        assert replay["provider_calls"] == 0
        assert replay["provider_completion"] == "unqualified"
        assert replay["status"] == "action_required"
        assert replay["diagnostic"] == "qualification_unverified"
        assert "Provider completion is unqualified." in restarted.stderr
        report = json.loads(restarted.stdout)
        assert report["provider_completion"] == "unqualified"
        assert report["review_status"] == "partial"
        assert "transaction" not in report
        assert report["comments"] == retained.to_dict()["comments"]
        assert report["decision_pass"] == retained.to_dict()["decision_pass"]
        assert replay["head_sha"] == initial["head_sha"]
        assert replay["base_sha"] == initial["base_sha"]
        projected = inspect_workspace_run(workspace, namespace)
        assert (
            projected["latest_native_operation_id"]
            == checkpoint["latest_native_operation_id"]
        )
        assert ledger.load(identity).record == settled.record
        assert projected["artifact_errors"] == []
        assert projected["authoritative_approval"] is False

    assert calls() == [
        ("primary", REVIEW_MODEL),
        ("decision", DECISION_MODEL),
        ("verification", REVIEW_MODEL),
    ]
