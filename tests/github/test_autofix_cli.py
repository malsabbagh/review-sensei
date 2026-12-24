"""Drive both CLI entry points with an enrolled synthetic GitHub transport."""

import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from review_sensei_github import autofix_cli, cli
from test_autofix_enrollment import Controls
from test_autofix_preview import PATCH, stop_at

from review_sensei import cli as engine
from review_sensei.autofix import private
from review_sensei.cli import subcommands
from review_sensei.errors import ReviewInputError

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"), reason="POSIX operator store"
)


@pytest.fixture
def controls(tmp_path, monkeypatch):
    return Controls(tmp_path.resolve(), monkeypatch)


def propose(controls):
    return [
        "propose",
        "--enrollment",
        str(controls.root),
        "--pr",
        "example/rules#42",
        "--head",
        controls.history.head,
        "--finding",
        controls.history.label,
    ]


def inspect(controls, output, proposal="a" * 64):
    return [
        "inspect",
        "--enrollment",
        str(controls.root),
        "--expect-head",
        controls.history.head,
        "--output",
        str(output),
        "--proposal",
        proposal,
    ]


def invoke(capsys, argv, *, status=0, human=False):
    args = ["autofix", *argv]
    if not human:
        args.append("--json")
    rc = cli.main(args)
    out, err = capsys.readouterr()
    assert rc == status and not err
    assert "SENSITIVE_SENTINEL" not in out and "attempts" not in out
    return out.strip() if human else json.loads(out)


@pytest.mark.parametrize("prefix", [[], ["github"]])
@pytest.mark.parametrize("reader", [True, False])
def test_core_delegates_only_to_isolated_adapter_with_narrow_environment(
    monkeypatch, prefix, reader
):
    key = "REVIEWSENSEI_AUTOFIX_READ_TOKEN"
    env = {
        "PATH": "untrusted",
        "HOME": "untrusted",
        "PYTHONPATH": "checkout",
        "GITHUB_TOKEN": "synthetic-ignored",
        "SYNTHETIC_PROVIDER_KEY": "synthetic-ignored",
    }
    expected = {"PATH": os.defpath}
    if reader:
        expected[key] = env[key] = "synthetic-read-only"
    monkeypatch.setattr(
        subcommands, "os", SimpleNamespace(defpath=os.defpath, environ=env)
    )
    argv = ["autofix", "doctor", "--enrollment", "/synthetic", "--json"]

    def launch(args, **options):
        assert args == [sys.executable, "-I", "-B", "-m", "review_sensei_github", *argv]
        assert options == dict(check=False, env=expected)
        return SimpleNamespace(returncode=17)

    monkeypatch.setattr(engine, "subprocess", SimpleNamespace(run=launch))
    assert engine.main([*prefix, *argv]) == 17


def test_doctor_advertises_one_unverified_role_without_authenticating_github(
    controls, capsys
):
    argv = ["doctor", "--enrollment", str(controls.root)]
    report = invoke(capsys, argv)
    assert (
        report["schema"] == "sensei.autofix-preflight/1" and report["state"] == "ready"
    )
    role = report["role"]
    assert role["role"] == "code" and role["qualification"] == "synthetic"
    assert role["independently_verified_model"] is role["cost"] is None
    assert role["controller_submissions"] == report["github_writes"] == 0
    assert report["workload"] == {
        "read_paths": 0,
        "behavior_bytes": len(controls.history.scope.behavior),
        "warnings": [],
    }
    text = invoke(capsys, argv, human=True)
    assert "Autofix ready" in text and "synthetic-model" in text
    # A head pin alone does not turn preflight into a publication receipt.
    pinned = report | {"expected_head_sha": controls.history.head}
    assert autofix_cli._render(pinned, as_json=False) == text
    assert controls.commands == ["capabilities"] * 2
    assert not list((controls.root / "records").iterdir())


def test_doctor_holds_at_grant_expiry_without_starting_work(
    controls, capsys, monkeypatch
):
    monkeypatch.setattr(
        autofix_cli, "clock", lambda: controls.doc["grant"]["expires_at"]
    )
    report = invoke(capsys, ["doctor", "--enrollment", str(controls.root)], status=2)
    assert report["state"] == "held"
    assert report["reason"] == "autofix_check_code_qualification"
    assert controls.commands == ["capabilities"]
    assert not list((controls.root / "records").iterdir())


@pytest.mark.parametrize(
    "raw",
    [
        b"\xffSENSITIVE_SENTINEL",
        b"schema: 1\nschema: 1\n",
        b"schema: 1\nrouting:\n  default_profile: SENSITIVE_SENTINEL\n",
    ],
)
def test_enrolled_policy_drift_precedes_sanitized_parse_error(controls, capsys, raw):
    controls.write("policy.yml", raw)
    argv = ["doctor", "--enrollment", str(controls.root)]
    changed = invoke(capsys, argv, status=2)
    assert changed["state"] == "held" and changed["reason"] == "autofix_policy_changed"
    controls.doc["scope"]["policy_file_sha256"] = hashlib.sha256(raw).hexdigest()
    controls.save()
    invalid = invoke(capsys, argv, status=2)
    assert invalid["state"] == "held"
    assert invalid["reason"] == "autofix_policy_parse_failed"
    assert not controls.commands and not list((controls.root / "records").iterdir())


@pytest.mark.parametrize("change", ["missing-home", "unexpected-key"])
def test_malformed_code_enrollment_is_held_before_lookup(controls, capsys, change):
    code = controls.doc["code"]
    if change == "missing-home":
        del code["home"]
    else:
        code["SENSITIVE_SENTINEL"] = "not an installation field"
    controls.save()
    report = invoke(capsys, propose(controls), status=2)
    assert report["state"] == "held"
    assert report["reason"] == "autofix_invalid_enrollment"
    assert not controls.commands and not list((controls.root / "records").iterdir())


@pytest.mark.parametrize("duplicate", [b'"home":false', b'"ho\\u006de":null'])
@pytest.mark.parametrize("first", [False, True])
def test_duplicate_installation_field_is_never_a_last_value_wins_override(
    controls, capsys, duplicate, first
):
    doc = (controls.root / "enrollment.json").read_bytes()
    home = b'"home":null'
    assert doc.count(home) == 1
    pair = (duplicate, home) if first else (home, duplicate)
    controls.write("enrollment.json", doc.replace(home, b",".join(pair)))
    result = invoke(capsys, propose(controls), status=2)
    assert result["state"] == "held"
    assert result["reason"] == "autofix_invalid_enrollment"
    assert not controls.commands and not list((controls.root / "records").iterdir())


@pytest.mark.parametrize(
    "length,paths,warn", [(1535, 23, False), (1536, 0, True), (1, 24, True)]
)
def test_workload_counts_utf8_bytes_without_printing_behavior(
    controls, capsys, length, paths, warn
):
    controls.doc["scope"].update(
        behavior="é" * length, reads=[f"read{i}.json" for i in range(paths)]
    )
    controls.save()
    argv = ["doctor", "--enrollment", str(controls.root)]
    report = invoke(capsys, argv)["workload"]
    assert report["read_paths"] == paths and report["behavior_bytes"] == 2 * length
    assert bool(report["warnings"]) is warn
    text = invoke(capsys, argv, human=True)
    assert ("Near the request limit" in text) is warn and "é" not in text


def test_propose_resume_and_inspect_exact_proposal_no_remote_mutation(controls, capsys):
    initial = invoke(capsys, propose(controls))
    assert initial["state"] == "preview_ready"
    assert initial["workload"]["warnings"] == []
    assert (
        initial["head_sha"] == controls.history.head
        and initial["finding_id"] == controls.history.finding
    )
    assert (
        initial["before"]["verdict"] == "failure"
        and initial["after"]["verdict"] == "pass"
    )
    assert (
        initial["github_writes"] == 0
        and not initial["published"]
        and not initial["approved"]
    )
    selected = initial["proposal_digest"]
    assert invoke(capsys, propose(controls)) == initial
    text = invoke(capsys, propose(controls), human=True)
    for token in (
        "Autofix preview_ready",
        "example/rules#42",
        controls.history.head,
        controls.history.finding,
        "Checked paths rules.json",
        "Before failure",
        "after pass",
        selected,
        "autofix inspect",
        "No candidate execution",
    ):
        assert token in text
    assert str(controls.root) not in text
    output = controls.root.parent / "SENSITIVE_SENTINEL.patch"
    result = invoke(capsys, inspect(controls, output, selected))
    assert result["private_copy"] and result["proposal_digest"] == selected
    assert output.read_bytes() == PATCH and stat.S_IMODE(output.stat().st_mode) == 0o400
    second = output.with_suffix(".second")
    text = invoke(capsys, inspect(controls, second, selected), human=True)
    assert "Private copy verified." in text and second.read_bytes() == PATCH
    assert controls.ledger.effects == ["baseline", "propose", "verify"]
    assert controls.ledger.calls.count("export") == 1
    assert not list(controls.code.repository.iterdir())


@pytest.mark.parametrize(
    "extra",
    [
        ["--token", "SENSITIVE_SENTINEL"],
        ["--json"],
        ["--pr=other/repo#1"],
        ["--hea", "SENSITIVE_SENTINEL"],
        ["--model", "SENSITIVE_SENTINEL"],
        ["--publish"],
        ["--enrollment=/SENSITIVE_SENTINEL"],
        ["--enrollment", "SENSITIVE_SENTINEL"],
        ["--head", "SENSITIVE_SENTINEL"],
        ["--", "SENSITIVE_SENTINEL"],
        ["propose"],
    ],
)
def test_closed_command_shape_never_echoes_private_arguments(controls, capsys, extra):
    report = invoke(capsys, propose(controls) + extra, status=2)
    assert (
        report["reason"] == "autofix_invalid_command" and report["state"] == "refused"
    )
    assert not controls.commands


@pytest.mark.parametrize(
    "fault,reason",
    [
        ("pr", "wrong_subject"),
        ("head", "wrong_subject"),
        ("finding", "invalid_finding"),
        ("disabled", "disabled"),
        ("scope", "invalid_scope"),
        ("proposal", "wrong_proposal"),
    ],
)
def test_preflight_refusal_has_no_proposal_effect(controls, capsys, fault, reason):
    argv = propose(controls)
    if fault in ("pr", "head", "finding"):
        argv[argv.index("--" + fault) + 1] = "SENSITIVE_SENTINEL"
    elif fault == "proposal":
        argv = inspect(
            controls, controls.root.parent / "never.patch", "SENSITIVE_SENTINEL"
        )
    else:
        controls.doc["scope"].update(
            {"enabled": False} if fault == "disabled" else {"behavior": "é" * 2049}
        )
        controls.save()
    report = invoke(capsys, argv, status=2)
    assert report["state"] == "refused" and report["reason"] == "autofix_" + reason
    assert report["next_action"] and not controls.ledger.calls


@pytest.mark.parametrize(
    "path",
    [
        "relative",
        "existing",
        "symlink",
        "enrollment",
        "repository",
        "state",
        "venv",
        "operator-home",
    ],
)
def test_inspect_refuses_protected_outputs_before_any_dispatch(controls, capsys, path):
    base = controls.root.parent
    target = base / "private.patch"
    if path == "relative":
        target = Path("SENSITIVE_SENTINEL.patch")
    elif path == "existing":
        private.create(target, b"preserve")
    elif path == "symlink":
        target.symlink_to(base / "absent")
    elif path == "operator-home":
        home = base / "home"
        home.mkdir(mode=0o700)
        controls.doc.update(qualification="operator", fixture_sha256=None)
        controls.doc["grant"]["authentication"] = "existing-native-account"
        controls.doc["code"]["home"] = str(home)
        controls.save()
        target = home / "proposal.patch"
    else:
        parent = {
            "repository": controls.code.repository,
            "state": controls.code.state,
            "venv": controls.code.executable.parent,
            "enrollment": controls.root,
        }[path]
        target = parent / "proposal.patch"
    result = invoke(capsys, inspect(controls, target), status=2)
    assert result["reason"] == "autofix_unsafe_output" and result["state"] == "refused"
    assert not controls.commands
    if path == "existing":
        assert target.read_bytes() == b"preserve"
    if path == "symlink":
        assert target.is_symlink() and not target.exists()


@pytest.mark.parametrize(
    "fault",
    ["wrong-head", "wrong-digest", "patch-swap", "missing-patch", "missing-proposal"],
)
def test_inspect_never_exposes_a_stale_or_substituted_patch(
    controls, capsys, monkeypatch, fault
):
    selected = invoke(capsys, propose(controls))["proposal_digest"]
    output = controls.root.parent / "never.patch"
    args = inspect(controls, output, selected)
    if fault == "wrong-head":
        args[args.index("--expect-head") + 1] = "1" * 40
    elif fault == "wrong-digest":
        args[-1] = "0" * 64
    else:
        original = autofix_cli.preview

        def changed(*a, **kw):
            answer = original(*a, **kw)
            if fault == "missing-proposal":
                return SimpleNamespace(proposal=None)
            target = answer.record / "proposal.patch"
            target.unlink()
            if fault != "missing-patch":
                private.create(target, b"SENSITIVE_SENTINEL")
            return answer

        monkeypatch.setattr(autofix_cli, "preview", changed)
    report = invoke(capsys, args, status=2)
    assert (
        report["reason"]
        == "autofix_"
        + {
            "wrong-head": "wrong_subject",
            "wrong-digest": "wrong_proposal",
            "patch-swap": "patch_changed",
            "missing-patch": "patch_missing",
            "missing-proposal": "unverified_proposal",
        }[fault]
    )
    assert not output.exists() and controls.ledger.calls.count("propose") == 1
    if fault == "missing-patch":
        assert report["state"] == "held"
        assert controls.ledger.calls.count("export") == 1


@pytest.mark.parametrize(
    "phase,state,shown,next_step",
    [
        ("baseline", "disputed", "disputed", "Reassess"),
        ("propose", "needs_planning", "needs_planning", "scope"),
        ("propose", "held", "held", "Reconcile"),
        ("propose", "refused", "refused", "refusal"),
        ("verify", "failed", "unverified", "regression"),
    ],
)
def test_nonready_result_is_actionable_without_a_patch(
    controls, capsys, phase, state, shown, next_step
):
    stop_at(controls.ledger, phase, state)
    report = invoke(capsys, propose(controls), status=2)
    assert report["state"] == shown and next_step in report["next_action"]
    assert report["proposal_digest"] is report["patch_sha256"] is None
    text = invoke(capsys, propose(controls), status=2, human=True)
    assert (
        report["reason"] in text and next_step in text and "autofix inspect" not in text
    )


@pytest.mark.parametrize(
    "failure",
    [
        OSError("/private/SENSITIVE_SENTINEL"),
        ValueError("SENSITIVE_SENTINEL"),
        ReviewInputError(
            "SENSITIVE_SENTINEL", diagnostic="autofix_not-safe SENSITIVE_SENTINEL"
        ),
    ],
)
def test_untrusted_failure_details_are_withheld(controls, capsys, monkeypatch, failure):
    def broken(*args, **kwargs):
        raise failure

    monkeypatch.setattr(autofix_cli, "load_enrollment", broken)
    result = invoke(capsys, propose(controls), status=2)
    assert (
        result["state"] == "held" and result["reason"] == "autofix_evidence_unavailable"
    )
    assert str(controls.root) not in json.dumps(result) and not controls.commands


def test_missing_code_and_busy_owner_do_not_start_a_new_operation(controls, capsys):
    with private.exclusive(controls.root):
        result = invoke(capsys, propose(controls), status=2)
    assert (
        result["state"] == "held"
        and result["reason"] == "autofix_operation_in_progress"
    )
    controls.code.executable.unlink()
    result = invoke(capsys, propose(controls), status=2)
    assert (
        result["state"] == "held" and result["reason"] == "autofix_evidence_unavailable"
    )
    assert not controls.commands and not list((controls.root / "records").iterdir())


def test_missing_acknowledgement_reconciles_the_same_call_through_cli(controls, capsys):
    controls.ledger.interrupt = "propose"
    lost = invoke(capsys, propose(controls), status=2)
    assert lost["state"] == "held" and "Preserve" in lost["next_action"]
    resumed = invoke(capsys, propose(controls))
    assert resumed["state"] == "preview_ready"
    assert controls.ledger.calls == [
        "baseline",
        "propose",
        "baseline-only",
        "read",
        "verify",
        "export",
    ]


@pytest.mark.parametrize("action", ["doctor", "propose", "inspect"])
@pytest.mark.parametrize("human", [False, True])
def test_malformed_results_are_held_before_rendering(
    controls, capsys, monkeypatch, action, human
):
    args = {
        "doctor": ["doctor", "--enrollment", str(controls.root)],
        "propose": propose(controls),
        "inspect": inspect(controls, controls.root.parent / "export"),
    }[action]
    doc = {
        "schema": "sensei.autofix-preflight/1"
        if action == "doctor"
        else "sensei.autofix-preview/1",
        "state": "ready" if action == "doctor" else "preview_ready",
        "head_sha": "1" * 40,
        "expected_head_sha": "1" * 40,
        "private_detail": "SENSITIVE_SENTINEL",
    }
    for mutation in (
        dict(),
        dict(state="confirmed"),
        dict(schema="sensei.autofix-publication-observation/1"),
    ):
        monkeypatch.setattr(
            autofix_cli, "_execute", lambda _args, change=mutation: doc | change
        )
        report = invoke(capsys, args, status=2, human=human)
        if human:
            assert report.startswith("Autofix held")
        else:
            assert report["state"] == "held" and "private_detail" not in report
    assert not controls.ledger.effects


def test_preview_schema_selects_rendering_even_with_an_expected_head(
    controls, capsys, monkeypatch
):
    report = invoke(capsys, propose(controls))
    report["expected_head_sha"] = report["head_sha"]
    monkeypatch.setattr(autofix_cli, "_execute", lambda _args: report)
    text = invoke(capsys, propose(controls), human=True)
    assert "Target branch " + report["head_ref"] in text and "Receipt" not in text
    report.pop("before")
    for human in (False, True):
        invoke(capsys, propose(controls), status=2, human=human)


@pytest.mark.parametrize(
    "malformed",
    [
        dict(paths=[None]),
        dict(paths="rules.json"),
        dict(head_ref=None),
        dict(workload={"warnings": [None]}),
        dict(reason=[False]),
    ],
)
def test_preview_render_fields_reject_malformed_values_in_both_formats(
    controls, capsys, monkeypatch, malformed
):
    report = invoke(capsys, propose(controls)) | malformed
    monkeypatch.setattr(autofix_cli, "_execute", lambda _args: report)
    for human in (False, True):
        held = invoke(capsys, propose(controls), status=2, human=human)
        if human:
            assert held.startswith("Autofix held")
        else:
            assert held["reason"] == "autofix_evidence_unavailable"
    assert controls.ledger.effects == ["baseline", "propose", "verify"]


@pytest.mark.parametrize(
    "change", ["missing-after", "bad-after", "invalid-ref", "long-ref"]
)
def test_nonready_preview_is_checked_in_both_formats(
    controls, capsys, monkeypatch, change
):
    stop_at(controls.ledger, "baseline", "disputed")
    report = invoke(capsys, propose(controls), status=2)
    if change == "missing-after":
        report.pop("after")
    elif change == "bad-after":
        report["after"] = ["SENSITIVE_SENTINEL"]
    else:
        report["head_ref"] = (
            "topic\nSENSITIVE_SENTINEL" if change == "invalid-ref" else "x" * 256
        )
    monkeypatch.setattr(autofix_cli, "_execute", lambda _args: report)
    for human in (False, True):
        observed = invoke(capsys, propose(controls), status=2, human=human)
        if human:
            assert observed.startswith("Autofix held")
        else:
            assert observed["state"] == "held" and "head_ref" not in observed
    assert controls.ledger.effects == ["baseline"]
