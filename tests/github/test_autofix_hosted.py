"""Controller registration, source retention and event-to-preview wiring."""

import sys
from dataclasses import replace
from types import SimpleNamespace

import pytest
from review_sensei_github import autofix_hosted as hosted
from review_sensei_github.v6_autofix_ingress import HostedAutofixCommand
from test_autofix_cli import inspect, invoke, propose
from test_autofix_contract import arguments
from test_autofix_enrollment import Controls
from test_autofix_preview import PATCH, CodeLedger

from review_sensei.autofix import private
from review_sensei.autofix.admission import CodeIdentity
from review_sensei.errors import ReviewInputError

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"), reason="POSIX controller"
)


def enrollment(base, monkeypatch):
    box = Controls(base, monkeypatch)
    box.doc["grant"]["execution"] = "hosted"
    box.save()
    en = box.load()
    gh = box.history
    command = HostedAutofixCommand(
        gh.scope.repository,
        gh.scope.repository_id,
        gh.scope.pull_request,
        gh.source.actor_id,
        gh.source.actor_login,
        gh.source.comment_id,
        gh.source.created_at,
        "propose",
        gh.label,
    )
    facts = arguments()
    for name in ("baseline", "verification"):
        facts[name]["oracle_sha256"] = gh.scope.oracle_sha256
    identity = CodeIdentity("codex", "synthetic-model", en.grant.configuration_sha256)
    ledger = CodeLedger(
        gh.admit(hosted=True), SimpleNamespace(identity=identity), facts
    )
    binding = {
        "schema": "sensei.autofix-host-enrollment/1",
        "control_sha256": en.control_sha256,
        "controller": str(base / "controller"),
        "service": str(base / "service"),
        "controller_id": "12345678-1234-4123-8123-abcdefabcdef",
    }
    private.record(box.root / "host.json", en.key, binding)

    def observe(runtime, action, **options):
        assert (
            runtime.installation == en.code
            and runtime.controller_id == binding["controller_id"]
        )
        box.commands.append(action)
        if action == "capabilities":
            return box.caps
        return ledger.invoke(action, **options)

    monkeypatch.setattr(hosted.HostRuntime, "invoke", observe)
    return box, command, ledger, binding


@pytest.fixture
def case(tmp_path, monkeypatch):
    return enrollment(tmp_path.resolve(), monkeypatch)


def test_replay_reopens_same_admission_and_uses_private_inspection(case, capsys):
    box, command, ledger, _ = case
    root = box.root
    doctor = invoke(capsys, ["doctor", "--enrollment", str(root)])
    assert doctor["role"]["execution"] == "hosted"
    assert invoke(capsys, propose(box), status=2)["state"] == "refused"
    result = hosted.handle(root, command)
    assert (
        result.state == "preview_ready"
        and result.before == "fail"
        and result.after == "pass"
    )
    assert hosted.original(box.load()) == command
    assert hosted.handle(root, command) == result
    destination = root.parent / "out.patch"
    assert invoke(capsys, inspect(box, destination, result.proposal_digest))[
        "private_copy"
    ]
    assert private.read(destination) == PATCH
    assert ledger.effects == ["baseline", "propose", "verify"]
    assert ledger.calls.count("export") == 1


@pytest.mark.parametrize(
    "change",
    [
        {"actor_id": 3},
        {"actor_login": "imposter"},
        {"identifier": "RS-ABCDEF"},
        {"repository": "example/wrong"},
        {"repository_id": 3},
        {"pull_request": 41},
        {"action": "direct"},
        {"action": "apply"},
        {"created_at": "2000-01-01T00:00:00Z"},
    ],
)
def test_invalid_event_never_reaches_code(case, change):
    box, command, ledger, _ = case
    result = hosted.handle(box.root, replace(command, **change))
    assert result.state in ("refused", "held")
    assert (
        not ledger.calls
        and not box.commands
        and not (box.root / "source.json").exists()
    )


def test_wrong_phase_and_missing_authenticated_source_cannot_restart(case):
    box, command, ledger, _ = case
    assert hosted.handle(box.root, command).state == "preview_ready"
    saved = box.root / "source.json"
    saved.unlink()
    assert hosted.handle(box.root, command).state == "held" and not saved.exists()
    assert ledger.effects == ["baseline", "propose", "verify"]


def test_changed_controller_and_source_after_admission(case):
    box, command, ledger, binding = case
    en = box.load()
    session = hosted.hosted_session(en, head=en.scope.head_sha, event=command)
    assert hosted.hosted_session(en, head=en.scope.head_sha).subject == session.subject
    saved = box.root / "host.json"
    saved.unlink()
    private.record(saved, en.key, binding | {"controller_id": "other"})
    with pytest.raises(ReviewInputError, match="control_changed"):
        session.recheck()
    assert not ledger.effects


@pytest.mark.parametrize("name", ["service", "schema", "control_sha256", "unknown"])
def test_controller_record_must_belong_to_the_enrollment(case, name):
    box, _, _, binding = case
    en = box.load()
    saved = box.root / "host.json"
    saved.unlink()
    if name == "service":
        del binding[name]
    else:
        binding[name] = "different"
    private.record(saved, en.key, binding)
    with pytest.raises(ReviewInputError, match="host_unqualified"):
        hosted.controller(en)


def test_synthetic_controller_cannot_activate_a_live_route(case):
    box, _, _, _ = case
    en = box.load()
    for changed in [
        replace(en, fixture_sha256=None),
        replace(en, grant=replace(en.grant, execution="local")),
    ]:
        with pytest.raises(ReviewInputError, match="host_unqualified"):
            hosted.controller(changed)


@pytest.mark.parametrize(
    "input_state,expected",
    [
        ("disputed", "disputed"),
        ("unverified", "unverified"),
        ("confirmed", "held"),
        ("needs_planning", "needs_planning"),
        ("anything", "held"),
    ],
)
def test_summary_only_exposes_closed_fields(input_state, expected):
    result = hosted.summary(
        {
            "state": input_state,
            "head_sha": "1" * 40,
            "before": {"verdict": "pass"},
            "untrusted": "PRIVATE",
            "proposal_digest": "2" * 64,
        }
    )
    assert (
        result.state == expected
        and result.proposal_digest is None
        and "PRIVATE" not in str(result)
    )
