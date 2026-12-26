"""Controller registration, source retention and event-to-preview wiring."""

import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from review_sensei_github import autofix_hosted as hosted
from review_sensei_github.v6_autofix_ingress import HostedAutofixCommand
from test_autofix_cli import inspect, invoke, propose
from test_autofix_contract import arguments
from test_autofix_enrollment import Controls
from test_autofix_preview import PATCH, CodeLedger
from test_v6_autofix_ingress import NoSecrets, hosted_event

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


@pytest.mark.parametrize("operator", [True, False])
def test_fixture_flag_cannot_route_an_operator_or_local_enrollment(
    case, monkeypatch, operator
):
    box, command, ledger, binding = case
    if operator:
        home = box.root.parent / "unused-home"
        home.mkdir(mode=0o700)
        box.doc.update(qualification="operator", fixture_sha256=None)
        box.doc["grant"].update(
            authentication="existing-native-account", inference="remote"
        )
        box.doc["code"]["home"] = str(home)
    else:
        box.doc["grant"]["execution"] = "local"
    box.save()
    en = box.load()
    # Keep the controller record valid so only the enrolled route can refuse.
    marker = box.root / "host.json"
    marker.unlink()
    private.record(marker, en.key, binding | {"control_sha256": en.control_sha256})
    _, env = hosted_event(
        box.root.parent,
        repository=command.repository,
        repository_id=command.repository_id,
        pull_request=command.pull_request,
        actor_login=command.actor_login,
        actor_id=command.actor_id,
        comment_id=command.comment_id,
        created_at=command.created_at,
        body=command.body,
    )
    monkeypatch.setattr(hosted, "os", SimpleNamespace(environ=NoSecrets(env)))
    monkeypatch.setattr(
        hosted.Enrollment, "reader", lambda *_: pytest.fail("reader opened")
    )
    hosted.plan_hosted(box.root, fixture=True)
    output = Path(env["GITHUB_OUTPUT"]).read_text()
    assert (
        "autofix_state=refused" in output
        and "autofix_reason=route_unavailable" in output
    )
    assert (
        not box.commands
        and not ledger.calls
        and not (box.root / "source.json").exists()
    )


@pytest.mark.parametrize("phase", ["propose", "verify"])
def test_unconfirmed_dispatch_stays_held_without_a_second_attempt(
    case, monkeypatch, phase
):
    box, command, ledger, _ = case
    original = hosted.HostRuntime.invoke
    attempts = []

    def lose_response(runtime, action, **kwargs):
        if action == phase and not kwargs.get("read_only"):
            attempts.append(action)
            raise ReviewInputError("autofix_code_command_unconfirmed")
        return original(runtime, action, **kwargs)

    monkeypatch.setattr(hosted.HostRuntime, "invoke", lose_response)
    for _ in range(2):
        result = hosted.handle(box.root, command)
        assert result.state == "held" and result.reason == "ownership_uncertain"
    assert attempts == [phase]
    assert ledger.calls[-1] == ("read" if phase == "propose" else "verify-only")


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


def operator_enrollment(base, monkeypatch):
    from review_sensei_github import autofix_enrollment as enrollment_mod
    from review_sensei_github.autofix_enrollment import _Fixture
    from review_sensei_github.autofix_intake import GitHubReader

    box = Controls(base, monkeypatch)
    home = base / "code-home"
    controller_dir = base / "controller"
    service_dir = base / "service"
    for folder in (home, controller_dir, service_dir):
        folder.mkdir(mode=0o700)
    private.create(service_dir / "admission.key", bytes(range(32)))

    config = box.doc["grant"]["configuration_sha256"]
    box.caps = {
        "schema": "sensei.autofix-capabilities/1",
        "version": "0.1.0a1",
        "platform": sys.platform,
        "default_provider": None,
        "profiles": [
            {
                "provider": "codex",
                "model": "gpt-5.4",
                "effort": "high",
                "backend": "native-chatgpt",
                "context": "native-only",
                "keyed": True,
                "configuration_sha256": config,
                "available": True,
                "reason": None,
            }
        ],
    }
    box.doc.update(qualification="operator", fixture_sha256=None)
    box.doc["code"]["home"] = str(home)
    box.doc["grant"].update(
        execution="hosted",
        authentication="existing-native-account",
        inference="remote",
        egress_allowed=True,
        qualified=True,
    )
    box.save()
    (box.root / "github-fixture.json").unlink()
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
    facts["request"]["model"] = "gpt-5.4"
    facts["result"]["provenance"].update(
        model="gpt-5.4", reported_model="gpt-5.4", backend="native-chatgpt"
    )
    identity = CodeIdentity("codex", "gpt-5.4", en.grant.configuration_sha256)
    ledger = CodeLedger(
        gh.admit(hosted=True), SimpleNamespace(identity=identity), facts
    )
    ledger.documents["propose"]["provenance"]["backend"] = "native-chatgpt"
    binding = {
        "schema": "sensei.autofix-host-enrollment/1",
        "control_sha256": en.control_sha256,
        "controller": str(controller_dir),
        "service": str(service_dir),
        "controller_id": "12345678-1234-4123-8123-abcdefabcdef",
    }
    private.record(box.root / "host.json", en.key, binding)
    monkeypatch.setattr(
        enrollment_mod,
        "os",
        SimpleNamespace(
            environ={"REVIEWSENSEI_AUTOFIX_READ_TOKEN": "operator-loopback-token"}
        ),
    )
    monkeypatch.setattr(
        enrollment_mod.GitHubReader,
        "authenticated",
        lambda token: GitHubReader(_Fixture(gh.routes), token),
    )

    def observe(runtime, action, **options):
        assert runtime.qualification == "operator"
        assert runtime.installation == en.code
        assert runtime.controller_id == binding["controller_id"]
        box.commands.append(action)
        if action == "capabilities":
            return box.caps
        return ledger.invoke(action, **options)

    monkeypatch.setattr(hosted.HostRuntime, "invoke", observe)
    return box, command, ledger, binding


def test_operator_hosted_controller_validates_home_and_private_dirs(
    tmp_path, monkeypatch
):
    base = tmp_path.resolve()
    box, _, _, binding = operator_enrollment(base, monkeypatch)
    en = box.load()
    runtime = hosted.controller(en)
    assert runtime.qualification == "operator"
    assert runtime.installation.home == base / "code-home"
    assert runtime.controller == base / "controller"
    assert runtime.service == base / "service"

    for bad in [
        replace(en, code=replace(en.code, home=None)),
        replace(en, grant=replace(en.grant, authentication="synthetic")),
        replace(en, grant=replace(en.grant, execution="local")),
    ]:
        with pytest.raises(ReviewInputError, match="host_unqualified"):
            hosted.controller(bad)

    saved = box.root / "host.json"
    for field, value in [
        ("controller_id", "not-a-uuid"),
        ("controller", "relative/controller"),
        ("service", "/tmp/../service"),
        ("controller", str(base / "service")),
        ("service", str(box.root)),
    ]:
        saved.unlink()
        private.record(saved, en.key, binding | {field: value})
        with pytest.raises(ReviewInputError, match="autofix_"):
            hosted.controller(en)

    # Restore valid host.json and verify symlink & permissive dir refusal.
    saved.unlink()
    private.record(saved, en.key, binding)
    controller_dir = base / "controller"
    controller_dir.chmod(0o755)
    with pytest.raises(ReviewInputError):
        hosted.controller(en)
    controller_dir.chmod(0o700)
    symlink_dir = base / "controller-link"
    symlink_dir.symlink_to(controller_dir)
    saved.unlink()
    private.record(saved, en.key, binding | {"controller": str(symlink_dir)})
    with pytest.raises(ReviewInputError):
        hosted.controller(en)


def test_operator_hosted_preview_readonly_and_idempotent_replay(
    tmp_path, monkeypatch, capsys
):
    base = tmp_path.resolve()
    box, command, ledger, _ = operator_enrollment(base, monkeypatch)
    doctor = invoke(capsys, ["doctor", "--enrollment", str(box.root)])
    assert (
        doctor["role"]["execution"] == "hosted"
        and doctor["role"]["qualification"] == "operator"
    )
    assert invoke(capsys, propose(box), status=2)["state"] == "refused"

    _, env = hosted_event(
        base,
        repository=command.repository,
        repository_id=command.repository_id,
        pull_request=command.pull_request,
        actor_login=command.actor_login,
        actor_id=command.actor_id,
        comment_id=command.comment_id,
        created_at=command.created_at,
        body=command.body,
    )
    monkeypatch.setattr(hosted, "os", SimpleNamespace(environ=NoSecrets(env)))
    monkeypatch.setattr(
        sys, "argv", ["hosted", "--operator", "--enrollment", str(box.root)]
    )
    assert hosted.main() == 0
    assert hosted.main() == 0
    output = Path(env["GITHUB_OUTPUT"]).read_text()
    assert output.count("autofix_state=preview_ready") == 2
    assert output.count("enabled=false\ncredential=\n") == 2
    assert hosted.original(box.load()) == command

    first = hosted.handle(box.root, command, expected_qualification="operator")
    assert first.state == "preview_ready" and first.proposal_digest
    assert hosted.handle(box.root, command, expected_qualification="operator") == first
    destination = base / "operator-out.patch"
    assert invoke(capsys, inspect(box, destination, first.proposal_digest))[
        "private_copy"
    ]
    assert private.read(destination) == PATCH
    assert ledger.effects == ["baseline", "propose", "verify"]
    assert ledger.calls.count("export") == 1


def test_operator_hosted_mode_confusion_refused(tmp_path, monkeypatch):
    base = tmp_path.resolve()
    # 1) --fixture on operator enrollment refused without opening reader or writing source.json
    box, command, ledger, _ = operator_enrollment(base, monkeypatch)
    _, env = hosted_event(
        base,
        repository=command.repository,
        repository_id=command.repository_id,
        pull_request=command.pull_request,
        actor_login=command.actor_login,
        actor_id=command.actor_id,
        comment_id=command.comment_id,
        created_at=command.created_at,
        body=command.body,
    )
    monkeypatch.setattr(hosted, "os", SimpleNamespace(environ=NoSecrets(env)))
    monkeypatch.setattr(
        hosted.Enrollment, "reader", lambda *_: pytest.fail("reader opened")
    )
    hosted.plan_hosted(box.root, fixture=True)
    output = Path(env["GITHUB_OUTPUT"]).read_text()
    assert (
        "autofix_state=refused" in output
        and "autofix_reason=route_unavailable" in output
    )
    assert (
        not box.commands
        and not ledger.calls
        and not (box.root / "source.json").exists()
    )
    assert (
        hosted.handle(box.root, command, expected_qualification="synthetic").reason
        == "route_unavailable"
    )

    # 2) non-fixture on synthetic enrollment refused before reading event
    syn_base = base / "synthetic-case"
    syn_base.mkdir(mode=0o700)
    syn_box, syn_command, syn_ledger, _ = enrollment(syn_base, monkeypatch)
    _, syn_env = hosted_event(
        syn_base,
        repository=syn_command.repository,
        repository_id=syn_command.repository_id,
        pull_request=syn_command.pull_request,
        actor_login=syn_command.actor_login,
        actor_id=syn_command.actor_id,
        comment_id=syn_command.comment_id,
        created_at=syn_command.created_at,
        body=syn_command.body,
    )
    monkeypatch.setattr(hosted, "os", SimpleNamespace(environ=NoSecrets(syn_env)))
    monkeypatch.setattr(
        hosted, "read_event_payload", lambda *_: pytest.fail("event read")
    )
    for flag in (False, None):
        with pytest.raises(ReviewInputError, match="host_unqualified"):
            hosted.plan_hosted(syn_box.root, fixture=flag)
    monkeypatch.setattr(sys, "argv", ["hosted", "--enrollment", str(syn_box.root)])
    with pytest.raises(SystemExit) as exc:
        hosted.main()
    assert exc.value.code == 2
    monkeypatch.setattr(
        sys, "argv", ["hosted", "--operator", "--enrollment", str(syn_box.root)]
    )
    assert hosted.main() == 2
    monkeypatch.setattr(
        sys,
        "argv",
        ["hosted", "--fixture", "--operator", "--enrollment", str(syn_box.root)],
    )
    with pytest.raises(SystemExit) as exc:
        hosted.main()
    assert exc.value.code == 2
    assert not Path(syn_env["GITHUB_OUTPUT"]).exists()
    assert not syn_ledger.calls and not syn_box.commands


def test_operator_host_runtime_enforces_operator_qualification_and_home(
    tmp_path, monkeypatch
):
    import hashlib
    import hmac

    from review_sensei.autofix.contract import canonical, digest
    from review_sensei.autofix.installed import Installation

    base = tmp_path.resolve()
    home = base / "op-home"
    controller_dir = base / "op-controller"
    service_dir = base / "op-service"
    root = base / "op-review"
    state_dir = base / "op-state"
    repo_dir = base / "op-repo"
    venv_bin = base / "op-venv/bin"
    for folder in (
        home,
        controller_dir,
        service_dir,
        root,
        root / "records",
        state_dir,
        repo_dir,
        venv_bin,
    ):
        folder.mkdir(parents=True, mode=0o700)
    secret = bytes(range(32))
    private.create(service_dir / "admission.key", secret)
    installation = Installation(
        venv_bin / "code-sensei",
        "1" * 64,
        "0.1.0a1",
        base / "code.whl",
        "2" * 64,
        state_dir,
        repo_dir,
        home,
    )
    cid = "12345678-1234-4123-8123-abcdefabcdef"
    runtime = hosted.HostRuntime(
        installation,
        controller_dir,
        service_dir,
        cid,
        qualification="operator",
        configuration_sha256="c" * 64,
    )
    monkeypatch.setattr(Installation, "check", lambda *_: None)

    resp_meta = {"qualification": "operator", "live_enabled": True}
    cap_model = {"model": "gpt-5.4", "backend": "native-chatgpt"}

    def fake_command(_self, args, *, key, hosted=False):
        data = {
            "schema": "sensei.autofix-capabilities/1",
            "version": "0.1.0a1",
            "platform": sys.platform,
            "default_provider": None,
            "profiles": [
                {
                    "provider": "codex",
                    "model": cap_model["model"],
                    "effort": "high",
                    "backend": cap_model["backend"],
                    "context": "native-only",
                    "keyed": True,
                    "configuration_sha256": "c" * 64,
                    "available": True,
                    "reason": None,
                }
            ],
        }
        body = {
            "schema": "sensei.autofix-host-response/1",
            "controller_id": cid,
            "operation_key": key,
            "request_sha256": None,
            "phase": args[1],
            "qualification": resp_meta["qualification"],
            "live_enabled": resp_meta["live_enabled"],
            "accepted": False,
            "workspace_reusable": False,
            "data_sha256": digest(data),
        }
        proof = {
            **body,
            "mac_sha256": hmac.new(
                secret,
                b"code-sensei:autofix-host-response/1\0" + canonical(body),
                hashlib.sha256,
            ).hexdigest(),
        }
        return {"data": data, "extensions": {"code-sensei:autofix-host-v1": proof}}

    monkeypatch.setattr(Installation, "command", fake_command)
    assert (
        runtime.invoke("capabilities", root=root)["profiles"][0]["model"] == "gpt-5.4"
    )

    # Synthetic response rejected by operator runtime.
    resp_meta.update(qualification="synthetic", live_enabled=False)
    with pytest.raises(ReviewInputError, match="host_response_invalid"):
        runtime.invoke("capabilities", root=root)
    resp_meta.update(qualification="operator", live_enabled=True)

    # Synthetic model rejected by operator runtime.
    cap_model.update(model="synthetic-model", backend=None)
    with pytest.raises(ReviewInputError, match="host_unqualified"):
        runtime.invoke("capabilities", root=root)

    # Missing home rejected by operator runtime.
    with pytest.raises(ReviewInputError, match="host_unqualified"):
        replace(runtime, installation=replace(installation, home=None)).invoke(
            "capabilities", root=root
        )

    # Missing or mismatched pinned configuration_sha256 rejected by operator runtime.
    with pytest.raises(ReviewInputError, match="host_unqualified"):
        replace(runtime, configuration_sha256=None).invoke("capabilities", root=root)
    with pytest.raises(ReviewInputError, match="host_unqualified"):
        replace(runtime, configuration_sha256="d" * 64).invoke(
            "capabilities", root=root
        )
