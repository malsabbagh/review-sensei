"""Exercise the actual command paths with inert signed publisher receipts."""

import sys
import zipfile
from dataclasses import asdict, replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from autofix_github import CONFIG, History
from review_sensei_github import autofix_apply as apply
from review_sensei_github import autofix_enrollment
from review_sensei_github import autofix_hosted as hosted
from review_sensei_github import autofix_publication as publication
from review_sensei_github.autofix_publisher_control import load_publisher
from review_sensei_github.v6_autofix_ingress import HostedAutofixCommand
from test_autofix_cli import invoke, propose
from test_autofix_contract import arguments
from test_autofix_enrollment import Controls
from test_autofix_preview import NOW, CodeLedger
from test_autofix_publisher_control import (
    install_synthetic_publisher,
    install_synthetic_ready,
)
from test_v6_autofix_ingress import NoSecrets, hosted_event

from review_sensei.autofix import private, publish
from review_sensei.autofix.admission import CodeIdentity
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.autofix.installed import sha
from review_sensei.errors import ReviewInputError
from tests.support import autofix_publisher_fixture as peer

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"), reason="POSIX operator store"
)


def setup_case(base, monkeypatch, capsys, *, remote=False, direct=False):
    box = Controls(base, monkeypatch)
    mode = "apply" if direct else "explicit"
    policy = CONFIG.replace(b"mode: propose", b"mode: " + mode.encode())
    gh = box.history = History(oracle=box.history.scope.oracle_sha256, policy=policy)
    gh.scope = replace(gh.scope, mode=mode)
    if direct:
        assert remote
        stamp = datetime.fromtimestamp(NOW - 1, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        gh.comment.update(
            body="@reviewsensei autofix " + gh.label, created_at=stamp, updated_at=stamp
        )
        gh.source = replace(gh.source, body=gh.comment["body"], created_at=stamp)
    box.doc["scope"] = asdict(gh.scope) | {"reads": []}
    box.write("policy.yml", policy)
    fixture = canonical(gh.routes)
    box.doc["fixture_sha256"] = sha(fixture)
    box.write("github-fixture.json", fixture)
    if remote:
        box.doc["grant"]["execution"] = "hosted"
    site = box.code.executable.parent.parent / "lib/python3/site-packages"
    with zipfile.ZipFile(box.code.wheel, "a") as archive:
        for name in ("autofix_publish.py", "autofix_publish_control.py"):
            path = site / "code_sensei" / name
            path.write_bytes(b"# inert publisher\n")
            archive.write(path, "code_sensei/" + name)
    box.doc["code"]["build_sha256"] = sha(box.code.wheel.read_bytes())
    box.code = replace(box.code, build_sha256=box.doc["code"]["build_sha256"])
    box.save()
    en = box.load()
    facts = arguments()
    for phase in ("baseline", "verification"):
        facts[phase]["oracle_sha256"] = gh.scope.oracle_sha256
    identity = CodeIdentity("codex", "synthetic-model", en.grant.configuration_sha256)
    box.ledger = CodeLedger(
        gh.admit(hosted=remote, action="direct" if direct else "propose"),
        SimpleNamespace(identity=identity),
        facts,
    )
    publisher = base / "separate-state"
    publisher.mkdir(mode=0o700)
    install_synthetic_publisher(
        box.root,
        state_dir=publisher,
        authorization_key=b"u" * 32,
        receipt_key=b"v" * 32,
        committer_id=42,
        route="hosted" if remote else "local",
    )
    if remote:
        private.record(
            box.root / "host.json",
            en.key,
            dict(
                schema="sensei.autofix-host-enrollment/1",
                control_sha256=en.control_sha256,
                controller=str(base / "host"),
                service=str(base / "review-service"),
                controller_id="00000000-0000-4444-8888-000000000000",
            ),
        )

        def observe(runtime, action, **kwargs):
            return (
                box.caps
                if action == "capabilities"
                else box.ledger.invoke(action, **kwargs)
            )

        monkeypatch.setattr(hosted.HostRuntime, "invoke", observe)
        command = HostedAutofixCommand(
            gh.scope.repository,
            gh.scope.repository_id,
            42,
            99,
            "human",
            805,
            gh.source.created_at,
            "direct" if direct else "propose",
            gh.label,
        )
        if direct:
            box.command = command
            selected = None
        else:
            result = hosted.handle(box.root, command)
            assert result.state == "preview_ready"
            selected = result.proposal_digest
    else:
        selected = invoke(capsys, propose(box))["proposal_digest"]
    box.selected = selected
    box.apply = [
        "apply",
        "--enrollment",
        str(box.root),
        "--expect-head",
        gh.head,
        "--proposal",
        selected,
        "--push",
    ]
    box.observe = ["reconcile", *box.apply[1:-1]]
    box.calls = []
    box.lose = False
    box.owner = load_publisher(box.root)
    monkeypatch.setattr(peer, "NOW", NOW)

    def run(argv, folder):
        command = argv[4]
        assert (command == "apply") == ("--push" in argv)
        assert private.exists(box.root / ".publication-attempt")
        box.calls.append(command)
        auth = parse_document(private.read(folder / "authorization.json"))
        assert auth == parse_document(
            private.read(box.root / "publication/authorization.json")
        )
        if box.lose and command == "apply":
            raise TimeoutError("private transport detail")
        return canonical(peer.response(box.owner, auth))

    monkeypatch.setattr(publish, "_run", run)
    return box


def ready(box, *, checked_at=NOW):
    auth = parse_document(private.read(box.root / "publication/authorization.json"))
    install_synthetic_ready(
        box.root,
        authorization=auth,
        grant={
            "body": {
                "checked_at": checked_at,
                "expires_at": NOW + 40,
                "authorization_sha256": digest(auth),
            }
        },
        postimages={
            "body": {"proposal_digest": box.selected, "qualification": "synthetic"}
        },
    )
    return auth


@pytest.fixture
def box(tmp_path, monkeypatch, capsys):
    return setup_case(tmp_path.resolve(), monkeypatch, capsys)


def test_explicit_attempt_needs_digest_even_with_its_original_trigger(box, capsys):
    assert (
        invoke(capsys, box.apply, status=2)["reason"] == "autofix_publisher_not_ready"
    )
    prior = publication.retained(
        box.root, expected=box.selected, head=box.history.head, trigger=None
    )
    with pytest.raises(ReviewInputError, match="publisher_confirmation_mismatch"):
        publication.retained(box.root, expected=None, head=None, trigger=prior.trigger)
    assert not box.calls


def test_readback_requires_a_known_authorization_schema(box, capsys):
    invoke(capsys, box.apply, status=2)
    prior = publication.retained(
        box.root, expected=box.selected, head=box.history.head, trigger=None
    )
    unknown = prior.authorization | {
        "body": prior.authorization["body"] | {"schema": "unknown"}
    }
    with pytest.raises(ReviewInputError, match="publisher_confirmation_mismatch"):
        apply.observe_attempt(replace(prior, authorization=unknown))
    assert not box.calls


def test_fresh_confirmation_requires_separate_grant_and_reconciles_after_disablement(
    box, capsys
):
    first = invoke(capsys, box.apply, status=2)
    assert first["state"] == "held" and first["reason"] == "autofix_publisher_not_ready"
    assert invoke(capsys, box.apply, status=2) == first
    assert invoke(capsys, box.observe, status=2)["recovered"]
    assert not box.calls
    auth = ready(box)
    assert auth["body"]["source_sha256"] != box.ledger.request["source_sha256"]
    report = invoke(capsys, box.apply)
    assert report["state"] == "confirmed" and report["commit_sha"] == peer.COMMIT
    assert report["current"] and report["review"] == report["ci"] == "pending"
    assert report["native_approval"] == "unobserved" and not report["merged"]
    assert report["dco"] == "absent" and report["signature"] == "unsigned"
    assert (
        report["actor_id"] == 99
        and report["publisher_id"] == 41
        and report["committer_id"] == 42
    )
    (box.root / "policy.yml").unlink()
    for command in (box.apply, box.observe):
        assert invoke(capsys, command) == report | {"recovered": True}
    assert "Recorded commit " + peer.COMMIT in invoke(capsys, box.observe, human=True)
    assert box.calls == ["apply", "read", "read", "read"]
    assert box.ledger.effects == ["baseline", "propose", "verify"]


@pytest.mark.parametrize(
    "variant", ["push", "head", "digest", "never_confirmed", "duplicate"]
)
def test_bad_confirmation_cannot_record_or_send(box, capsys, variant):
    args = list(box.apply)
    if variant == "push":
        args.pop()
    elif variant == "head":
        args[4] = "0" * 40
    elif variant == "digest":
        args[6] = "0" * 64
    elif variant == "never_confirmed":
        args = box.observe
    else:
        args.append("--push")
    assert invoke(capsys, args, status=2)["state"] in ("refused", "held")
    assert not box.calls and not (box.root / "publication").exists()
    assert box.ledger.calls.count("propose") == 1


def test_lost_ack_and_one_missing_marker_only_allow_reads(box, capsys):
    waiting = invoke(capsys, box.apply, status=2)
    assert waiting["schema"] == "sensei.autofix-publication-observation/1"
    assert waiting["state"] == "held" and waiting["operation_key"]
    ready(box)
    box.lose = True
    held = invoke(capsys, box.apply, status=2)
    assert held["schema"] == "sensei.autofix-observation/1"
    assert set(held) == {"schema", "state", "reason", "next_action"}
    assert held["reason"] == "autofix_publisher_unresolved"
    assert held["state"] == "held" and "private transport detail" not in str(held)
    (box.root / "publication/dispatch.json").unlink()
    recovered = invoke(capsys, box.apply)
    assert recovered["schema"] == waiting["schema"] and recovered["recovered"]
    assert recovered["operation_key"] == waiting["operation_key"]
    assert box.calls == ["apply", "read"]
    (box.root / ".publication-attempt").unlink()
    assert invoke(capsys, box.apply, status=2)["state"] == "held"
    assert box.calls == ["apply", "read"]


@pytest.mark.parametrize(
    "file",
    [
        ".confirmation",
        "publication/authorization.json",
        "publication/proposal.json",
        "policy.yml",
        "publisher/control.json",
        "seal.key",
    ],
)
def test_missing_authority_never_submits_a_successor(box, capsys, file):
    invoke(capsys, box.apply, status=2)
    ready(box)
    (box.root / file).unlink()
    assert invoke(capsys, box.apply, status=2)["state"] == "held"
    assert not box.calls


def test_drift_while_waiting_for_grant_stops_before_the_marker(
    box, capsys, monkeypatch
):
    invoke(capsys, box.apply, status=2)
    ready(box)
    original = publication.publication_ready

    def change(*args, **kwargs):
        assert original(*args, **kwargs)
        (box.root / "policy.yml").unlink()
        return True

    monkeypatch.setattr(publication, "publication_ready", change)
    assert invoke(capsys, box.apply, status=2)["state"] == "held"
    assert not box.calls and not (box.root / ".publication-attempt").exists()


def confirm(box, *, timestamp=NOW, edited=False):
    en = box.load()
    stamp = datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    command = HostedAutofixCommand(
        "example/rules", 101, 42, 99, "human", 806, stamp, "apply", box.selected
    )
    comment = box.history.comment | dict(
        id=806,
        body=command.body,
        created_at=stamp,
        updated_at=stamp if not edited else "2000-01-01T00:00:00Z",
    )
    private.record(
        box.root / "confirmation-fixture.json",
        en.key,
        dict(
            schema="sensei.autofix-fixture-comment/1",
            control_sha256=en.control_sha256,
            comment=comment,
        ),
    )
    return command


def test_fixture_command_routes_one_apply_and_reads_the_receipt(
    tmp_path, monkeypatch, capsys
):
    box = setup_case(tmp_path.resolve(), monkeypatch, capsys, remote=True)
    command = confirm(box)
    _, env = hosted_event(
        tmp_path.resolve(),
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
        sys, "argv", ["hosted", "--fixture", "--enrollment", str(box.root)]
    )
    reads = []
    original = hosted.read_event_payload

    def read_once(path):
        reads.append(path)
        return original(path)

    monkeypatch.setattr(hosted, "read_event_payload", read_once)
    with pytest.raises(ReviewInputError, match="host_unqualified"):
        hosted.plan_hosted(box.root)
    assert not reads
    assert hosted.main() == 0
    output = Path(env["GITHUB_OUTPUT"])
    assert "autofix_reason=publisher_not_ready" in output.read_text()
    assert not box.calls
    ready(box)
    assert hosted.main() == 0
    assert hosted.main() == 0
    assert reads == [Path(env["GITHUB_EVENT_PATH"])] * 3
    assert output.read_text().count("autofix_state=confirmed") == 2
    assert output.read_text().count("enabled=false\ncredential=\n") == 3
    assert peer.COMMIT in Path(env["GITHUB_STEP_SUMMARY"]).read_text()
    assert box.calls == ["apply", "read"]
    assert box.ledger.effects.count("propose") == 1


@pytest.mark.parametrize("replay", [False, True])
@pytest.mark.parametrize("wrong_route", ["operator", "local", "local_publisher"])
def test_fixture_apply_never_opens_operator_or_local_publisher_keys(
    tmp_path, monkeypatch, capsys, replay, wrong_route
):
    box = setup_case(tmp_path.resolve(), monkeypatch, capsys, remote=True)
    command = confirm(box)
    if replay:
        assert apply.handle_apply(box.root, command).reason == "publisher_not_ready"
        ready(box)
        assert apply.handle_apply(box.root, command).state == "confirmed"
    control = box.root / "publisher" / "control.json"
    doc = parse_document(private.read(control))
    if wrong_route == "operator":
        box.doc.update(qualification="operator", fixture_sha256=None)
        doc["qualification"] = "live"
    elif wrong_route == "local":
        box.doc["grant"]["execution"] = "local"
    else:
        doc["route"] = "local"
    box.save()
    doc["enrollment_sha256"] = digest(box.doc)
    box.write("publisher/control.json", canonical(doc))
    read = private.read

    def check_key(path, **kwargs):
        if path.parent == control.parent and path.name.endswith(".key"):
            pytest.fail("fixture opened publisher key on an ineligible route")
        return read(path, **kwargs)

    monkeypatch.setattr(private, "read", check_key)
    with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
        apply.handle_apply(box.root, command)
    assert box.calls == (["apply"] if replay else [])
    assert box.ledger.effects.count("propose") == 1


def test_new_maintainer_comment_and_competing_cli_share_one_subject(
    tmp_path, monkeypatch, capsys
):
    box = setup_case(tmp_path.resolve(), monkeypatch, capsys, remote=True)
    command = confirm(box)
    assert apply.handle_apply(box.root, command).reason == "publisher_not_ready"
    assert invoke(capsys, box.apply, status=2)["state"] == "held"
    assert not box.calls
    ready(box)
    report = apply.handle_apply(box.root, command)
    assert report.state == "confirmed" and report.commit_sha == peer.COMMIT
    assert apply.handle_apply(box.root, command) == report
    with pytest.raises(ReviewInputError, match="confirmation_mismatch"):
        apply.handle_apply(box.root, replace(command, comment_id=807))
    assert box.calls == ["apply", "read"] and box.ledger.effects.count("propose") == 1


@pytest.mark.parametrize(
    "kwargs", [dict(edited=True), dict(timestamp=NOW - 1), dict(timestamp=NOW + 60)]
)
def test_fresh_comment_must_be_after_preview_and_before_dispatch(
    tmp_path, monkeypatch, capsys, kwargs
):
    box = setup_case(tmp_path.resolve(), monkeypatch, capsys, remote=True)
    with pytest.raises(ReviewInputError):
        apply.handle_apply(box.root, confirm(box, **kwargs))
    assert not box.calls and not (box.root / "publication").exists()


def test_invalid_publisher_summary_is_held_before_cli_or_hosted_output(
    box, capsys, monkeypatch
):
    invoke(capsys, box.apply, status=2)
    ready(box)
    good = invoke(capsys, box.apply)
    for changed in (
        dict(proposal_digest="x" * 64),
        dict(commit_sha=good["expected_head_sha"]),
        dict(commit_sha="SENSITIVE_SENTINEL"),
        dict(receipt_digest=None),
        dict(observed_head_sha="SENSITIVE_SENTINEL"),
        dict(state="held"),
        dict(current=False),
    ):
        report = good | changed
        monkeypatch.setattr(apply, "apply_locked", lambda *_a, **_kw: report)
        with pytest.raises(ReviewInputError, match="publisher_unresolved"):
            apply.publication_summary(report)
        for args in (box.apply, box.observe):
            held = invoke(capsys, args, status=2)
            assert held["state"] == "held"
            assert held["reason"] == "autofix_publisher_unresolved"
            assert "receipt_digest" not in held
            human = invoke(capsys, args, status=2, human=True)
            assert "Recorded commit" not in human
    assert box.calls == ["apply"]


def test_cli_uses_only_the_checked_publication_view(box, capsys, monkeypatch):
    invoke(capsys, box.apply, status=2)
    ready(box)
    good = invoke(capsys, box.apply)
    raw = good | {
        "private_detail": "SENSITIVE_SENTINEL",
        "review": "approved",
        "ci": "passed",
        "native_approval": "approved",
        "merged": True,
        "next_action": "SENSITIVE_SENTINEL",
    }
    monkeypatch.setattr(apply, "apply_locked", lambda *_a, **_kw: raw)
    for args in (box.observe, box.apply):
        assert invoke(capsys, args) == good
        assert "Recorded commit " + peer.COMMIT in invoke(capsys, args, human=True)
    raw["reason"] = "SENSITIVE_SENTINEL"
    assert invoke(capsys, box.observe, status=2)["state"] == "held"
    assert box.calls == ["apply"]


@pytest.mark.parametrize("break_at", ["folder", "proposal.json", "authorization.json"])
def test_legacy_partial_confirmation_still_blocks_all_reentry(
    box, capsys, monkeypatch, break_at
):
    folder = box.root / "publication"

    def legacy_persist(self, owner):
        private.record(box.root / ".confirmation", owner.proposal_key, self.claim())
        if break_at != "folder":
            folder.mkdir(mode=0o700)
        if break_at == "authorization.json":
            private.create(folder / "proposal.json", canonical(self.proposal))
            private.create(
                folder / "authorization.json", canonical(self.authorization)[:5]
            )
        publication.refuse("publisher_history_changed")

    with monkeypatch.context() as changes:
        changes.setattr(publication.Attempt, "persist", legacy_persist)
        held = invoke(capsys, box.apply, status=2)
        assert held["reason"] == "autofix_publisher_history_changed"
    claim = private.read(box.root / ".confirmation")
    files = {p: p.read_bytes() for p in folder.glob("*")}
    before = list(box.ledger.calls)
    for command in (box.observe, box.apply):
        report = invoke(capsys, command, status=2)
        assert report["reason"] == "autofix_publisher_history_changed"
        assert report["state"] == "held"
    assert private.read(box.root / ".confirmation") == claim
    assert {p: p.read_bytes() for p in folder.glob("*")} == files
    assert not (box.root / ".publication-attempt").exists()
    assert not box.calls and box.ledger.calls == before


@pytest.mark.parametrize("name", ["proposal.json", "authorization.json", "claim.json"])
def test_handoff_is_invisible_until_both_documents_are_durable(
    box, capsys, monkeypatch, name
):
    create = private.create

    def interrupt(path, data):
        if path.name == name:
            create(path, data[:5])
            raise OSError("SENSITIVE_SENTINEL")
        create(path, data)

    with monkeypatch.context() as changes:
        changes.setattr(private, "create", interrupt)
        held = invoke(capsys, box.apply, status=2)
        assert held["reason"] == "autofix_publisher_history_changed"
    for marker in (".handoff", "publication", ".confirmation", ".publication-attempt"):
        assert not private.exists(box.root / marker)
    assert (
        invoke(capsys, box.observe, status=2)["reason"]
        == "autofix_publisher_history_missing"
    )
    assert not box.calls
    assert (
        invoke(capsys, box.apply, status=2)["reason"] == "autofix_publisher_not_ready"
    )
    ready(box)
    assert invoke(capsys, box.apply)["state"] == "confirmed"
    assert box.calls == ["apply"]


def test_complete_older_handoff_still_reconciles(box, capsys):
    invoke(capsys, box.apply, status=2)
    ready(box)
    observed = invoke(capsys, box.apply)
    # Original handoffs had an authenticated outer witness alone.
    (box.root / "publication" / "claim.json").unlink()
    assert invoke(capsys, box.observe)["receipt_digest"] == observed["receipt_digest"]
    assert box.calls == ["apply", "read"]


@pytest.mark.parametrize(
    "name", ["dispatch.json", ".publication-attempt", "result.json"]
)
def test_torn_dispatch_or_receipt_does_not_open_a_retry(box, capsys, monkeypatch, name):
    invoke(capsys, box.apply, status=2)
    ready(box)
    create = private.create

    def partial(path, data):
        if path.name == name:
            create(path, data[:5])
            raise OSError("SENSITIVE_SENTINEL")
        create(path, data)

    with monkeypatch.context() as changes:
        changes.setattr(private, "create", partial)
        assert invoke(capsys, box.apply, status=2)["state"] == "held"
    sent = int(name == "result.json")
    assert box.calls.count("apply") == sent
    for command in (box.observe, box.apply):
        assert invoke(capsys, command, status=2)["state"] == "held"
        assert box.calls.count("apply") == sent


@pytest.mark.parametrize("phase", ["torn", "conflict", "linked"])
def test_external_claim_is_installed_complete_and_without_replacement(
    box, capsys, monkeypatch, phase
):
    witness = box.root / ".confirmation"
    create = private.create
    link = publication.os.link

    def partial(path, data):
        if path.name == ".confirmation" and phase == "torn":
            create(path, data[:5])
            raise OSError("SENSITIVE_SENTINEL")
        create(path, data)

    def interrupted_link(source, target, **kwargs):
        if target == witness and phase == "conflict":
            create(witness, b"another claimant")
        link(source, target, **kwargs)
        if target == witness and phase == "linked":
            raise OSError("SENSITIVE_SENTINEL")

    with monkeypatch.context() as changes:
        changes.setattr(private, "create", partial)
        changes.setattr(publication.os, "link", interrupted_link)
        held = invoke(capsys, box.apply, status=2)
        assert held["reason"] == "autofix_publisher_history_changed"
    stage = box.root / ".handoff"
    assert not box.calls and not private.exists(box.root / "publication")
    if phase == "conflict":
        for command in (box.observe, box.apply):
            assert (
                invoke(capsys, command, status=2)["reason"]
                == "autofix_publisher_history_changed"
            )
        assert private.read(witness) == b"another claimant" and not box.calls
        return
    if phase == "torn":
        assert not private.exists(witness)
    else:
        assert private.read(witness) == private.read(stage / "claim.json")
    assert invoke(capsys, box.observe, status=2)["recovered"]
    assert (
        invoke(capsys, box.apply, status=2)["reason"] == "autofix_publisher_not_ready"
    )
    assert not box.calls
    ready(box)
    assert invoke(capsys, box.apply)["state"] == "confirmed"
    assert box.calls == ["apply"]


def interrupt_handoff(box, capsys, monkeypatch, *, after_claim):
    record, rename = private.record, type(box.root).rename

    def interrupted_record(path, key, body):
        if path.name == ".confirmation" and not after_claim:
            raise OSError("SENSITIVE_SENTINEL")
        record(path, key, body)

    def interrupted_rename(path, target):
        if target == box.root / "publication" and after_claim:
            raise OSError("SENSITIVE_SENTINEL")
        return rename(path, target)

    with monkeypatch.context() as changes:
        changes.setattr(private, "record", interrupted_record)
        changes.setattr(type(box.root), "rename", interrupted_rename)
        held = invoke(capsys, box.apply, status=2)
        assert held["reason"] == "autofix_publisher_history_changed"
    assert not box.calls
    assert not private.exists(box.root / "publication")
    assert private.exists(box.root / ".confirmation") is after_claim
    return box.root / ".handoff"


@pytest.mark.parametrize("after_claim", [True, False])
def test_interrupted_install_preserves_exact_claim_until_fresh_admission(
    box, capsys, monkeypatch, after_claim
):
    staged = interrupt_handoff(box, capsys, monkeypatch, after_claim=after_claim)
    files = {p.name: private.read(p) for p in staged.iterdir()}
    assert set(files) == {"proposal.json", "authorization.json", "claim.json"}
    report = invoke(capsys, box.observe, status=2)
    assert report["recovered"] and report["reason"] == "autofix_publisher_not_ready"
    assert not box.calls and not private.exists(box.root / "publication")
    assert private.exists(box.root / ".confirmation") is after_claim
    assert {p.name: private.read(p) for p in staged.iterdir()} == files
    with pytest.raises(ReviewInputError, match="publisher_confirmation_mismatch"):
        publication.retained(
            box.root, expected=box.selected, head=None, trigger="b" * 64
        )
    assert (
        invoke(capsys, box.apply, status=2)["reason"] == "autofix_publisher_not_ready"
    )
    assert not private.exists(staged)
    assert {
        p.name: private.read(p) for p in (box.root / "publication").iterdir()
    } == files
    auth = ready(box)
    assert digest(auth) == report["authorization_sha256"]
    assert invoke(capsys, box.apply)["state"] == "confirmed"
    assert invoke(capsys, box.observe)["recovered"]
    assert box.calls == ["apply", "read"]


@pytest.mark.parametrize(
    "damage",
    [
        "proposal.json",
        "authorization.json",
        "claim.json",
        "dispatch.json",
        "result.json",
        "publication",
        ".publication-attempt",
        ".confirmation",
    ],
)
def test_damaged_or_ambiguous_staging_cannot_authorize(
    box, capsys, monkeypatch, damage
):
    staged = interrupt_handoff(box, capsys, monkeypatch, after_claim=False)
    if damage == "publication":
        (box.root / damage).mkdir(mode=0o700)
    elif damage.startswith("."):
        private.create(box.root / damage, b"{}")
    elif private.exists(staged / damage):
        (staged / damage).unlink()
    else:
        private.create(staged / damage, b"{}")
    original = {p.name: private.read(p) for p in staged.iterdir()}
    for command in (box.observe, box.apply):
        held = invoke(capsys, command, status=2)
        assert held["reason"] == "autofix_publisher_history_changed"
    assert not box.calls
    assert {p.name: private.read(p) for p in staged.iterdir()} == original


def test_revoked_confirmation_cannot_finish_staged_handoff(box, capsys, monkeypatch):
    staged = interrupt_handoff(box, capsys, monkeypatch, after_claim=False)
    (box.root / "policy.yml").unlink()
    assert invoke(capsys, box.apply, status=2)["state"] == "held"
    assert staged.exists() and not (box.root / "publication").exists()
    assert not box.calls


@pytest.mark.parametrize(
    "state,reason",
    [
        ("refused", "autofix_grant_revoked"),
        ("held", "autofix_write_unresolved"),
        ("discrepant", "autofix_commit_mismatch"),
    ],
)
def test_nonconfirmation_is_retained_separately_from_current_receipt(
    box, capsys, monkeypatch, state, reason
):
    invoke(capsys, box.apply, status=2)
    ready(box)
    original = peer.response
    observations = [(state, reason), ("held", "autofix_publication_unobserved")]

    def respond(*args):
        frame = original(*args)
        if observations:
            status, why = observations.pop(0)
            frame["data"].update(
                status=status,
                reason=why,
                current=False,
                receipt=None,
                observed_head_sha=None,
            )
        return frame

    monkeypatch.setattr(peer, "response", respond)
    first = invoke(capsys, box.apply, status=2)
    assert (first["state"], first["reason"]) == (state, reason)
    folder = box.root / "publication"
    assert not (folder / "result.json").exists()
    saved = private.read(folder / "first-observation.json")
    observed = invoke(capsys, box.observe, status=2)
    assert observed["reason"] == "autofix_publication_unobserved"
    assert observed["first_observation"] == {"state": state, "reason": reason}
    recovered = invoke(capsys, box.apply)
    assert recovered["commit_sha"] == peer.COMMIT and recovered["recovered"]
    assert recovered["first_observation"] == observed["first_observation"]
    assert reason in invoke(capsys, box.observe, human=True)
    assert private.read(folder / "first-observation.json") == saved
    assert (
        private.reopen(folder / "result.json", box.owner.proposal_key)["status"]
        == "confirmed"
    )
    assert box.calls == ["apply", "read", "read", "read"]


def test_refreshed_comment_timestamp_is_not_the_same_confirmation(
    tmp_path, monkeypatch, capsys
):
    box = setup_case(tmp_path.resolve(), monkeypatch, capsys, remote=True)
    command = confirm(box)
    first = apply.handle_apply(box.root, command)
    assert first.reason == "publisher_not_ready"
    replacement = datetime.fromtimestamp(NOW + 1, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(ReviewInputError, match="publisher_confirmation_mismatch"):
        apply.handle_apply(box.root, replace(command, created_at=replacement))
    assert not box.calls


def test_reconcile_never_accepts_push_or_becomes_a_flag(box, capsys):
    for args in ([*box.observe, "--push"], [*box.apply, "--reconcile"]):
        assert invoke(capsys, args, status=2)["reason"] == "autofix_invalid_command"
    assert not box.calls and not (box.root / ".confirmation").exists()


def test_json_in_an_option_value_does_not_change_output_mode(box, capsys):
    output = invoke(
        capsys,
        ["doctor", "--enrollment=" + str(box.root / "--json")],
        status=2,
        human=True,
    )
    assert output.startswith("Autofix held")


def test_operator_reader_never_loads_a_fixture_comment(box, monkeypatch):
    # A hosted synthetic exercise is intentional. Its fixture route cannot be
    # consulted by an operator enrollment, even when the file is present.
    command = confirm(box)
    enrollment = box.load()
    assert enrollment.synthetic
    operator = replace(enrollment, fixture_sha256=None)
    monkeypatch.setattr(autofix_enrollment, "os", SimpleNamespace(environ={}))
    monkeypatch.setattr(private, "reopen", lambda *_: pytest.fail("fixture loaded"))
    with pytest.raises(ReviewInputError, match="operator_read_token_required"):
        operator.reader(confirmation_id=command.comment_id)


@pytest.mark.parametrize("lost", ["markers", "claim"])
def test_saved_first_observation_cannot_authorize_a_second_write(
    box, capsys, monkeypatch, lost
):
    invoke(capsys, box.apply, status=2)
    ready(box)
    original = peer.response

    def decline(*args):
        frame = original(*args)
        frame["data"].update(
            status="refused",
            reason="autofix_grant_revoked",
            receipt=None,
            current=False,
            observed_head_sha=None,
        )
        return frame

    monkeypatch.setattr(peer, "response", decline)
    assert invoke(capsys, box.apply, status=2)["state"] == "refused"
    folder = box.root / "publication"
    if lost == "markers":
        (box.root / ".publication-attempt").unlink()
        (folder / "dispatch.json").unlink()
    else:
        path = folder / "first-observation.json"
        saved = private.reopen(path, box.owner.proposal_key)
        saved["claim"]["trigger"] = "f" * 64
        path.unlink()
        private.record(path, box.owner.proposal_key, saved)
    for command in (box.apply, box.observe):
        held = invoke(capsys, command, status=2)
        assert held["reason"] == "autofix_publisher_history_changed"
    assert box.calls == ["apply"]


def _install_operator_publisher(
    root,
    *,
    state_dir,
    authorization_key,
    receipt_key,
    publisher_id=41,
    committer_id=42,
    route="hosted",
):
    from tests.support.autofix_publication import _install_role

    root = Path(root)
    inventory = parse_document(private.read(root / "enrollment.json"))
    assert inventory["qualification"] == "operator"
    launcher = Path(inventory["code"]["executable"])
    folder = root / "publisher"
    folder.mkdir(mode=0o700)
    (folder / "ready").mkdir(mode=0o700)
    settings = dict(
        schema="sensei.autofix-publisher-control/1",
        enabled=True,
        enrollment_sha256=digest(inventory),
        executable=str(launcher),
        executable_sha256=sha(launcher.read_bytes()),
        state_dir=str(state_dir),
        route=route,
        qualification="live",
        publisher_id=publisher_id,
        committer_id=committer_id,
        signature_required=False,
        dco_required=False,
        coauthor_id=None,
        expires_at=inventory["scope"]["expires_at"],
        max_preflight_age_seconds=60,
        proposal_key_sha256=sha(private.read(root / "seal.key", maximum=32)),
        authorization_key_sha256=_install_role(
            folder / "authorization.key", authorization_key
        ),
        receipt_key_sha256=_install_role(folder / "receipt.key", receipt_key),
    )
    private.create(folder / "control.json", canonical(settings))
    return settings


def _ready_operator(box, *, checked_at=NOW):
    from tests.support.autofix_publication import _ready_record

    folder = box.root / "publisher"
    settings = parse_document(private.read(folder / "control.json"))
    auth = parse_document(private.read(box.root / "publication/authorization.json"))
    grant = dict(
        authorization_sha256=digest(auth),
        checked_at=checked_at,
        expires_at=NOW + 40,
    )
    postimages = dict(
        proposal_digest=box.selected,
        qualification="live",
    )
    body = dict(
        schema="sensei.autofix-publisher-ready/1",
        authorization_sha256=digest(auth),
        proposal_digest=auth["body"]["proposal_digest"],
        operation_key=auth["body"]["operation_key"],
        control_sha256=digest(settings),
        grant_sha256=digest(grant),
        postimages_sha256=digest(postimages),
        checked_at=checked_at,
        expires_at=NOW + 40,
    )
    marker = _ready_record(folder, body)
    private.create(folder / "ready" / (digest(auth) + ".json"), canonical(marker))
    return auth


def setup_operator_case(base, monkeypatch, *, direct=False):
    from review_sensei_github.autofix_enrollment import _Fixture
    from review_sensei_github.autofix_intake import GitHubReader

    box = Controls(base, monkeypatch)
    mode = "apply" if direct else "explicit"
    policy = CONFIG.replace(b"mode: propose", b"mode: " + mode.encode())
    gh = box.history = History(oracle=box.history.scope.oracle_sha256, policy=policy)
    gh.scope = replace(gh.scope, mode=mode)
    if direct:
        stamp = datetime.fromtimestamp(NOW - 1, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        gh.comment.update(
            body="@reviewsensei autofix " + gh.label, created_at=stamp, updated_at=stamp
        )
        gh.source = replace(gh.source, body=gh.comment["body"], created_at=stamp)
    home = base / "code-home"
    controller_dir = base / "host"
    service_dir = base / "review-service"
    publisher = base / "separate-state"
    for folder in (home, controller_dir, service_dir, publisher):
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
    box.doc["scope"] = asdict(gh.scope) | {"reads": []}
    box.doc.update(qualification="operator", fixture_sha256=None)
    box.doc["code"]["home"] = str(home)
    box.doc["grant"].update(
        execution="hosted",
        authentication="existing-native-account",
        inference="remote",
        egress_allowed=True,
        qualified=True,
    )
    box.write("policy.yml", policy)
    (box.root / "github-fixture.json").unlink()
    site = box.code.executable.parent.parent / "lib/python3/site-packages"
    with zipfile.ZipFile(box.code.wheel, "a") as archive:
        for name in ("autofix_publish.py", "autofix_publish_control.py"):
            path = site / "code_sensei" / name
            path.write_bytes(b"# inert publisher\n")
            archive.write(path, "code_sensei/" + name)
    box.doc["code"]["build_sha256"] = sha(box.code.wheel.read_bytes())
    box.code = replace(box.code, build_sha256=box.doc["code"]["build_sha256"])
    box.save()
    en = box.load()
    facts = arguments()
    for phase in ("baseline", "verification"):
        facts[phase]["oracle_sha256"] = gh.scope.oracle_sha256
    facts["request"]["model"] = "gpt-5.4"
    facts["result"]["provenance"].update(
        model="gpt-5.4", reported_model="gpt-5.4", backend="native-chatgpt"
    )
    identity = CodeIdentity("codex", "gpt-5.4", en.grant.configuration_sha256)
    box.ledger = CodeLedger(
        gh.admit(hosted=True, action="direct" if direct else "propose"),
        SimpleNamespace(identity=identity),
        facts,
    )
    box.ledger.documents["propose"]["provenance"]["backend"] = "native-chatgpt"
    _install_operator_publisher(
        box.root,
        state_dir=publisher,
        authorization_key=b"u" * 32,
        receipt_key=b"v" * 32,
        committer_id=42,
        route="hosted",
    )
    private.record(
        box.root / "host.json",
        en.key,
        dict(
            schema="sensei.autofix-host-enrollment/1",
            control_sha256=en.control_sha256,
            controller=str(controller_dir),
            service=str(service_dir),
            controller_id="00000000-0000-4444-8888-000000000000",
        ),
    )
    monkeypatch.setattr(
        autofix_enrollment,
        "os",
        SimpleNamespace(
            environ={"REVIEWSENSEI_AUTOFIX_READ_TOKEN": "operator-loopback-token"}
        ),
    )
    monkeypatch.setattr(
        autofix_enrollment.GitHubReader,
        "authenticated",
        lambda token: GitHubReader(_Fixture(gh.routes), token),
    )

    def observe(runtime, action, **kwargs):
        assert runtime.qualification == "operator"
        return (
            box.caps
            if action == "capabilities"
            else box.ledger.invoke(action, **kwargs)
        )

    monkeypatch.setattr(hosted.HostRuntime, "invoke", observe)
    command = HostedAutofixCommand(
        gh.scope.repository,
        gh.scope.repository_id,
        42,
        99,
        "human",
        805,
        gh.source.created_at,
        "direct" if direct else "propose",
        gh.label,
    )
    if direct:
        box.command = command
        box.selected = None
    else:
        result = hosted.handle(box.root, command, expected_qualification="operator")
        assert result.state == "preview_ready"
        box.selected = result.proposal_digest
    box.apply = [
        "apply",
        "--enrollment",
        str(box.root),
        "--expect-head",
        gh.head,
        "--proposal",
        box.selected,
        "--push",
    ]
    box.observe = ["reconcile", *box.apply[1:-1]]
    box.calls = []
    box.lose = False
    box.owner = load_publisher(box.root)
    assert box.owner.qualification == "live" and box.owner.route == "hosted"
    monkeypatch.setattr(peer, "NOW", NOW)

    def run(argv, folder):
        cmd = argv[4]
        assert (cmd == "apply") == ("--push" in argv)
        assert private.exists(box.root / ".publication-attempt")
        box.calls.append(cmd)
        auth = parse_document(private.read(folder / "authorization.json"))
        if box.lose and cmd == "apply":
            raise TimeoutError("private transport detail")
        frame = peer.response(box.owner, auth)
        receipt_body = frame["data"]["receipt"]["body"] | {"qualification": "live"}
        frame["data"]["receipt"] = peer.signed(
            receipt_body,
            box.owner.receipt_key,
            b"codesensei:autofix-publication:v1\0",
            "receipt_digest",
        )
        return canonical(frame)

    monkeypatch.setattr(publish, "_run", run)
    return box


def _confirm_operator(box, *, timestamp=NOW, edited=False):
    stamp = datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    command = HostedAutofixCommand(
        "example/rules", 101, 42, 99, "human", 806, stamp, "apply", box.selected
    )
    comment = box.history.comment | dict(
        id=806,
        body=command.body,
        created_at=stamp,
        updated_at=stamp if not edited else "2000-01-01T00:00:00Z",
    )
    box.history.routes[f"/repos/{box.history.scope.repository}/issues/comments/806"] = (
        comment
    )
    return command


def test_operator_hosted_apply_requires_confirmation_and_ready_then_reconciles(
    tmp_path, monkeypatch
):
    base = tmp_path.resolve()
    box = setup_operator_case(base, monkeypatch)
    command = _confirm_operator(box)

    # Default (fixture/synthetic) handle_apply refuses operator enrollment without reading keys.
    real_read = private.read

    def guard_keys(path, **kwargs):
        if path.parent == box.root / "publisher" and path.name.endswith(".key"):
            pytest.fail("default handle_apply opened operator publisher key")
        return real_read(path, **kwargs)

    with monkeypatch.context() as guarded:
        guarded.setattr(private, "read", guard_keys)
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            apply.handle_apply(box.root, command)

    # Explicit operator apply holds until independent ready acknowledgement exists.
    held = apply.handle_apply(box.root, command, expected_qualification="operator")
    assert held.state == "held" and held.reason == "publisher_not_ready"
    assert not box.calls

    _ready_operator(box)
    box.lose = True
    with pytest.raises(ReviewInputError, match="publisher_unresolved"):
        apply.handle_apply(box.root, command, expected_qualification="operator")
    assert box.calls == ["apply"]

    # Lost-ack replay reconciles read-only without a duplicate write.
    box.lose = False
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
    hosted.plan_hosted(box.root, fixture=False)
    output = Path(env["GITHUB_OUTPUT"]).read_text()
    assert (
        "autofix_state=confirmed" in output
        and "autofix_reason=fresh_gates_pending" in output
    )
    assert peer.COMMIT in Path(env["GITHUB_STEP_SUMMARY"]).read_text()
    assert box.calls == ["apply", "read"]
    assert box.ledger.effects.count("propose") == 1


def test_operator_hosted_apply_refuses_moved_head(tmp_path, monkeypatch):
    base = tmp_path.resolve()
    box = setup_operator_case(base, monkeypatch)
    command = _confirm_operator(box)
    # Move head SHA in loopback GitHub PR state.
    pr_path = (
        f"/repos/{box.history.scope.repository}/pulls/{box.history.scope.pull_request}"
    )
    box.history.routes[pr_path]["head"]["sha"] = "f" * 40
    with pytest.raises(ReviewInputError, match="pr_ineligible_or_changed"):
        apply.handle_apply(box.root, command, expected_qualification="operator")
    assert not box.calls and not (box.root / "publication").exists()


def test_operator_hosted_apply_refuses_without_explicit_confirmation(
    tmp_path, monkeypatch
):
    base = tmp_path.resolve()
    box = setup_operator_case(base, monkeypatch)
    stamp = datetime.fromtimestamp(NOW, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    missing = HostedAutofixCommand(
        "example/rules", 101, 42, 99, "human", 806, stamp, "apply", box.selected
    )
    with pytest.raises(ReviewInputError, match="github_read_incomplete"):
        apply.handle_apply(box.root, missing, expected_qualification="operator")
    with pytest.raises(ReviewInputError):
        apply.handle_apply(
            box.root,
            _confirm_operator(box, edited=True),
            expected_qualification="operator",
        )
    assert not box.calls and not (box.root / "publication").exists()
