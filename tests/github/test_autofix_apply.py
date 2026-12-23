"""Exercise the actual command paths with inert signed publisher receipts."""

import sys
import zipfile
from dataclasses import asdict, replace
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from autofix_github import CONFIG, History
from review_sensei_github import autofix_apply as apply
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


def ready(box):
    auth = parse_document(private.read(box.root / "publication/authorization.json"))
    install_synthetic_ready(
        box.root,
        authorization=auth,
        grant={
            "body": {
                "checked_at": NOW,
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
    invoke(capsys, box.apply, status=2)
    ready(box)
    box.lose = True
    held = invoke(capsys, box.apply, status=2)
    assert held["state"] == "held" and "private transport detail" not in str(held)
    (box.root / "publication/dispatch.json").unlink()
    assert invoke(capsys, box.apply)["recovered"]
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
