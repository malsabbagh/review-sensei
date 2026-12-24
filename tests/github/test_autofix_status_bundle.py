"""Bind a synthetic publisher handoff to a read-only, independent observation."""

from __future__ import annotations

import hashlib
import os
import stat
from copy import deepcopy
from dataclasses import replace

import pytest
from autofix_publisher_fixture import COMMIT, NOW, response, scenario, signed
from review_sensei_github.autofix_status_bundle import write_status_bundle
from review_sensei_github.autofix_status_evidence import (
    REPOSITORIES,
    Hold,
    load_status_evidence,
)

from review_sensei.autofix import private
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.autofix.publish import authorize_apply

pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="Private evidence requires POSIX file ownership"
)
REPO = "malsabbagh/review-sensei-stable-canary"


def inputs(tmp_path, *, delegated=False):
    root = tmp_path.resolve()
    options, initial, route = scenario(
        root, hosted=True, mode="apply" if delegated else "explicit"
    )
    owner = options["enrollment"]
    scope = replace(initial.scope, repository=REPO, repository_id=REPOSITORIES[REPO])
    initial = replace(initial, scope=scope)
    request = initial.request(route, now=NOW - 10)
    body = options["proposal"]["body"]
    body["request"] = request
    for row in (body["result"], body["verification"]):
        row.update(
            request_sha256=digest(request), operation_key=request["operation_key"]
        )
    proof = body["verification"]
    proof["digest"] = digest({k: v for k, v in proof.items() if k != "digest"})
    proposal = signed(
        body,
        owner.proposal_key,
        b"reviewsensei:autofix-proposal:v1\0",
        "proposal_digest",
    )
    options.update(
        admission=replace(options["admission"], scope=scope),
        proposal=proposal,
        expected_digest=digest(body),
    )
    authorization = authorize_apply(**options)
    if delegated:
        auth = authorization["body"] | {
            k: request[k] for k in ("actor_id", "source_id", "source_sha256")
        }
        auth.update(
            schema="sensei.autofix-publish-delegated/1",
            source_kind="delegated_issue_comment",
            delegation_sha256=digest("initial"),
            qualification_sha256=digest("qualification"),
        )
        authorization = signed(
            auth, b"d" * 32, b"reviewsensei:autofix-publish-delegated:v1\0"
        )
    key = root / "receipt.key"
    key.write_bytes(owner.receipt_key)
    key.chmod(0o600)
    metadata = dict(
        pull_request_id=147,
        reader_id=999,
        base_ref="main",
        review_workflow_id=7,
        require_signature=False,
        require_dco=False,
        signoff_sha256=None,
        coauthor_sha256=None,
        code_owner_ids=[10],
        require_last_push_approval=True,
        required_checks=[
            dict(kind="ci", name="Unit", app_id=555, workflow_id=8, target="head")
        ],
    )
    fixture = {
        "requests": [
            dict(
                method="GET",
                path="/user",
                body_sha256=hashlib.sha256(b"").hexdigest(),
                status=200,
                response={"id": 999, "type": "User"},
            )
        ]
    }
    return dict(
        destination=root / "evidence",
        metadata=metadata,
        proposal=proposal,
        authorization=authorization,
        result=response(owner, authorization)["data"],
        receipt_key_file=key,
        responses=fixture,
    )


@pytest.mark.parametrize("delegated", [False, True])
def test_closed_bundle_reopens_with_original_signed_commit(
    tmp_path, monkeypatch, delegated
):
    args = inputs(tmp_path, delegated=delegated)
    destination = args["destination"]
    key = args["receipt_key_file"]
    pinned = write_status_bundle(**args)
    assert (
        pinned == hashlib.sha256((destination / "status.json").read_bytes()).hexdigest()
    )
    assert {p.name for p in destination.iterdir()} == {
        "status.json",
        "request.json",
        "verification.json",
        "publication.json",
        "authorization.json",
        "responses.json",
    }
    assert stat.S_IMODE(destination.stat().st_mode) == 0o700
    frozen = {}
    for path in destination.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o400
        raw = path.read_bytes()
        assert key.read_bytes() not in raw and str(tmp_path).encode() not in raw
        assert b"mac_sha256" not in raw or path.name in (
            "publication.json",
            "authorization.json",
        )
        assert raw == canonical(parse_document(raw))
        frozen[path] = path.stat().st_mtime_ns
    evidence = load_status_evidence(
        destination, expected_sha256=pinned, expected_head=COMMIT, receipt_key_file=key
    )
    assert evidence.publication == args["result"]["receipt"]["body"]
    assert evidence.confirmation == args["authorization"]["body"]
    assert evidence.policy["fixture_sha256"] == digest(args["responses"])
    assert evidence.request == args["proposal"]["body"]["request"]
    monkeypatch.setattr(
        private, "create", lambda *_: pytest.fail("replay wrote a file")
    )
    args["result"].update(observed_head_sha="9" * 40, current=False)
    assert write_status_bundle(**args) == pinned
    args["result"].update(observed_head_sha=None, reason="autofix_head_unavailable")
    assert write_status_bundle(**args) == pinned
    assert all(path.stat().st_mtime_ns == stamp for path, stamp in frozen.items())


def test_changed_metadata_or_fixture_and_partial_evidence_never_replaced(tmp_path):
    args = inputs(tmp_path)
    destination = args["destination"]
    pinned = write_status_bundle(**args)
    for update in (
        dict(metadata=args["metadata"] | {"reader_id": 1000}),
        dict(responses={"requests": []}),
    ):
        with pytest.raises(Hold, match="status_bundle_changed"):
            write_status_bundle(**(args | update))
    assert write_status_bundle(**args) == pinned
    (destination / "request.json").rename(destination / "unexpected.json")
    with pytest.raises(Hold, match="status_bundle_incomplete"):
        write_status_bundle(**args)
    assert not (destination / "request.json").exists()


def test_interrupted_commit_never_consumed_or_repaired(tmp_path, monkeypatch):
    args = inputs(tmp_path)
    destination = args["destination"]
    ordinary = private.create

    def fail(path, data):
        if path == destination / "verification.json":
            raise OSError("private-sentinel " + str(path))
        ordinary(path, data)

    monkeypatch.setattr(private, "create", fail)
    with pytest.raises(Hold, match="^status_bundle_unavailable$") as err:
        write_status_bundle(**args)
    assert err.value.__context__ is None
    assert {p.name for p in destination.iterdir()} == {"request.json"}
    monkeypatch.setattr(private, "create", ordinary)
    with pytest.raises(Hold, match="status_bundle_incomplete"):
        write_status_bundle(**args)
    assert not (destination / "status.json").exists()


def test_receipt_qualification_selects_exactly_one_evidence_source(tmp_path):
    args = inputs(tmp_path)
    destination = args["destination"]
    receipt = args["result"]["receipt"]
    assert receipt["body"]["qualification"] == "synthetic"
    with pytest.raises(Hold, match="^fixture_mismatch$"):
        write_status_bundle(**(args | {"responses": None}))
    assert not destination.exists()

    # Exercise the live file shape with a disposable fixture key only.
    key = args["receipt_key_file"]
    args["result"]["receipt"] = signed(
        receipt["body"] | {"qualification": "live"},
        key.read_bytes(),
        b"codesensei:autofix-publication:v1\0",
        "receipt_digest",
    )
    with pytest.raises(Hold, match="^fixture_mismatch$"):
        write_status_bundle(**args)
    assert not destination.exists()
    args["responses"] = None
    pinned = write_status_bundle(**args)
    assert not (destination / "responses.json").exists()
    evidence = load_status_evidence(
        destination, expected_sha256=pinned, expected_head=COMMIT, receipt_key_file=key
    )
    assert evidence.policy["fixture_sha256"] is None
    assert evidence.publication["qualification"] == "live"
    assert write_status_bundle(**args) == pinned


def test_reject_unconfirmed_or_mismatched_records_before_destination(tmp_path):
    original = inputs(tmp_path)
    for fields, key, value in [
        (("result",), "status", "held"),
        (("result",), "current", 1),
        (("result",), "receipt", None),
        (("result",), "observed_head_sha", "1" * 40),
        (("result",), "expected_head_sha", "1" * 40),
        (("result", "receipt"), "mac_sha256", "4" * 64),
        (("authorization", "body"), "source_id", 99),
        (("proposal", "body"), "code_build_sha256", "5" * 64),
        (("proposal", "body", "verification"), "status", "inconclusive"),
        (("metadata",), "reader_id", 41),
        (("metadata",), "required_checks", []),
        (("metadata",), "repository", "other/repo"),
    ]:
        args = deepcopy(original)
        target = args
        for name in fields:
            target = target[name]
        target[key] = value
        with pytest.raises(Hold):
            write_status_bundle(**args)
        assert not original["destination"].exists()


def test_refuse_private_or_unbounded_capture_fields_without_echo(tmp_path):
    original = inputs(tmp_path)
    for field, raw in (
        ("headers", {"Authorization": "private-sentinel"}),
        ("GH_TOKEN", "private-sentinel"),
        ("message", "Bearer private-sentinel"),
        ("body", str(original["receipt_key_file"])),
        ("body", "/home/private-sentinel/report"),
        ("body", original["receipt_key_file"].read_text()),
    ):
        args = deepcopy(original)
        args["responses"]["requests"][0]["response"][field] = raw
        with pytest.raises(Hold, match="^private_input_refused$"):
            write_status_bundle(**args)
    for update in (
        dict(headers={}),
        dict(method="DELETE"),
        dict(path="https://private.invalid/"),
        dict(body_sha256=hashlib.sha256(b"unexpected").hexdigest()),
        dict(method="POST", path="/graphql"),
    ):
        args = deepcopy(original)
        args["responses"]["requests"][0].update(update)
        with pytest.raises(Hold, match="^fixture_invalid$"):
            write_status_bundle(**args)
    assert not original["destination"].exists()


def test_unsafe_storage_and_non_independent_key_refused(tmp_path):
    args = inputs(tmp_path)
    key = args["receipt_key_file"]
    key.chmod(0o644)
    with pytest.raises(Hold, match="receipt_key_not_private"):
        write_status_bundle(**args)
    key.chmod(0o600)
    outside = tmp_path / "other"
    outside.mkdir(mode=0o700)
    args["destination"].symlink_to(outside, target_is_directory=True)
    with pytest.raises(Hold):
        write_status_bundle(**args)
    assert not list(outside.iterdir())
    with pytest.raises(Hold):
        write_status_bundle(**(args | dict(destination=tmp_path.resolve())))


def test_concurrent_claim_reopens_exact_winner_and_never_overwrites(
    tmp_path, monkeypatch
):
    args = inputs(tmp_path)
    destination = args["destination"]
    mkdir = type(destination).mkdir
    winner = []

    def competing(path, *values, **kwargs):
        if path == destination:
            monkeypatch.setattr(type(destination), "mkdir", mkdir)
            winner.append(write_status_bundle(**args))
        return mkdir(path, *values, **kwargs)

    monkeypatch.setattr(type(destination), "mkdir", competing)
    assert write_status_bundle(**args) == winner[0]
    os.link(destination / "authorization.json", tmp_path / "extra-link")
    with pytest.raises(Hold):
        write_status_bundle(**args)


def test_independent_reader_rejects_key_change_and_delegated_source_substitution(
    tmp_path,
):
    args = inputs(tmp_path, delegated=True)
    forged = deepcopy(args)
    forged["result"]["receipt"]["body"]["source_id"] = 555
    with pytest.raises(Hold, match="^original_evidence_mismatch$"):
        write_status_bundle(**forged)
    pinned = write_status_bundle(**args)
    args["receipt_key_file"].write_bytes(b"x" * 32)
    with pytest.raises(Hold, match="^publication_unverified$"):
        write_status_bundle(**args)
    assert (
        hashlib.sha256((args["destination"] / "status.json").read_bytes()).hexdigest()
        == pinned
    )
