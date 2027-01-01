"""Synthetic registrar helpers. Production code cannot manufacture a publisher acknowledgement."""

from __future__ import annotations

import os
import sys
import zipfile
from dataclasses import asdict, replace
from unittest.mock import patch

import pytest
from review_sensei_github import autofix_enrollment
from review_sensei_github import autofix_publisher_control as control
from review_sensei_github.autofix_publisher_control import (
    load_publisher,
    publication_ready,
)

from review_sensei.autofix import private
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.autofix.installed import sha
from review_sensei.autofix.publish import authorize_apply
from review_sensei.errors import ReviewInputError
from tests.support.autofix_publication import (
    _ready_record,
    install_synthetic_publisher,
    install_synthetic_ready,
)
from tests.support.autofix_publisher_fixture import NOW, scenario, signed

pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="Private receipt controls require POSIX"
)


def _installation(base):
    tool = base / "venv/bin/code-sensei"
    tool.parent.mkdir(parents=True, mode=0o700)
    tool.write_bytes(b"#!/bin/sh\nexit 7\n")
    tool.chmod(0o700)
    package = base / "venv/lib/python3.12/site-packages/code_sensei"
    package.mkdir(parents=True)
    wheel = base / "synthetic.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for name in ("__init__.py", "autofix_publish.py", "autofix_publish_control.py"):
            (package / name).write_bytes(b"# Inert test installation\n")
            archive.write(package / name, "code_sensei/" + name)
    for folder in ("repository", "provider"):
        (base / folder).mkdir(mode=0o700)
    return dict(
        executable=str(tool),
        executable_sha256=sha(tool.read_bytes()),
        wheel=str(wheel),
        version="0.1.0a1",
        build_sha256=sha(wheel.read_bytes()),
        state=str(base / "provider"),
        repository=str(base / "repository"),
        home=None,
    )


def setup_control(tmp_path, monkeypatch, *, mode="explicit", hosted=False):
    base = tmp_path.resolve()
    root = base / "review"
    root.mkdir(mode=0o700)
    (root / "records").mkdir(mode=0o700)
    options, initial, route = scenario(base, mode=mode, hosted=hosted)
    owner = options["enrollment"]
    code = _installation(base)
    policy = f"schema: 1\nintegrations:\n  autofix:\n    enabled: true\n    mode: {mode}\n".encode()
    scope = replace(
        initial.scope, policy_file_sha256=sha(policy), oracle_sha256=sha(b"{}")
    )
    initial = replace(initial, scope=scope)
    request = initial.request(route, now=NOW - 10)
    frame = options["proposal"]["body"]
    frame.update(request=request, code_build_sha256=code["build_sha256"])
    for row in (frame["result"], frame["verification"]):
        row.update(
            request_sha256=digest(request), operation_key=request["operation_key"]
        )
    proof = frame["verification"]
    proof.update(oracle_sha256=scope.oracle_sha256)
    proof["digest"] = digest({k: v for k, v in proof.items() if k != "digest"})
    proposal = signed(
        frame,
        owner.proposal_key,
        b"reviewsensei:autofix-proposal:v1\0",
        "proposal_digest",
    )
    inventory = dict(
        schema="sensei.autofix-enrollment/1",
        scope=asdict(scope) | {"reads": list(scope.reads)},
        app=dict(app_id=1, bot_id=2, login="fixture[bot]"),
        code=code,
        grant=dict(
            configuration_sha256=route.configuration_sha256,
            platform=sys.platform,
            execution="local",
            authentication="synthetic",
            inference="remote",
            context="default",
            egress_allowed=False,
            qualified=True,
            expires_at=NOW + 4000,
            attempt_seconds=60,
            max_proposal_bytes=4096,
        ),
        review_wheel=str(base / "review.whl"),
        review_build_sha256=frame["review_build_sha256"],
        github_wheel=str(base / "github.whl"),
        github_build_sha256=digest("github"),
        qualification="synthetic",
        fixture_sha256=sha(b"{}"),
    )
    for name, raw in (
        ("enrollment.json", canonical(inventory)),
        ("seal.key", owner.proposal_key),
        ("policy.yml", policy),
        ("oracle.json", b"{}"),
        ("github-fixture.json", b"{}"),
    ):
        private.create(root / name, raw)
    install_synthetic_publisher(
        root,
        state_dir=owner.state_dir,
        authorization_key=owner.authorization_key,
        receipt_key=owner.receipt_key,
        route=owner.route,
        committer_id=owner.committer_id,
    )
    monkeypatch.setattr(control, "clock", lambda: NOW)
    # Review wheels are qualified by the installed tests. Exercise real
    # inventory, policy, receipt and Code wheel checks in every unit case.
    monkeypatch.setattr(autofix_enrollment, "_builds", lambda *_: None)
    options.update(
        enrollment=replace(owner, code_build_sha256=code["build_sha256"]),
        proposal=proposal,
        expected_digest=digest(frame),
        admission=replace(options["admission"], scope=scope),
    )
    auth = authorize_apply(**options)
    return root, dict(authorization=auth, proposal=proposal, now=NOW), initial


def register(root, options, *, checked_at=NOW - 2, expires_at=NOW + 500):
    auth = options["authorization"]
    grant = signed(
        dict(
            authorization_sha256=digest(auth),
            checked_at=checked_at,
            expires_at=expires_at,
        ),
        b"g" * 32,
        b"fixture grant",
    )
    postimages = signed(
        dict(
            proposal_digest=auth["body"]["proposal_digest"], qualification="synthetic"
        ),
        b"f" * 32,
        b"fixture postimages",
    )
    return install_synthetic_ready(
        root, authorization=auth, grant=grant, postimages=postimages
    )


def change(path, value):
    path.chmod(0o600)
    path.write_bytes(value if isinstance(value, bytes) else canonical(value))
    path.chmod(0o400)


@pytest.mark.parametrize("filename", ["authorization.key", "receipt.key"])
def test_synthetic_registration_never_pins_substituted_bytes(
    tmp_path, monkeypatch, filename
):
    create = private.create

    def changed(path, data):
        if path.parent.name == "publisher" and path.name == filename:
            data = b"X" * len(data)
        create(path, data)

    monkeypatch.setattr(private, "create", changed)
    with pytest.raises(ValueError, match="synthetic role mismatch"):
        setup_control(tmp_path, monkeypatch)
    assert not (tmp_path / "review/publisher/control.json").exists()


def test_no_dispatch_until_independent_registration(tmp_path, monkeypatch):
    root, options, _ = setup_control(tmp_path, monkeypatch)
    original = private.read

    def guarded(path, **kwargs):
        assert not path.is_relative_to(tmp_path / "state")
        return original(path, **kwargs)

    monkeypatch.setattr(private, "read", guarded)
    with patch(
        "subprocess.Popen", side_effect=AssertionError("launcher must not start")
    ):
        owner = load_publisher(root)
        assert not publication_ready(owner, **options)
        marker = register(root, options)
        assert publication_ready(owner, **options)
        assert publication_ready(owner, **options)
        assert not publication_ready(owner, **(options | dict(now=NOW + 59)))
        assert not publication_ready(owner, **(options | dict(now=NOW + 500)))
        assert not publication_ready(load_publisher(root, read_only=True), **options)
        assert not list(owner.state_dir.iterdir())
        assert b"grant_sha256" in canonical(marker) and b"files" not in canonical(
            marker
        )
        assert str(tmp_path) not in repr(owner)


def test_closed_authorization_and_marker_even_when_one_mac_is_valid(
    tmp_path, monkeypatch
):
    root, options, _ = setup_control(tmp_path, monkeypatch)
    owner = load_publisher(root)
    marker = register(root, options)
    folder = root / "publisher"
    path = folder / "ready" / (digest(options["authorization"]) + ".json")
    for change_fields in (
        dict(control_sha256=digest("other")),
        dict(operation_key="9" * 64),
        dict(checked_at=NOW + 1),
        dict(expires_at=NOW),
        dict(postimages_sha256="0" * 64),
        dict(checked_at=True),
        dict(authorization_sha256=digest("new")),
        dict(expires_at=NOW + 7200),
        dict(extra=True),
    ):
        change(path, _ready_record(folder, marker["body"] | change_fields))
        assert not publication_ready(owner, **options)
    change(path, marker | {"mac_sha256": "5" * 64})
    assert not publication_ready(owner, **options)
    change(path, marker)
    assert publication_ready(owner, **options)
    changed = options["authorization"] | {"mac_sha256": "a" * 64}
    assert not publication_ready(owner, **(options | dict(authorization=changed)))
    changed = options["proposal"] | {"proposal_digest": "6" * 64}
    assert not publication_ready(owner, **(options | dict(proposal=changed)))


def test_disabled_expired_and_policy_withdrawal_preserve_only_reader(
    tmp_path, monkeypatch
):
    root, options, _ = setup_control(tmp_path, monkeypatch)
    owner = load_publisher(root)
    register(root, options)
    assert publication_ready(owner, **options)
    change(root / "policy.yml", b"schema: 1\n")
    assert not publication_ready(owner, **options)
    assert not load_publisher(root, read_only=True).enabled
    path = root / "publisher/control.json"
    change(
        path,
        parse_document(private.read(path)) | dict(enabled=False, expires_at=NOW - 10),
    )
    monkeypatch.setattr(control, "clock", lambda: NOW + 7200)
    with pytest.raises(ReviewInputError, match="^autofix_publisher_control_disabled$"):
        load_publisher(root)
    reader = load_publisher(root, read_only=True)
    assert reader.enabled is False
    assert not publication_ready(reader, **options)
    with pytest.raises(ReviewInputError):
        reader.validate(now=NOW + 7200, read_only=False)


def test_publisher_cannot_overlap_provider_credential_or_source_controls(
    tmp_path, monkeypatch
):
    root, options, _ = setup_control(tmp_path, monkeypatch)
    path = root / "publisher/control.json"
    initial = parse_document(private.read(path))
    for fields in (
        dict(state_dir=str(root)),
        dict(state_dir=str(tmp_path / "provider")),
        dict(state_dir=str(tmp_path / "repository")),
        dict(qualification="live"),
        dict(publisher_id=True),
        dict(coauthor_id=initial["publisher_id"]),
        dict(proposal_key_sha256=initial["receipt_key_sha256"]),
        dict(enabled=1),
        dict(receipt_key_sha256="a" * 64),
        dict(executable_sha256=digest("other")),
        dict(enrollment_sha256="3" * 64),
        dict(grant={}),
        dict(credential="private-sentinel"),
    ):
        change(path, initial | fields)
        with pytest.raises(
            ReviewInputError, match="^autofix_publisher_control_unavailable$"
        ) as error:
            load_publisher(root)
        assert error.value.__context__ is None
    change(path, initial)
    owner = load_publisher(root)
    register(root, options)
    assert publication_ready(owner, **options)
    (root / "publisher/receipt.key").chmod(0o644)
    assert not publication_ready(owner, **options)
    with pytest.raises(ReviewInputError):
        load_publisher(root, read_only=True)


@pytest.mark.parametrize("role", ["launcher", "receipt", "proposal"])
def test_changed_bytes_under_the_original_control_cannot_dispatch_or_read(
    tmp_path, monkeypatch, role
):
    root, _, _ = setup_control(tmp_path, monkeypatch)
    owner = load_publisher(root)
    if role == "launcher":
        owner.executable.write_bytes(b"#!/bin/sh\nexit 0\n")
    else:
        key = root / ("publisher/receipt.key" if role == "receipt" else "seal.key")
        change(key, b"z" * 32)
    for read_only in (True, False):
        with pytest.raises(ReviewInputError, match="publisher_control_unavailable"):
            load_publisher(root, read_only=read_only)


def test_second_enrollment_read_blocks_inventory_drift(tmp_path, monkeypatch):
    root, _, _ = setup_control(tmp_path, monkeypatch)
    path = root / "enrollment.json"
    inventory = parse_document(private.read(path))
    original = control.load_enrollment

    def refresh(*args, **kwargs):
        inventory["app"]["app_id"] += 10
        change(path, inventory)
        return original(*args, **kwargs)

    monkeypatch.setattr(control, "load_enrollment", refresh)
    with pytest.raises(ReviewInputError, match="publisher_control_unavailable"):
        load_publisher(root)


@pytest.mark.parametrize("offset", [-1, 1])
def test_expiry_cannot_extend_the_other_authority(tmp_path, monkeypatch, offset):
    root, _, initial = setup_control(tmp_path, monkeypatch)
    scope_end = initial.scope.expires_at
    path = root / "publisher/control.json"
    change(
        path, parse_document(private.read(path)) | {"expires_at": scope_end + offset}
    )
    assert load_publisher(root).enabled
    monkeypatch.setattr(control, "clock", lambda: min(scope_end, scope_end + offset))
    with pytest.raises(ReviewInputError, match="publisher_control_unavailable"):
        load_publisher(root)
    assert not load_publisher(root, read_only=True).enabled


def test_changed_package_and_unsafe_marker_stop_at_readiness(tmp_path, monkeypatch):
    root, options, _ = setup_control(tmp_path, monkeypatch)
    owner = load_publisher(root)
    register(root, options)
    path = root / "publisher/ready" / (digest(options["authorization"]) + ".json")
    path.chmod(0o644)
    assert not publication_ready(owner, **options)
    path.chmod(0o400)
    assert publication_ready(owner, **options)
    (
        tmp_path / "venv/lib/python3.12/site-packages/code_sensei/autofix_publish.py"
    ).write_text("changed")
    assert not publication_ready(owner, **options)
    with pytest.raises(ReviewInputError):
        load_publisher(root, read_only=True)


def test_unenrolled_delegation_cannot_authorize_publication(tmp_path, monkeypatch):
    root, options, initial = setup_control(
        tmp_path, monkeypatch, mode="apply", hosted=True
    )
    owner = load_publisher(root)
    explicit = options["authorization"]["body"]

    def delegate(event):
        body = explicit | dict(
            schema="sensei.autofix-publish-delegated/1",
            source_kind="delegated_issue_comment",
            actor_id=initial.actor_id,
            source_id=event,
            source_sha256=initial.source_sha256,
            delegation_sha256=digest("delegation"),
            qualification_sha256=digest("qualification"),
        )
        return signed(body, b"d" * 32, b"reviewsensei:autofix-publish-delegated:v1\0")

    original = delegate(initial.source_id)
    # Even a new acknowledgement over the changed envelope cannot give
    # explicit confirmation authority to a delegated publisher.
    for envelope in (original | {"mac_sha256": "0" * 64}, original, delegate(22)):
        options["authorization"] = envelope
        assert not publication_ready(owner, **options)
        register(root, options)
        assert not publication_ready(owner, **options)


def test_require_hosted_controller_accepts_matching_synthetic_and_operator_only(
    tmp_path, monkeypatch
):
    root, _, _ = setup_control(tmp_path, monkeypatch, mode="explicit", hosted=True)
    inv_path = root / "enrollment.json"
    pub_path = root / "publisher/control.json"
    base_inv = parse_document(private.read(inv_path))
    base_pub = parse_document(private.read(pub_path))

    def write_pair(inv, pub):
        pub = pub | {"enrollment_sha256": digest(inv)}
        change(inv_path, inv)
        change(pub_path, pub)

    # Align synthetic enrollment grant.execution with hosted route.
    base_inv = base_inv | {"grant": base_inv["grant"] | {"execution": "hosted"}}
    write_pair(base_inv, base_pub)
    # Synthetic hosted enrollment succeeds for synthetic or unspecified expectation.
    assert control.require_hosted_controller(root) == "synthetic"
    assert (
        control.require_hosted_controller(root, expected_qualification="synthetic")
        == "synthetic"
    )
    control.require_hosted_fixture(root)
    with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
        control.require_hosted_controller(root, expected_qualification="operator")

    home = tmp_path.resolve() / "code-home"
    home.mkdir(mode=0o700)

    op_inv = base_inv | {
        "qualification": "operator",
        "fixture_sha256": None,
        "code": base_inv["code"] | {"home": str(home)},
        "grant": base_inv["grant"]
        | {
            "authentication": "existing-native-account",
            "inference": "remote",
            "egress_allowed": True,
        },
    }
    op_pub = base_pub | {"qualification": "live", "route": "hosted"}
    write_pair(op_inv, op_pub)

    # Guard: require_hosted_controller never opens publisher keys.
    real_read = private.read

    def guarded(path, **kwargs):
        if path.parent == root / "publisher" and path.name.endswith(".key"):
            pytest.fail("require_hosted_controller opened a publisher key")
        return real_read(path, **kwargs)

    monkeypatch.setattr(private, "read", guarded)
    assert control.require_hosted_controller(root) == "operator"
    assert (
        control.require_hosted_controller(root, expected_qualification="operator")
        == "operator"
    )
    with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
        control.require_hosted_fixture(root)
    with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
        control.require_hosted_controller(root, expected_qualification="synthetic")
    with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
        control.require_hosted_controller(root, expected_qualification="bogus")

    # Every mismatch or path violation refuses cleanly without opening keys.
    bad_pairs = [
        (op_inv, op_pub | {"qualification": "synthetic"}),
        (op_inv, op_pub | {"route": "local"}),
        (op_inv | {"grant": op_inv["grant"] | {"execution": "local"}}, op_pub),
        (op_inv | {"grant": op_inv["grant"] | {"authentication": "synthetic"}}, op_pub),
        (op_inv | {"fixture_sha256": "a" * 64}, op_pub),
        (op_inv | {"code": op_inv["code"] | {"home": None}}, op_pub),
        (op_inv | {"code": op_inv["code"] | {"home": "relative/home"}}, op_pub),
        (op_inv | {"code": op_inv["code"] | {"home": "/tmp/../home"}}, op_pub),
        (base_inv, base_pub | {"qualification": "live"}),
    ]
    for inv, pub in bad_pairs:
        write_pair(inv, pub)
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            control.require_hosted_controller(root)

    # enrollment_sha256 mismatch
    change(inv_path, op_inv)
    change(pub_path, op_pub | {"enrollment_sha256": "0" * 64})
    with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
        control.require_hosted_controller(root, expected_qualification="operator")
