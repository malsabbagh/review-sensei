"""Explicit apply consumes a confirmed record, never a fresh implementation."""

from __future__ import annotations

import os
import sys
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from autofix_publisher_fixture import NOW, install_response, response, scenario, signed

from review_sensei.autofix import publish
from review_sensei.autofix.contract import canonical, digest
from review_sensei.autofix.publish import authorize_apply, invoke_publisher
from review_sensei.errors import ReviewInputError

requires_posix_publisher = pytest.mark.skipif(
    os.name != "posix", reason="Publisher requires private POSIX files and execution"
)


@pytest.mark.parametrize("read_only", [True, False])
def test_coauthor_is_distinct_from_publisher_and_committer(tmp_path, read_only):
    options, _, _ = scenario(tmp_path)
    owner = options["enrollment"]
    with pytest.raises(ReviewInputError, match="publisher_disabled"):
        replace(owner, coauthor_id=owner.publisher_id).validate(
            now=NOW, read_only=read_only
        )
    historical = replace(owner, coauthor_id=owner.committer_id)
    if read_only:
        historical.validate(now=NOW, read_only=True)
    else:
        with pytest.raises(ReviewInputError, match="publisher_disabled"):
            historical.validate(now=NOW, read_only=False)
    for identity in (None, 43):
        replace(owner, coauthor_id=identity).validate(now=NOW, read_only=read_only)


def handoff(options):
    return {
        "enrollment": options["enrollment"],
        "proposal": options["proposal"],
        "authorization": authorize_apply(**options),
        "now": NOW,
        "read_only": False,
    }


def test_unsupported_platform_stops_before_publisher_dispatch(tmp_path, monkeypatch):
    options, _, _ = scenario(tmp_path)
    args = handoff(options)
    monkeypatch.setattr(publish, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(publish, "_run", lambda *_: pytest.fail("unexpected dispatch"))
    with pytest.raises(ReviewInputError, match="publisher_installation_untrusted"):
        publish._check_installation(args["enrollment"])
    with pytest.raises(ReviewInputError, match="^autofix_publisher_unresolved$"):
        invoke_publisher(**args)


@requires_posix_publisher
@pytest.mark.parametrize("hosted", [False, True])
def test_exact_cli_and_historical_reconciliation(tmp_path, monkeypatch, hosted):
    options, initial, _ = scenario(tmp_path, hosted=hosted)
    args = handoff(options)
    owner, authorization = args["enrollment"], args["authorization"]
    auth = authorization["body"]
    assert auth["actor_id"] == 71 and auth["actor_id"] != initial.actor_id
    assert auth["expected_head_sha"] == initial.scope.head_sha
    assert auth["tree_sha"] == args["proposal"]["body"]["verification"]["tree_sha"]
    assert auth["changed_paths"] == [initial.scope.path]
    assert auth["source_kind"] == ("issue_comment" if hosted else "cli")
    assert auth["operation_key"] == digest(
        {
            "schema": "sensei.autofix-publish/1",
            "proposal_digest": options["expected_digest"],
        }
    )
    assert authorization == signed(
        auth, owner.authorization_key, b"reviewsensei:autofix-publish:v1\0"
    )
    assert b"p" * 32 not in canonical(authorization)
    expected = install_response(owner, authorization, args["proposal"])
    launch = publish.subprocess.Popen

    def checked_launch(*args, **kwargs):
        assert kwargs["env"] == {
            "HOME": str(kwargs["cwd"]),
            "PATH": os.defpath,
            "LC_ALL": "C",
            "PYTHONNOUSERSITE": "1",
            "PYTHONSAFEPATH": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        return launch(*args, **kwargs)

    monkeypatch.setattr(publish.subprocess, "Popen", checked_launch)
    for name in (
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "HTTPS_PROXY",
        "GIT_DIR",
        "PYTHONPATH",
        "ALL_PROXY",
        "GIT_ASKPASS",
        "GIT_CONFIG_GLOBAL",
        "SSH_AUTH_SOCK",
        "AUTOFIX_UNUSED_SETTING",
    ):
        monkeypatch.setenv(name, "test-only-sentinel")
    assert invoke_publisher(**args) == expected
    closed = replace(owner, enabled=False)
    with pytest.raises(ReviewInputError):
        invoke_publisher(**(args | dict(enrollment=closed)))
    args.update(read_only=True, enrollment=closed, now=NOW + 7200)
    assert invoke_publisher(**args) == expected
    assert (owner.state_dir / "calls").read_text().splitlines() == ["apply", "read"]


def test_same_proposal_distinct_confirmations_one_writer(tmp_path):
    options, _, _ = scenario(tmp_path, hosted=True)
    first = authorize_apply(**options)
    changed = replace(
        options["admission"], source_id=None, actor_id=29, source_sha256=digest("cli")
    )
    other = authorize_apply(**(options | dict(admission=changed)))
    assert first["body"]["operation_key"] == other["body"]["operation_key"]
    assert first["mac_sha256"] != other["mac_sha256"]


def test_confirmation_and_fresh_admission_are_mandatory(tmp_path):
    options, initial, _ = scenario(tmp_path, hosted=True)
    owner, admission = options["enrollment"], options["admission"]
    scope = admission.scope
    for update in [
        dict(push=False),
        dict(push=1),
        dict(expected_digest="a" * 64),
        dict(expected_head="b" * 40),
        dict(confirmed_at=NOW + 1),
        dict(confirmed_at=True),
        dict(previewed_at=NOW),
        dict(now=NOW + 3601),
        dict(admission=initial),
        dict(admission=replace(admission, source_id=initial.source_id)),
        dict(admission=replace(admission, source_sha256=initial.source_sha256)),
        dict(admission=replace(admission, head_ref="other")),
        dict(admission=replace(admission, evidence_sha256="a" * 64)),
        dict(admission=replace(admission, tree_sha="a" * 40)),
        *[
            dict(admission=replace(admission, scope=replace(scope, **diff)))
            for diff in (
                dict(enabled=False),
                dict(mode="propose"),
                dict(head_sha="9" * 40),
                dict(pull_request=43),
                dict(review_id=1),
                dict(policy_file_sha256="1" * 64),
                dict(finding_id="3" * 64),
            )
        ],
        *[
            dict(enrollment=replace(owner, **diff))
            for diff in (
                dict(enabled=False),
                dict(route="local"),
                dict(proposal_key=b"q" * 32),
                dict(authorization_key=owner.proposal_key),
                dict(review_build_sha256="0" * 64),
                dict(expires_at=NOW),
                dict(publisher_id=True),
                dict(code_build_sha256="0" * 64),
            )
        ],
    ]:
        with pytest.raises(ReviewInputError):
            authorize_apply(**(options | update))
    assert not (owner.state_dir / "calls").exists()


def test_changed_or_unverified_preview_cannot_reach_publisher(tmp_path):
    options, _, _ = scenario(tmp_path)
    owner = options["enrollment"]
    for section, key, value in (
        ("result", "patch_sha256", "7" * 64),
        ("verification", "status", "inconclusive"),
        ("verification", "run_id", None),
        ("request", "repository", "different/repo"),
    ):
        body = deepcopy(options["proposal"]["body"])
        body[section][key] = value
        proposal = signed(
            body,
            owner.proposal_key,
            b"reviewsensei:autofix-proposal:v1\0",
            "proposal_digest",
        )
        with pytest.raises(ReviewInputError):
            authorize_apply(
                **(
                    options
                    | dict(
                        proposal=proposal, expected_digest=proposal["proposal_digest"]
                    )
                )
            )


def test_handoff_reauthenticates_before_any_dispatch(tmp_path):
    options, _, _ = scenario(tmp_path)
    args = handoff(options)
    owner, auth = args["enrollment"], args["authorization"]["body"]
    for update in [
        dict(push=False),
        dict(schema="sensei.autofix-publish-delegated/1"),
        dict(extra=1),
        dict(expected_head_sha="8" * 40),
        dict(expires_at=NOW),
        dict(source_id=1),
    ]:
        changed = signed(
            auth | update, owner.authorization_key, b"reviewsensei:autofix-publish:v1\0"
        )
        with pytest.raises(ReviewInputError):
            invoke_publisher(**(args | dict(authorization=changed)))
    owner.executable.write_text("altered")
    with pytest.raises(ReviewInputError, match="publisher_unresolved"):
        invoke_publisher(**args)
    assert not (owner.state_dir / "calls").exists()


@requires_posix_publisher
def test_strict_receipt_even_with_valid_mac(tmp_path, monkeypatch):
    options, _, _ = scenario(tmp_path)
    args = handoff(options)
    owner = args["enrollment"]
    raw = response(owner, args["authorization"])
    data = raw["data"]
    original = data["receipt"]
    monkeypatch.setattr(publish, "_run", lambda *_: canonical(raw))
    assert invoke_publisher(**args) == data
    for field, value in (
        ("publisher_id", 33),
        ("author_id", 12),
        ("committer_id", 41),
        ("source_kind", "issue_comment"),
        ("actor_id", 99),
        ("authorization_sha256", "a" * 64),
        ("expected_head_sha", "a" * 40),
        ("tree_sha", "8" * 40),
        ("qualification", "live"),
        ("recorded_at", NOW + 200),
        ("code_role", "approval"),
        ("dco", "unknown"),
        ("signature", "unverified"),
        ("coauthor_id", 22),
        ("more", "injected"),
        ("commit_sha", "0" * 40),
    ):
        data["receipt"] = signed(
            original["body"] | {field: value},
            owner.receipt_key,
            b"codesensei:autofix-publication:v1\0",
            "receipt_digest",
        )
        with pytest.raises(ReviewInputError, match="publisher_unresolved"):
            invoke_publisher(**args)
    for field in ("mac_sha256", "receipt_digest"):
        data["receipt"] = original | {field: "7" * 64}
        with pytest.raises(ReviewInputError):
            invoke_publisher(**args)
    data["receipt"] = original
    for flag in ("signature_required", "dco_required"):
        with pytest.raises(ReviewInputError):
            invoke_publisher(**(args | dict(enrollment=replace(owner, **{flag: True}))))
    data.update(current=False, observed_head_sha="9" * 40)
    assert not invoke_publisher(**args)["current"]
    data.update(observed_head_sha=None, reason="autofix_head_unavailable")
    assert invoke_publisher(**args)["receipt"] == original


@requires_posix_publisher
def test_uncertain_refused_discrepant_and_malformed_results(tmp_path, monkeypatch):
    options, _, _ = scenario(tmp_path)
    args = handoff(options)
    raw = response(args["enrollment"], args["authorization"])
    data = raw["data"]
    monkeypatch.setattr(publish, "_run", lambda *_: canonical(raw))
    for status, reason in [
        ("held", "autofix_write_unresolved"),
        ("refused", "autofix_grant_revoked"),
        ("discrepant", "autofix_commit_mismatch"),
    ]:
        data.update(
            status=status,
            reason=reason,
            receipt=None,
            current=False,
            observed_head_sha=None,
        )
        assert invoke_publisher(**args) == data
    for field, value in (
        (data, "reason"),
        (data, "current"),
        (raw, "command"),
        (raw, "warnings"),
    ):
        prior = field[value]
        field[value] = "private-sentinel"
        with pytest.raises(ReviewInputError, match="^autofix_publisher_unresolved$"):
            invoke_publisher(**args)
        field[value] = prior


@requires_posix_publisher
@pytest.mark.parametrize(
    "script",
    [
        "import sys; print('private-sentinel', file=sys.stderr); sys.exit(2)",
        "print('not json')",
        "print('x'*1100000)",
    ],
)
def test_untrusted_diagnostics_never_escape_or_retry(tmp_path, script):
    options, _, _ = scenario(tmp_path, script=script)
    args = handoff(options)
    with pytest.raises(ReviewInputError, match="^autofix_publisher_unresolved$") as exc:
        invoke_publisher(**args)
    assert exc.value.__context__ is None


@requires_posix_publisher
def test_publisher_output_limit_requires_eof_and_discards_stderr(tmp_path, monkeypatch):
    monkeypatch.setattr(publish, "MAX_DOCUMENT", 128)
    argv = [
        sys.executable,
        "-IB",
        "-c",
        "import sys; sys.stderr.write('x'*200000); sys.stdout.write('y'*int(sys.argv[1]))",
    ]
    assert publish._run([*argv, "128"], tmp_path) == b"y" * 128
    with pytest.raises(ReviewInputError, match="^autofix_publisher_unresolved$"):
        publish._run([*argv, "129"], tmp_path)


def test_fixture_proposal_frame_matches_production_domain_and_encoding():
    key = bytes(range(32))
    body = {"model": "fixture", "paths": ["a", "b"]}
    expected = signed(body, key, b"reviewsensei:autofix-proposal:v1\0")
    assert publish._seal(body, key, publish._PROPOSAL_DOMAIN) == expected


def test_cli_requires_a_distinct_confirmation_source_and_the_earlier_expiry(tmp_path):
    options, initial, _ = scenario(tmp_path)
    current = options["admission"]
    assert initial.source_id is current.source_id is None
    with pytest.raises(ReviewInputError, match="publisher_fresh_confirmation_required"):
        authorize_apply(
            **(
                options
                | {"admission": replace(current, source_sha256=initial.source_sha256)}
            )
        )
    for end in (initial.scope.expires_at - 1, initial.scope.expires_at + 1):
        owner = replace(options["enrollment"], expires_at=end)
        auth = authorize_apply(**(options | {"enrollment": owner}))
        assert auth["body"]["expires_at"] == min(end, initial.scope.expires_at)
