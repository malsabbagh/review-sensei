"""The first authorized human event survives proposal creation without a fictional preview."""

from __future__ import annotations

import os
from copy import deepcopy
from dataclasses import replace

import pytest
from autofix_publisher_fixture import NOW, install_response, scenario, signed

from review_sensei.autofix.contract import digest
from review_sensei.autofix.delegation import (
    DelegationPolicy,
    begin_delegation,
    bind_delegation,
    invoke_delegated,
)
from review_sensei.autofix.publish import authorize_apply, invoke_publisher
from review_sensei.errors import ReviewInputError

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX operator store")


def authorized(tmp_path):
    explicit, initial, route = scenario(tmp_path, mode="apply", hosted=True)
    owner = explicit["enrollment"]
    policy = DelegationPolicy(
        key=b"d" * 32,
        owner_opt_in_sha256=digest("owner"),
        accepted_design_sha256=digest("decision"),
        qualification_sha256=digest("synthetic explicit gate"),
        repository_id=initial.scope.repository_id,
        policy_sha256=initial.scope.policy_digest(),
        actor_id=initial.actor_id,
        review_build_sha256=owner.review_build_sha256,
        code_build_sha256=owner.code_build_sha256,
        publisher_id=owner.publisher_id,
        expires_at=NOW + 1200,
        enabled=True,
        opted_in_at=NOW - 70,
    )
    start = dict(
        enrollment=owner,
        policy=policy,
        admission=initial,
        route=route,
        confirmed_at=NOW - 50,
        now=NOW - 45,
    )
    finish = dict(
        enrollment=owner,
        policy=policy,
        admission=initial,
        delegation=begin_delegation(**start),
        proposal=explicit["proposal"],
        now=NOW,
    )
    call = dict(
        enrollment=owner,
        policy=policy,
        authorization=bind_delegation(**finish),
        proposal=explicit["proposal"],
        read_only=False,
        now=NOW,
    )
    return start, finish, call, explicit


def test_same_human_and_keyed_proposal_without_manual_confirmation(tmp_path):
    start, finish, call, explicit = authorized(tmp_path)
    authorization = call["authorization"]
    auth = authorization["body"]
    delegated = finish["delegation"]
    policy = call["policy"]
    assert begin_delegation(**start) == delegated
    assert bind_delegation(**finish) == authorization
    assert delegated["body"]["request"] == call["proposal"]["body"]["request"]
    assert delegated["body"]["effects"] == ["propose", "publish"]
    assert (
        auth["confirmed_at"] == start["confirmed_at"]
        and auth["expires_at"] == policy.expires_at
    )
    assert auth["actor_id"] == start["admission"].actor_id
    assert auth["source_kind"] == "delegated_issue_comment" and auth["source_id"] == 10
    assert auth["delegation_sha256"] == digest(delegated)
    assert auth["qualification_sha256"] == policy.qualification_sha256
    assert "previewed_at" not in auth and "signoff" not in auth
    assert authorization == signed(
        auth, policy.key, b"reviewsensei:autofix-publish-delegated:v1\0"
    )
    manual = authorize_apply(**explicit)
    assert manual["body"]["operation_key"] == auth["operation_key"]
    assert manual["body"]["source_kind"] == "issue_comment"
    with pytest.raises(ReviewInputError):
        invoke_publisher(**{k: v for k, v in call.items() if k != "policy"})
    with pytest.raises(ReviewInputError):
        invoke_delegated(**(call | dict(authorization=manual)))
    owner = call["enrollment"]
    expected = install_response(owner, authorization, call["proposal"])
    assert invoke_delegated(**call) == expected
    assert expected["receipt"]["body"]["source_kind"] == "delegated_issue_comment"
    call.update(
        policy=replace(policy, enabled=False),
        enrollment=replace(owner, enabled=False),
        now=NOW + 7200,
    )
    with pytest.raises(ReviewInputError):
        invoke_delegated(**call)
    call["read_only"] = True
    assert invoke_delegated(**call) == expected
    assert (owner.state_dir / "calls").read_text().splitlines() == ["apply", "read"]


def test_absent_or_unqualified_delegation_stops_before_generation(tmp_path):
    start, _, _, _ = authorized(tmp_path)
    policy, owner, initial = start["policy"], start["enrollment"], start["admission"]
    for changes in (
        dict(enabled=False),
        dict(enabled=1),
        dict(qualification="live"),
        dict(owner_opt_in_sha256="0" * 64),
        dict(accepted_design_sha256=""),
        dict(qualification_sha256=policy.owner_opt_in_sha256),
        dict(qualification_sha256=None),
        dict(repository_id=1),
        dict(actor_id=True),
        dict(actor_id=75),
        dict(publisher_id=75),
        dict(expires_at=NOW - 50),
        dict(key=owner.authorization_key),
        dict(key=b""),
        dict(policy_sha256="c" * 64),
        dict(code_build_sha256="d" * 64),
        dict(review_build_sha256="e" * 64),
    ):
        with pytest.raises(ReviewInputError):
            begin_delegation(**(start | dict(policy=replace(policy, **changes))))
    for change in (
        dict(admission=replace(initial, scope=replace(initial.scope, mode="explicit"))),
        dict(admission=replace(initial, source_id=None)),
        dict(confirmed_at=NOW + 1),
        dict(enrollment=replace(owner, route="local")),
        dict(enrollment=replace(owner, qualification="live")),
    ):
        with pytest.raises(ReviewInputError):
            begin_delegation(**(start | change))
    assert not (owner.state_dir / "calls").exists()
    changed = replace(owner, executable=owner.executable.with_name("absent"))
    with pytest.raises(
        ReviewInputError, match="^autofix_delegation_publisher_unavailable$"
    ):
        begin_delegation(**(start | dict(enrollment=changed)))


def test_changed_input_or_revocation_after_proposal_refuses_original_record(tmp_path):
    start, finish, call, _ = authorized(tmp_path)
    initial = start["admission"]
    owner = finish["enrollment"]
    for pin in (
        "accepted_design_sha256",
        "owner_opt_in_sha256",
        "qualification_sha256",
    ):
        changed = replace(start["policy"], **{pin: digest("replaced")})
        with pytest.raises(ReviewInputError):
            bind_delegation(**(finish | dict(policy=changed)))
        with pytest.raises(ReviewInputError):
            invoke_delegated(**(call | dict(policy=changed)))
    for update in (
        dict(source_id=12),
        dict(source_sha256=digest("edited")),
        dict(actor_id=66),
        dict(evidence_sha256=digest("other result")),
        dict(head_ref="other"),
        dict(scope=replace(initial.scope, finding_id=digest("another finding"))),
        dict(scope=replace(initial.scope, policy_commit_sha="7" * 40)),
    ):
        with pytest.raises(ReviewInputError):
            bind_delegation(**(finish | dict(admission=replace(initial, **update))))
    tampered = deepcopy(finish["delegation"])
    tampered["body"]["confirmed_at"] += 1
    with pytest.raises(ReviewInputError):
        bind_delegation(**(finish | dict(delegation=tampered)))
    for update in (
        dict(policy=replace(start["policy"], enabled=False)),
        dict(policy=replace(start["policy"], qualification="live")),
        dict(policy=replace(start["policy"], expires_at=NOW + 50)),
        dict(enrollment=replace(owner, committer_id=200)),
        dict(enrollment=replace(owner, dco_required=True)),
    ):
        with pytest.raises(ReviewInputError):
            bind_delegation(**(finish | update))
        with pytest.raises(ReviewInputError):
            invoke_delegated(**(call | update))
    assert not (owner.state_dir / "calls").exists()
