"""Exercise real admission and v6 reconstruction with a GitHub read transport."""

from __future__ import annotations

from dataclasses import replace

import pytest
from autofix_github import API, APP, BOT, HUMAN, ROUTE, History
from review_sensei_github.autofix_evidence import require_instance
from review_sensei_github.autofix_intake import CommentSource
from review_sensei_github.v6_finding_targets import FindingTarget, FindingTargets
from review_sensei_github.v6_recovery_ledger import (
    MaintainerStateRecord,
    format_v6_record_marker,
)

from review_sensei.autofix.admission import finding_prefix
from review_sensei.autofix.contract import digest
from review_sensei.errors import ReviewInputError


@pytest.mark.parametrize("hosted", [True, False])
@pytest.mark.parametrize("inline", [True, False])
def test_complete_native_review_and_live_actor(hosted, inline):
    gh = History(inline=inline)
    admitted = gh.admit(hosted=hosted)
    request = admitted.request(ROUTE, now=1)
    assert request["source_kind"] == ("issue_comment" if hosted else "cli")
    assert request["source_id"] == (805 if hosted else None)
    assert request["review_id"] == 83 and request["actor_id"] == HUMAN["id"]
    assert request["finding_id"] == gh.finding
    assert request["head_sha"] == gh.head and request["tree_sha"] == gh.tree["sha"]
    assert request["behavior"] == gh.scope.behavior and request["effects"] == [
        "propose"
    ]
    assert request["files"] == [
        {
            "path": "rules.json",
            "mode": "100644",
            "blob_sha": "4" * 40,
            "access": "write",
        }
    ]
    assert (
        ("GET", "/user") in gh.calls if not hosted else ("GET", "/user") not in gh.calls
    )
    assert (("POST", "/graphql") in gh.calls) == inline
    assert gh.admit(hosted=hosted, expected=admitted).request(ROUTE, now=2) == request
    assert all(method == "GET" or path == "/graphql" for method, path in gh.calls)
    assert "synthetic-reader" not in repr(gh.reader)


@pytest.mark.parametrize(
    "change",
    [
        "permission",
        "actor",
        "fork",
        "draft",
        "closed",
        "moved_head",
        "moved_base",
        "retarget",
        "policy_commit",
        "policy_contents",
        "repo",
        "branch",
        "source_deleted",
        "edited",
        "sender",
        "issue",
        "created",
        "app_sender",
        "app",
        "login",
        "copied",
        "result_deleted",
        "intent_deleted",
        "receipt_deleted",
        "body_changed",
        "new_verdict",
        "missing_inline",
        "edited_inline",
        "resolved",
        "thread_head",
        "active",
        "mode",
        "truncated",
        "missing",
        "changed_blob",
        "unstable",
        "unsupported",
        "paused",
        "dismissed",
        "incorrect_policy",
        "wrong_finding",
        "partial",
        "disposition",
    ],
)
def test_live_recheck_refuses_without_effects(change):
    gh = History()
    admitted = gh.admit(hosted=True)
    if change == "permission":
        gh.permission["permission"] = "read"
    if change == "actor":
        gh.permission["user"]["id"] += 1
    if change == "fork":
        gh.pr["head"]["repo"]["id"] += 1
    if change == "draft":
        gh.pr["draft"] = True
    if change == "closed":
        gh.pr["state"] = "closed"
    if change == "moved_head":
        gh.pr["head"]["sha"] = "4" * 40
    if change == "moved_base":
        gh.pr["base"]["sha"] = "4" * 40
    if change == "retarget":
        gh.pr["base"]["ref"] = "other"
    if change == "policy_commit":
        gh.routes[API + "/branches/main"]["commit"]["sha"] = "4" * 40
    if change == "policy_contents":
        gh.policy["content"] = "ZGlzYWJsZWQ="
    if change == "repo":
        gh.repository["fork"] = True
    if change == "branch":
        gh.pr["head"]["ref"] = "main"
    if change == "source_deleted":
        del gh.routes[API + "/issues/comments/805"]
    if change == "edited":
        gh.comment["body"] += " anything"
    if change == "sender":
        gh.comment["user"]["id"] += 1
    if change == "issue":
        gh.comment["issue_url"] += "2"
    if change == "created":
        gh.comment["updated_at"] = "2026-12-22T21:01:00Z"
    if change == "app_sender":
        gh.comment["performed_via_github_app"] = {"id": 100}
    if change == "app":
        gh.reviews[-1]["user"]["id"] += 1
    if change == "login":
        gh.reviews[-1]["user"]["login"] = "copied[bot]"
    if change == "copied":
        gh.comments[0]["user"] = dict(HUMAN)
    if change == "result_deleted":
        gh.comments.pop(0)
    if change == "intent_deleted":
        gh.comments.pop(1)
    if change == "receipt_deleted":
        gh.comments.pop(2)
    if change == "body_changed":
        gh.reviews[-1]["body"] = "different\n" + gh.reviews[-1]["body"]
    if change == "new_verdict":
        gh.reviews.append({**gh.reviews[-1], "state": "APPROVED", "id": 999})
    if change == "missing_inline":
        gh.inline.clear()
    if change == "edited_inline":
        gh.inline[0]["body"] += " changed"
    if change == "resolved":
        gh.thread["isResolved"] = True
    if change == "thread_head":
        gh.thread["comments"]["nodes"][0]["originalCommit"]["oid"] = "a" * 40
    if change == "active":
        gh.checks["check_runs"][0]["status"] = "queued"
    if change == "mode":
        gh.tree["tree"][0]["mode"] = "120000"
    if change == "truncated":
        gh.tree["truncated"] = True
    if change == "missing":
        gh.tree["tree"].clear()
    if change == "changed_blob":
        gh.tree["tree"][0]["sha"] = "c" * 40
    if change == "unstable":
        gh.comments.append(gh.comments[0])
    if change == "unsupported":
        gh.comments[-1]["body"] += "\n<!-- reviewsensei:v6:future:v42 -->"
    if change == "dismissed":
        gh.reviews[-1]["state"] = "DISMISSED"
    if change == "incorrect_policy":
        gh.scope = replace(gh.scope, review_policy_sha256="0" * 64)
    if change == "wrong_finding":
        gh.scope = replace(gh.scope, finding_id="f" * 64)
    if change == "partial":
        gh = History(status="partial")
    if change in {"paused", "disposition"}:
        state = MaintainerStateRecord(
            record_id="state",
            operation_id="disposition",
            pr_head_sha=gh.head,
            paused=change == "paused",
            dispositions=()
            if change == "paused"
            else (
                dict(
                    action="dismiss",
                    fingerprint=gh.finding,
                    reason="Reproduced an earlier fix",
                    actor="human",
                    recorded_at="2026-12-22T21:00:00Z",
                    head_sha=gh.head,
                ),
            ),
        )
        gh.comments.append(dict(id=22, body=format_v6_record_marker(state), **BOT))
    with pytest.raises(ReviewInputError) as e:
        gh.admit(hosted=True, expected=admitted)
    assert (e.value.diagnostic or "").startswith("autofix_")
    assert all(m == "GET" or p == "/graphql" for m, p in gh.calls)


def test_authority_never_comes_from_a_partial_or_ambiguous_reference():
    first = "abcdef01" + "1" * 56
    second = "abcdef02" + "2" * 56
    same = "6" * 64
    targets = FindingTargets(
        (
            FindingTarget(first, frozenset([same])),
            FindingTarget(second, frozenset([same])),
        )
    )
    for token in ("RS-ABCDEF", same, "RS-666666"):
        with pytest.raises(ReviewInputError, match="ambiguous"):
            require_instance(token, targets, {first}, [])
    assert require_instance("RS-ABCDEF01", targets, {first}, [second]) == first
    with pytest.raises(ReviewInputError, match="disposed"):
        require_instance(first, targets, {first}, [same])
    with pytest.raises(ReviewInputError, match="superseded"):
        require_instance(second, targets, {first}, [])
    only = FindingTargets([FindingTarget(first, frozenset([same]))])
    with pytest.raises(ReviewInputError):
        require_instance(same, only, {first}, [])
    for invalid in ("RS-12", "RS-abcdef\n", "abcde0", "RS-ABCDEF --push", "x" * 64):
        with pytest.raises(ReviewInputError):
            finding_prefix(invalid)


def test_disabled_invalid_or_expired_enrollment_does_not_read_github():
    gh = History()
    for settings in (
        {"enabled": False},
        {"mode": "unexpected"},
        {"expires_at": 1},
        {"path": ".github/workflows/a.yml"},
        {"behavior": " "},
        {"reads": ("rules.json",)},
        {"repository": "x/.."},
        {"review_id": True},
    ):
        with pytest.raises(ReviewInputError):
            gh.admit(scope=replace(gh.scope, **settings))
    for options in (
        {"label": "RS-01"},
        {"expected_head": "a" * 40},
        {"app": replace(APP, bot_id=True)},
    ):
        with pytest.raises(ReviewInputError):
            gh.admit(**options)
    assert not gh.calls


def test_malformed_event_or_extra_command_cannot_become_local_intent():
    gh = History()
    for event in (
        {"action": "edited"},
        {"sender": BOT["user"]},
        {"issue": {"number": 42}},
        {"repository": {"id": 1}},
        {"comment": {**gh.comment, "updated_at": "later"}},
    ):
        with pytest.raises(ReviewInputError):
            CommentSource.verified_event(gh.event | event, gh.scope)
    with pytest.raises(ReviewInputError):
        gh.admit(source=replace(gh.source, body=gh.source.body + " --push"))
    assert not gh.calls


def test_held_review_has_no_work_and_scope_never_widens():
    gh = History(needs_human=True)
    with pytest.raises(ReviewInputError, match="needs_assessment"):
        gh.admit()
    gh = History()
    with pytest.raises(ReviewInputError, match="planning"):
        gh.admit(scope=replace(gh.scope, path="another.json"))
    with pytest.raises(ReviewInputError, match="scope_changed"):
        replace(gh.admit(), files=()).request(ROUTE, now=1)
    assert (
        gh.scope.policy_digest()
        == replace(gh.scope, expires_at=4000000000).policy_digest()
    )
    assert digest(gh.admit().request(ROUTE, now=2)) != digest(
        gh.admit(hosted=True).request(ROUTE, now=2)
    )


@pytest.mark.parametrize("hosted", [True, False])
@pytest.mark.parametrize(
    "policy",
    [
        b"\xffinvalid-utf8",
        b"schema: 1\nintegrations: [invalid\n",
        b"schema: 1\nschema: 1\n",
        b"schema: 1\nunknown_policy_field: private-value\n",
        b"schema: 1\nrouting:\n  default_profile: invalid\n",
        b"schema: 1\nintegrations:\n  autofix:\n    enabled: true\n    mode: invalid\n",
    ],
)
def test_malformed_pinned_policy_stops_before_tree_reads(policy, hosted):
    gh = History(policy=policy)
    with pytest.raises(ReviewInputError) as caught:
        gh.admit(hosted=hosted)
    assert str(caught.value) == caught.value.diagnostic == "autofix_policy_parse_failed"
    assert caught.value.__context__ is caught.value.__cause__ is None
    assert not any("/git/" in path for _, path in gh.calls)


@pytest.mark.parametrize("hosted", [True, False])
@pytest.mark.parametrize("policy_mode", ["propose", "explicit", "apply"])
@pytest.mark.parametrize("enrolled_mode", ["propose", "explicit", "apply"])
def test_pinned_policy_must_match_the_enrolled_mode_exactly(
    hosted, policy_mode, enrolled_mode
):
    policy = (
        "schema: 1\nintegrations:\n  autofix:\n    enabled: true\n"
        f"    mode: {policy_mode}\n"
    )
    gh = History(policy=policy.encode())
    scope = replace(gh.scope, mode=enrolled_mode)
    if policy_mode == enrolled_mode:
        admitted = gh.admit(hosted=hosted, scope=scope)
        assert admitted.scope == scope
        assert admitted.request(ROUTE, now=1)["effects"] == ["propose"]
    else:
        with pytest.raises(ReviewInputError) as caught:
            gh.admit(hosted=hosted, scope=scope)
        assert caught.value.diagnostic == "autofix_disabled"
        assert not any("/git/" in path for _, path in gh.calls)


def test_pr_level_comment_collection_preserves_native_line_and_side():
    gh = History()
    other = {**gh.inline[0], "id": 552, "pull_request_review_id": 82}
    gh.inline.insert(0, other)
    gh.admit()
    assert ("GET", API + "/pulls/42/comments") in gh.calls
    gh.inline[-1].pop("side")
    with pytest.raises(ReviewInputError, match="native_review_changed"):
        gh.admit()


@pytest.mark.parametrize(
    "policy",
    [
        b"schema: 1\n",
        b"schema: 1\nintegrations:\n  autofix:\n    enabled: false\n",
        b"schema: 1\nintegrations:\n  autofix:\n    enabled: true\n    mode: apply\n",
        b"schema: 1\nintegrations:\n  autofix:\n    enabled: true\n    token: invalid\n",
    ],
)
def test_policy_bytes_must_independently_enable_enrolled_mode(policy):
    with pytest.raises(ReviewInputError):
        History(policy=policy).admit()
