"""Bound admission reads and retain independent evidence across revisions."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from urllib.request import Request

import pytest
from autofix_github import API, APP, BOT, DATE, ROUTE, History
from review_sensei_github import autofix_evidence, autofix_intake
from review_sensei_github.http import MAX_PAGINATION_PAGES
from review_sensei_github.v6_coordinator_client import build_v6_slot_key
from review_sensei_github.v6_recovery_ledger import (
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    format_v6_record_marker,
)

from review_sensei.errors import ReviewInputError


def test_pending_write_still_matters_after_the_head_changes():
    prior = History(head="a" * 40)
    current = History()
    result = replace(prior.records[0], record_id="old-result")
    current.comments.insert(0, dict(id=69, body=format_v6_record_marker(result), **BOT))
    intent = replace(prior.records[1], record_id="old-intent")
    receipt = replace(prior.records[2], record_id="old-receipt", github_effect_id=81)
    current.comments.insert(1, dict(id=70, body=format_v6_record_marker(intent), **BOT))
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        current.admit()
    current.comments.insert(
        2, dict(id=71, body=format_v6_record_marker(receipt), **BOT)
    )
    assert current.admit().scope.head_sha == current.head


def _unsubmitted(*, fault=None):
    gh = History()
    prior = History(head="a" * 40)
    intent = replace(prior.records[1], record_id="prior", generation=1)
    slot = build_v6_slot_key(
        host="example.invalid" if fault == "host" else "github.com",
        app_id=APP.app_id + 1 if fault == "app" else APP.app_id,
        installation_id=4,
        base_repo_id=102 if fault == "repository" else gh.scope.repository_id,
        pr_number=43 if fault == "other_pr" else 42,
    )
    owner = OwnerMarkerRecord(
        record_id="publisher",
        slot_key=slot,
        operation_id=intent.operation_id,
        reservation_id="reserved",
        generation=1,
        lease_epoch=1,
        run_id="110",
        run_attempt=1,
        pr_head_sha=prior.head,
        workflow_sha="1" * 40,
        acquired_at="2026-12-22T20:57:00Z",
        expires_at=DATE,
        coordinator_attestation_mac="2" * 64,
    )
    proof = NonSubmissionProofRecord(
        record_id="aborted",
        slot_key=slot,
        operation_id=intent.operation_id,
        generation=1,
        pr_head_sha=prior.head,
        proof_kind="pre_dispatch_terminal_abort",
        payload_sha256=intent.payload_sha256,
        recorded_at=DATE,
    )
    if fault == "rejected":
        proof = replace(
            proof, proof_kind="definitive_github_rejection", http_status=422
        )
    if fault == "epoch":
        owner = replace(owner, lease_epoch=2)
    if fault == "generation":
        proof = replace(proof, generation=2)
    if fault == "payload":
        proof = replace(proof, payload_sha256="f" * 64)
    if fault == "head":
        proof = replace(proof, pr_head_sha=gh.head)
    if fault == "operation":
        proof = replace(proof, operation_id="other")
    if fault == "slot":
        proof = replace(proof, slot_key=slot.replace(":4:", ":5:"))
    records = [intent, proof] if fault == "no_owner" else [owner, intent, proof]
    if fault == "conflict":
        records.append(
            replace(prior.records[2], record_id="prior-receipt", github_effect_id=82)
        )
    for index, record in enumerate(records):
        gh.comments.insert(
            index, dict(id=70 + index, body=format_v6_record_marker(record), **BOT)
        )
    if fault == "unverified":
        gh.comments[2]["user"] = {"login": "someone", "type": "User", "id": 79}
    return gh


@pytest.mark.parametrize("reason", ["aborted", "rejected"])
def test_attested_non_submission_settles_only_the_prior_intent(reason):
    gh = _unsubmitted(fault=reason)
    assert gh.admit().scope == gh.scope
    assert gh.admit(hosted=True).scope == gh.scope
    comment_paths = [
        path
        for _, path in gh.calls
        if path.endswith("/comments") and "/issues/" in path
    ]
    assert comment_paths == [API + "/issues/42/comments"] * 2


@pytest.mark.parametrize(
    "fault",
    [
        "epoch",
        "generation",
        "payload",
        "head",
        "operation",
        "slot",
        "no_owner",
        "unverified",
        "other_pr",
        "repository",
        "app",
        "host",
        "conflict",
    ],
)
def test_unproven_or_contradictory_non_submission_still_holds(fault):
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        _unsubmitted(fault=fault).admit()


@pytest.mark.parametrize(
    "kind,mode",
    [
        ("commit", "160000"),
        ("blob", "120000"),
        ("tree", "160000"),
        ("blob", "040000"),
    ],
)
def test_an_intermediate_entry_must_be_a_directory_before_descent(kind, mode):
    gh = History()
    gh.scope = replace(gh.scope, reads=("a/rules.json",))
    child = "9" * 40
    gh.tree["tree"].append(dict(type=kind, mode=mode, path="a", sha=child))
    with pytest.raises(ReviewInputError, match="autofix_scope_not_regular"):
        gh.admit()
    assert not any(path.endswith(child) for _, path in gh.calls)


def test_same_review_with_a_different_intent_and_receipt_payload_is_ineligible():
    gh = History()
    for index in (1, 2):
        record = replace(gh.records[index], payload_sha256="5" * 64)
        gh.comments[index]["body"] = format_v6_record_marker(record)
    # The prior-write check now rejects the inconsistent legacy result
    # before the native review classifier sees it.
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        gh.admit()


@pytest.mark.parametrize("field", ["line", "side", "body"])
def test_native_inline_projection_requires_the_original_fields(field):
    gh = History()
    del gh.inline[0][field]
    with pytest.raises(ReviewInputError, match="autofix_native_review_changed"):
        gh.admit()


def test_multiple_receipts_cannot_settle_one_writer_epoch():
    gh = History()
    receipt = replace(gh.records[2], record_id="second-receipt", github_effect_id=84)
    gh.comments.append(dict(id=72, body=format_v6_record_marker(receipt), **BOT))
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        gh.admit()


def test_writer_cannot_select_a_directory():
    gh = History()
    gh.tree["tree"][0].update(type="tree", mode="040000")
    with pytest.raises(ReviewInputError, match="autofix_scope_not_regular"):
        gh.admit()


def test_deep_path_stops_before_tree_reads():
    gh = History()
    gh.scope = replace(gh.scope, reads=("a/" * 64 + "extra.json",))
    with pytest.raises(ReviewInputError, match="autofix_tree_incomplete"):
        gh.admit()
    assert not any("/git/trees/" in path for _, path in gh.calls)


def test_distinct_tree_read_limit_is_shared_by_all_paths(monkeypatch):
    gh = History()
    gh.scope = replace(gh.scope, reads=("a/b.json", "a/c.json", "d/e.json"))
    for name, oid, files in (
        ("a", "6" * 40, ("b.json", "c.json")),
        ("d", "7" * 40, ("e.json",)),
    ):
        gh.tree["tree"].append(dict(type="tree", mode="040000", path=name, sha=oid))
        gh.routes[API + "/git/trees/" + oid] = dict(
            sha=oid,
            truncated=False,
            tree=[
                dict(type="blob", mode="100644", path=path, sha="8" * 40)
                for path in files
            ],
        )
    monkeypatch.setattr(autofix_intake, "_MAX_TREE_READS", 2, raising=False)
    with pytest.raises(ReviewInputError, match="autofix_tree_incomplete"):
        gh.admit()
    assert sum("/git/trees/" in path for _, path in gh.calls) == 2
    monkeypatch.setattr(autofix_intake, "_MAX_TREE_READS", 3)
    gh.calls.clear()
    assert len(gh.admit().files) == 4
    assert sum("/git/trees/" in path for _, path in gh.calls) == 3


@pytest.mark.parametrize(
    "fault", ["empty", "duplicate", "changed_count", "too_many", "over_budget"]
)
def test_incomplete_or_unstable_check_pages_never_clear_the_gate(fault):
    gh = History()
    prefix = API + f"/commits/{gh.head}/check-runs?filter=all&per_page=100&page="
    first = gh.checks["check_runs"][0]
    for page in range(1, MAX_PAGINATION_PAGES + 2):
        row = first | {"id": page}
        total = MAX_PAGINATION_PAGES + 1 if fault == "over_budget" else 2
        rows = [row]
        if fault == "too_many":
            rows = [first | {"id": i} for i in range(1, 102)]
            total = len(rows)
        if page == 2:
            if fault == "empty":
                rows = []
            if fault == "duplicate":
                rows = [first | {"id": 1}]
        if page == 1 and fault == "changed_count":
            total = 3
        gh.routes[prefix + str(page)] = dict(total_count=total, check_runs=rows)
    with pytest.raises(ReviewInputError, match="autofix_check_state_unknown"):
        gh.admit()
    expected = {"too_many": 1, "over_budget": MAX_PAGINATION_PAGES}.get(fault, 2)
    pages = [path for _, path in gh.calls if path.startswith(prefix)]
    assert pages == [prefix + str(page) for page in range(1, expected + 1)]


def test_thread_cursors_cannot_extend_the_read_budget(monkeypatch):
    gh = History()
    real = gh.request
    count = 0

    def pages(method, path, **kw):
        nonlocal count
        status, data = real(method, path, **kw)
        if path == "/graphql":
            count += 1
            connection = data["data"]["repository"]["pullRequest"]["reviewThreads"]
            assert count <= MAX_PAGINATION_PAGES
            connection["pageInfo"] = dict(hasNextPage=True, endCursor=f"cursor-{count}")
        return status, data

    monkeypatch.setattr(gh, "request", pages)
    with pytest.raises(ReviewInputError, match="autofix_thread_unverified"):
        gh.admit()
    assert count == MAX_PAGINATION_PAGES


def test_plan_for_a_different_operation_is_not_the_reviewed_result(monkeypatch):
    gh = History()
    collect = autofix_evidence._collect_ledger_snapshot

    def changed(*args, **kwargs):
        plan = SimpleNamespace(operation_id="another-operation", merge_base_sha=gh.base)
        return replace(collect(*args, **kwargs), batch_plans=(plan,))

    monkeypatch.setattr(autofix_evidence, "_collect_ledger_snapshot", changed)
    with pytest.raises(ReviewInputError, match="autofix_result_superseded"):
        gh.admit()


@pytest.mark.parametrize("change", ["human", "right", "repository", "head", "review"])
def test_cli_admission_rechecks_the_human_and_same_pr(change):
    gh = History()
    if change == "human":
        gh.permission["user"]["id"] += 1
    if change == "right":
        gh.permission["permission"] = "read"
    if change == "repository":
        gh.pr["head"]["repo"]["id"] += 1
    if change == "head":
        gh.pr["head"]["sha"] = "7" * 40
    if change == "review":
        gh.reviews[0]["user"]["id"] += 1
    with pytest.raises(ReviewInputError, match="autofix_"):
        gh.admit(hosted=False)


@pytest.mark.parametrize(
    "change",
    [{"oracle_sha256": "a" * 64}, {"diff_sha256": "1" * 64}, {"mode": "explicit"}],
)
def test_changed_operator_scope_does_not_continue_an_existing_admission(change):
    gh = History()
    first = gh.admit()
    original = first.request(ROUTE, now=1)
    changed = replace(gh.scope, **change)
    assert changed.policy_digest() != original["policy_sha256"]
    with pytest.raises(ReviewInputError) as exc:
        gh.admit(scope=changed, expected=first)
    allowed = {"autofix_admission_changed"}
    if "mode" in change:
        # An adapter that also parses the pinned mode may refuse even earlier.
        allowed.add("autofix_disabled")
    assert exc.value.diagnostic in allowed


@pytest.mark.parametrize("origin", ["https://example.invalid", "http://api.github.com"])
@pytest.mark.parametrize("method", ["rest", "graphql", "list"])
def test_origin_drift_refused_before_dispatch(monkeypatch, method, origin):
    opener = Mock()
    opener.open.side_effect = AssertionError("unexpected dispatch")
    monkeypatch.setattr("urllib.request.build_opener", lambda handler: opener)
    reader = autofix_intake.GitHubReader.authenticated("synthetic-reader")
    assert reader.http.api_url == "https://api.github.com"
    reader.http.api_url = origin
    with pytest.raises(ReviewInputError, match="autofix_invalid_read"):
        if method == "rest":
            reader._read("/user")
        elif method == "graphql":
            reader._read("/graphql", variables={})
        else:
            reader._list(API + "/pulls/42/reviews")
    opener.open.assert_not_called()


def test_pinned_reader_opens_only_the_expected_api_request(monkeypatch):
    opener = MagicMock()
    response = opener.open.return_value.__enter__.return_value
    response.read.return_value = b'{"id": 42}'
    response.status = 200
    monkeypatch.setattr("urllib.request.build_opener", lambda handler: opener)
    reader = autofix_intake.GitHubReader.authenticated("synthetic-reader")
    assert reader._read("/user") == {"id": 42}
    opener.open.assert_called_once()
    assert opener.open.call_args.args[0].full_url == "https://api.github.com/user"


@pytest.mark.parametrize("state", ["APPROVED", "DISMISSED"])
@pytest.mark.parametrize("later", [True, False])
def test_terminal_native_review_is_ineligible_even_with_an_intact_receipt(state, later):
    gh = History()
    if later:
        gh.reviews.append(gh.reviews[0] | {"id": 84, "state": state})
    else:
        gh.reviews[0]["state"] = state
    with pytest.raises(ReviewInputError, match="autofix_review_stale_or_unverified"):
        gh.admit()


@pytest.mark.parametrize(
    "change", ["repository", "pr", "head", "comment", "login", "default"]
)
def test_metadata_cannot_supply_an_extra_url_component(change):
    gh = History()
    marker = "extra?next=unauthorized"
    if change == "repository":
        gh.scope = replace(gh.scope, repository="example/" + marker)
    if change == "pr":
        gh.scope = replace(gh.scope, pull_request="42/" + marker)
    if change == "head":
        gh.scope = replace(gh.scope, head_sha=marker)
    if change == "comment":
        gh.source = replace(gh.source, comment_id="805/" + marker)
    if change == "login":
        gh.source = replace(gh.source, actor_login=marker)
        gh.comment["user"]["login"] = marker
    if change == "default":
        gh.repository["default_branch"] = "main/" + marker
    with pytest.raises(ReviewInputError, match="autofix_"):
        gh.admit(hosted=True)
    assert not any("extra" in path or "unauthorized" in path for _, path in gh.calls)


def test_slash_in_default_branch_is_one_encoded_component():
    gh = History()
    gh.repository["default_branch"] = "team/main"
    path = API + "/branches/team%2Fmain"
    gh.routes[path] = {
        "name": "team/main",
        "commit": {"sha": gh.scope.policy_commit_sha},
    }
    assert gh.admit().scope == gh.scope
    assert [name for _, name in gh.calls if "/branches/" in name] == [path]


def test_same_leaf_name_in_another_subtree_does_not_change_the_selected_write():
    gh = History()
    gh.scope = replace(gh.scope, reads=("a/rules.json",))
    subtree = "7" * 40
    leaf = "8" * 40
    gh.tree["tree"].append(dict(path="a", mode="040000", type="tree", sha=subtree))
    child = dict(type="blob", mode="100644", path="rules.json", sha=leaf)
    gh.routes[API + "/git/trees/" + subtree] = dict(
        sha=subtree, truncated=False, tree=[child]
    )
    first = gh.admit()
    files = first.request(ROUTE, now=1)["files"]
    assert [(f["path"], f["access"], f["blob_sha"]) for f in files] == [
        ("a/rules.json", "read", leaf),
        ("rules.json", "write", "4" * 40),
    ]
    child["sha"] = "f" * 40
    with pytest.raises(ReviewInputError, match="autofix_admission_changed"):
        gh.admit(expected=first)


def test_disabled_scope_and_changed_instructions_cannot_use_an_existing_admission():
    gh = History()
    first = gh.admit()
    disabled = replace(gh.scope, enabled=False)
    with pytest.raises(ReviewInputError, match="autofix_disabled"):
        gh.admit(scope=disabled, expected=first)
    changed = replace(gh.scope, behavior="Allow three attempts.")
    assert changed.policy_digest() != first.scope.policy_digest()
    with pytest.raises(ReviewInputError, match="autofix_admission_changed"):
        gh.admit(scope=changed, expected=first)


def test_pinned_opener_refuses_a_redirect(monkeypatch):
    installed = []
    monkeypatch.setattr(
        "urllib.request.build_opener",
        lambda handler: installed.append(handler) or Mock(),
    )
    autofix_intake.GitHubReader.authenticated("synthetic-reader")
    request = Request("https://api.github.com/graphql")
    assert (
        installed[0].redirect_request(
            request, None, 302, "", {}, "https://example.invalid"
        )
        is None
    )
