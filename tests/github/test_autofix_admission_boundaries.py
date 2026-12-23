"""Bound admission reads and retain independent evidence across revisions."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from urllib.request import Request

import pytest
from autofix_github import API, BOT, ROUTE, History
from review_sensei_github import autofix_evidence, autofix_intake
from review_sensei_github.http import MAX_PAGINATION_PAGES
from review_sensei_github.v6_recovery_ledger import format_v6_record_marker

from review_sensei.errors import ReviewInputError


def test_pending_write_still_matters_after_the_head_changes():
    prior = History(head="a" * 40)
    current = History()
    intent = replace(prior.records[1], record_id="old-intent")
    receipt = replace(prior.records[2], record_id="old-receipt", github_effect_id=81)
    current.comments.insert(0, dict(id=70, body=format_v6_record_marker(intent), **BOT))
    with pytest.raises(ReviewInputError, match="autofix_uncertain_review_effect"):
        current.admit()
    current.comments.insert(
        1, dict(id=71, body=format_v6_record_marker(receipt), **BOT)
    )
    assert current.admit().scope.head_sha == current.head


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
    assert sum(path.startswith(prefix) for _, path in gh.calls) <= MAX_PAGINATION_PAGES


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
