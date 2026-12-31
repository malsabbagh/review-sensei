"""Independent usage oracle and bounded ledger annotation tests."""

from dataclasses import replace
from decimal import Decimal
from types import SimpleNamespace

import pytest
from review_sensei_github.v6_credential_matrix import (
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_pagination import (
    NoProgressGuard,
    StabilityVerifiedPaginator,
    rest_scan_request_bound,
)
from review_sensei_github.v6_provider_pricing import RATE_SCHEMA, ProviderRateTable
from review_sensei_github.v6_provider_usage import (
    ROWS_PER_PART,
    UsageJournal,
    UsageSource,
    UsageSubject,
    source_digest,
    standalone_usage_marker,
    summarize_usage,
    usage_journal,
)
from review_sensei_github.v6_recovery_engine import V6RecoveryEngine
from review_sensei_github.v6_recovery_engine.engine_delivery import (
    USAGE_FLUSH_RELEASE_MARGIN_MS,
)
from review_sensei_github.v6_recovery_ledger import (
    MAX_MARKER_ENCODED_BYTES,
    BatchAttemptRecord,
    extract_v6_record_markers,
    format_v6_record_marker,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderTokenUsage
from review_sensei.provider_usage import (
    ProviderCharge,
    ProviderUsageObservation,
    normalize_usage,
)

HEAD = "a" * 40
OP = "v6:101:12:aaaaaaaaaaaa:pr_review_publish"


def test_rate_table_rejects_out_of_range_decimal_as_input_error(tmp_path):
    path = tmp_path / "rates.json"
    path.write_text(
        f'''{{"schema":"{RATE_SCHEMA}","version":"test","rates":[{{
            "provider":"observed","model":"m1","currency":"USD","effective_at_ms":0,
            "uncached_input_per_million":1e999999999999999999999,
            "cached_input_per_million":null,"output_per_million":2
        }}]}}''',
        encoding="utf-8",
    )
    with pytest.raises(ReviewInputError, match="provider rate"):
        ProviderRateTable.read(path)


def rates(*models):
    return ProviderRateTable.from_dict(
        {
            "schema": RATE_SCHEMA,
            "version": "2026-12-test",
            "rates": [
                {
                    "provider": "observed",
                    "model": model,
                    "currency": currency,
                    "effective_at_ms": at,
                    "uncached_input_per_million": ordinary,
                    "cached_input_per_million": cache,
                    "output_per_million": output,
                }
                for model, currency, at, ordinary, cache, output in models
            ],
        }
    )


def row(number, stage, **kwargs):
    return ProviderUsageObservation(
        number,
        stage,
        kwargs.pop("retry", "initial"),
        "response_received",
        "provider",
        "alias",
        100,
        "observed",
        kwargs.pop("model", "m1"),
        **kwargs,
    )


def read_detached(journal, marker):
    comments = journal.subject.append_comments(marker)
    assert comments is not None
    intent = standalone_usage_marker(comments[0])
    assert intent is not None
    previous = max(
        (position for ids in journal.standalone.values() for position in ids),
        default=1,
    )
    journal.read_body(intent, comment_id=previous + 1)
    journal.read_body(marker, comment_id=previous + 2)


def test_invalid_direct_charge_preserves_the_attempt_without_formatting_it():
    subject = UsageSubject(101, 12, HEAD)
    attempt = row(
        1,
        "primary",
        tokens=normalize_usage(prompt=3),
        charge=ProviderCharge(Decimal("2e100000"), "USD"),
    )
    (marker,) = subject.parts("1" * 64, (attempt,))
    parsed = subject.parse(marker)
    assert parsed is not None
    assert parsed.rows == (replace(attempt, charge=None),)


def test_direct_token_report_round_trips_with_adjacent_valid_usage():
    subject = UsageSubject(101, 12, HEAD)
    reported = row(
        1, "primary", tokens=ProviderTokenUsage(3, 2, reasoning_in_completion=True)
    )
    valid = row(2, "decision", tokens=normalize_usage(prompt=11, output=4))
    (marker,) = subject.parts("1" * 64, (reported, valid))
    parsed = subject.parse(marker)
    assert parsed is not None
    assert parsed.rows == (
        replace(reported, tokens=normalize_usage(prompt=3, output=2)),
        valid,
    )


def test_usage_quota_reserves_observed_non_comment_workflow_reads():
    comment_count = 12
    budget = rest_scan_request_bound(comment_count)
    caller_budget = 100

    def wf_request(*_args, **_kwargs):
        return (
            200,
            {"X-RateLimit-Limit": "100", "X-RateLimit-Remaining": str(budget)},
            {},
        )

    wire = SimpleNamespace(request=wf_request)
    client = DualCredentialGitHubClient(
        workflow_token_transport=wire, broker_app_transport=wire
    )
    engine = SimpleNamespace(
        client=client, usage_caller_allowance=lambda: caller_budget
    )
    auth = {
        "event": GitHubEventKind.PULL_REQUEST,
        "visibility": RepositoryVisibility.PUBLIC,
        "granted_scopes": ("pull-requests: read", "contents: read", "issues: read"),
    }
    client.execute(
        "pr_issue_comments",
        method="GET",
        path="/repos/o/r/issues/1/comments",
        **auth,
    )
    assert V6RecoveryEngine._usage_scan_can_fit(engine, comment_count)
    client.execute("pr_metadata", method="GET", path="/repos/o/r/pulls/1", **auth)
    assert client.workflow_quota.remaining == budget
    assert not V6RecoveryEngine._usage_scan_can_fit(engine, comment_count)
    budget += 1
    client.execute(
        "pr_issue_comments",
        method="GET",
        path="/repos/o/r/issues/1/comments",
        **auth,
    )
    assert V6RecoveryEngine._usage_scan_can_fit(engine, comment_count)
    budget = 100
    client.execute(
        "pr_issue_comments",
        method="GET",
        path="/repos/o/r/issues/1/comments",
        **auth,
    )
    caller_budget = rest_scan_request_bound(comment_count)
    assert not V6RecoveryEngine._usage_scan_can_fit(engine, comment_count)
    caller_budget += 1
    assert V6RecoveryEngine._usage_scan_can_fit(engine, comment_count)
    assert not V6RecoveryEngine._usage_scan_can_fit(engine, comment_count, appends=1)
    caller_budget += 4
    assert V6RecoveryEngine._usage_scan_can_fit(engine, comment_count, appends=1)
    assert not V6RecoveryEngine._usage_scan_can_fit(engine, comment_count, appends=2)


def test_mixed_source_attempt_oracle_prices_cache_and_inclusive_output():
    subject = UsageSubject(101, 12, HEAD)
    journal = UsageJournal(subject, OP, scanned=True)
    primary, decision, verify = "1" * 64, "2" * 64, "3" * 64
    previously_unknown = replace(
        row(1, "primary"),
        state="outcome_unknown",
        observed_provider=None,
        observed_model=None,
    )
    fixtures = {
        primary: (
            previously_unknown,
            row(
                2,
                "primary",
                retry="transport",
                tokens=normalize_usage(
                    prompt=40,
                    cached=15,
                    output=10,
                    total=50,
                    reasoning=6,
                    reasoning_in_completion=True,
                ),
                charge=ProviderCharge(Decimal("0.000123"), "USD"),
            ),
        ),
        decision: (
            row(
                1,
                "decision",
                model="choice",
                tokens=normalize_usage(prompt=21, cached=4, output=0),
            ),
        ),
        verify: (
            row(
                1,
                "verification",
                model="verify",
                tokens=normalize_usage(
                    prompt=11,
                    cached=3,
                    output=5,
                    reasoning=2,
                    reasoning_in_completion=False,
                ),
            ),
        ),
    }
    sources = {
        digest: UsageSource(OP, ("fixture", digest), len(calls), comment_id=1)
        for digest, calls in fixtures.items()
    }
    for digest, calls in fixtures.items():
        for marker in subject.parts(digest, calls):
            read_detached(journal, marker)
            journal.read_body(marker)
    table = rates(
        ("choice", "EUR", 1, "7", "1", "9"),
        ("choice", "EUR", 100, "4", "1", "9"),
        ("choice", "EUR", 101, "99", "99", "99"),
        ("verify", "USD", 0, "2", "1", "5"),
    )
    doc = summarize_usage(journal, sources, {OP: (4, False)}, rates=table)
    assert doc["dispatch_inventory_complete"]
    assert doc["dispatched_attempts"] == 4
    assert doc["unknown_response_attempts"] == 1
    assert doc["tokens"]["prompt_tokens"] == {
        "known_subtotal": 72,
        "complete_total": None,
        "measured_attempts": 3,
    }
    assert doc["tokens"]["uncached_prompt_tokens"]["known_subtotal"] == 50
    assert doc["tokens"]["total_tokens"]["known_subtotal"] == 50
    assert doc["tokens"]["inclusive_output_tokens"]["known_subtotal"] == 17
    assert doc["by_retry"]["transport"]["dispatched_attempts"] == 1
    assert doc["by_stage"]["primary"]["unknown_response_attempts"] == 1
    assert (
        doc["by_stage"]["decision"]["tokens"]["completion_tokens"]["complete_total"]
        == 0
    )
    assert (
        doc["by_stage"]["verification"]["tokens"]["inclusive_output_tokens"][
            "complete_total"
        ]
        == 7
    )
    assert doc["cost"]["unpriced_observed_attempts"] == 1
    assert doc["cost"]["actual_known_subtotals"] == {"USD": "0.000123"}
    assert doc["cost"]["estimated_known_subtotals"] == {
        "EUR": "0.000072",  # 17 * 4 + 4 * 1
        "USD": "0.000054",  # 8 * 2 + 3 * 1 + (5 + 2) * 5
    }
    assert doc["cost"]["actual_complete_totals"] is None
    assert doc["cost"]["estimated_complete_totals"] is None
    assert doc["applied_rates"][0]["effective_at_ms"] == 100


def test_full_and_partial_annotations_preserve_legacy_marker_at_size_boundary():
    subject = UsageSubject(101, 12, HEAD)
    journal = UsageJournal(subject, OP, scanned=True)
    record = BatchAttemptRecord(
        "a", OP, "b", 1, "b" * 64, "failed", ROWS_PER_PART + 1, "stop"
    )
    canonical = format_v6_record_marker(record)
    almost_full = (
        canonical + "\n" + "x" * (MAX_MARKER_ENCODED_BYTES - len(canonical) - 2)
    )
    rows = tuple(
        row(i, "primary", tokens=normalize_usage(prompt=2, output=1))
        for i in range(1, ROWS_PER_PART + 2)
    )
    body, parts = journal.decorate(almost_full, record, rows)
    assert len(body.encode()) <= MAX_MARKER_ENCODED_BYTES
    assert extract_v6_record_markers(body, strict=True) == (record,)
    assert len(parts) == 2
    assert all(len(p.encode()) <= MAX_MARKER_ENCODED_BYTES for p in parts)
    sources = {
        source_digest(record): UsageSource(
            OP, ("fixture", "a"), len(rows), comment_id=1
        )
    }
    expected = {OP: (len(rows), False)}
    assert (
        summarize_usage(journal, sources, expected)["tokens"]["prompt_tokens"][
            "known_subtotal"
        ]
        is None
    )
    read_detached(journal, parts[1])
    partial = summarize_usage(journal, sources, expected)
    assert not partial["dispatch_inventory_complete"]
    assert partial["tokens"]["prompt_tokens"]["known_subtotal"] == 2
    assert partial["tokens"]["prompt_tokens"]["complete_total"] is None
    read_detached(journal, parts[0])
    complete = summarize_usage(journal, sources, expected)
    assert complete["dispatch_inventory_complete"]
    assert complete["tokens"]["prompt_tokens"]["complete_total"] == 2 * len(rows)
    assert not complete["cost"]["all_attempts_priced"]
    foreign = UsageJournal(replace(subject, head="e" * 40), OP, scanned=True)
    for part in parts:
        foreign.read_body(part)
    assert not summarize_usage(foreign, sources, expected)[
        "dispatch_inventory_complete"
    ]


def test_conflicting_receipt_or_orphan_cannot_inflate_known_subtotals():
    subject = UsageSubject(101, 12, HEAD)
    journal = UsageJournal(subject, OP, scanned=True)
    digest = "1" * 64
    sources = {digest: UsageSource(OP, ("batch", 1), 1, comment_id=1)}
    for count in (1, 2):
        read_detached(
            journal,
            subject.parts(
                digest, (row(1, "primary", tokens=normalize_usage(prompt=count)),)
            )[0],
        )
    read_detached(journal, subject.parts("2" * 64, (row(1, "primary"),))[0])
    result = summarize_usage(journal, sources, {OP: (1, False)})
    assert not result["dispatch_inventory_complete"]
    assert result["orphan_usage"]
    assert result["tokens"]["prompt_tokens"]["known_subtotal"] is None


def test_unobservable_dispatch_is_preserved_without_inflating_physical_count():
    subject = UsageSubject(101, 12, HEAD)
    source = "1" * 64
    journal = UsageJournal(subject, OP, scanned=True)
    unobserved = replace(
        row(1, "decision"),
        state="dispatch_unobserved",
        dispatched_at_ms=None,
        observed_model=None,
        observed_provider=None,
    )
    response = replace(
        row(2, "decision", tokens=normalize_usage(prompt=7)), dispatched_at_ms=None
    )
    (marker,) = subject.parts(source, (unobserved, response))
    read_detached(journal, marker)
    result = summarize_usage(
        journal,
        {source: UsageSource(OP, ("packet", 1), 2, comment_id=1)},
        {OP: (2, False)},
    )
    assert not result["dispatch_inventory_complete"]
    assert result["unobserved_dispatch_attempts"] == 1
    assert result["unknown_response_attempts"] == 0
    assert result["dispatched_attempts"] == 1
    assert result["tokens"]["prompt_tokens"]["known_subtotal"] == 7


def test_usage_requires_exact_standalone_intent_or_inline_source():
    subject = UsageSubject(101, 12, HEAD)
    origin = BatchAttemptRecord("a", OP, "b", 1, "b" * 64, "failed", 1, "stop")
    digest = source_digest(origin)
    sources = {digest: UsageSource(OP, ("batch", 1), 1, comment_id=3)}
    (correct,) = subject.parts(
        digest, (row(1, "primary", tokens=normalize_usage(prompt=7)),)
    )
    (substitute,) = subject.parts(
        digest, (row(1, "primary", tokens=normalize_usage(prompt=99)),)
    )
    comments = subject.append_comments(correct)
    assert comments is not None
    visible_intent, visible_part = comments
    intent = standalone_usage_marker(visible_intent)
    assert intent is not None
    substituted_body = visible_part.replace(correct, substitute)
    inline = format_v6_record_marker(origin) + "\n" + correct
    usage_first_inline = correct + "\n\n" + format_v6_record_marker(origin)
    foreign = (
        format_v6_record_marker(replace(origin, record_id="other")) + "\n" + correct
    )
    for bodies, expected, complete in (
        (((5, correct),), None, False),
        (((4, intent), (5, substitute)), None, False),
        (((4, foreign),), None, False),
        (((4, correct), (5, intent)), None, False),
        (((2, intent), (5, correct)), None, False),
        (((4, intent), (5, correct)), 7, True),
        (((4, intent), (5, visible_part)), 7, True),
        (((4, visible_intent), (5, correct)), 7, True),
        (((4, visible_intent), (5, visible_part)), 7, True),
        (((4, visible_intent), (5, visible_part + "\r\n")), None, False),
        (((4, visible_intent), (5, substituted_body)), None, False),
        (((4, visible_part), (5, visible_intent)), None, False),
        (((4, visible_intent), (5, correct + "\nUnframed text")), None, False),
        (((5, correct), (4, intent)), 7, True),
        (((3, inline),), 7, True),
        (((3, usage_first_inline),), 7, True),
        (((3, inline), (4, intent)), 7, False),
        (((4, intent), (5, correct), (6, intent)), 7, False),
    ):
        journal = UsageJournal(subject, OP, scanned=True)
        for comment_id, body in bodies:
            journal.read_body(body, comment_id=comment_id)
        result = summarize_usage(journal, sources, {OP: (1, False)})
        assert result["dispatch_inventory_complete"] is complete
        assert result["tokens"]["prompt_tokens"]["known_subtotal"] == expected


def test_usage_comment_reports_only_measured_tokens_in_its_part(monkeypatch):
    monkeypatch.setattr("review_sensei_github.v6_provider_usage.ROWS_PER_PART", 2)
    subject = UsageSubject(101, 12, HEAD)
    first_marker, second_marker = subject.parts(
        "1" * 64,
        (
            row(1, "primary", tokens=normalize_usage(prompt=1200, output=0)),
            row(2, "decision"),
            row(3, "verification", tokens=normalize_usage(output=8)),
        ),
    )
    first = subject.append_comments(first_marker)
    second = subject.append_comments(second_marker)
    assert first is not None and second is not None
    _, _, first_summary = first[1].partition(" --> ")
    _, _, second_summary = second[1].partition(" --> ")
    assert "(part 1 of 2)" in first_summary
    assert "1,200 reported prompt tokens (1 of 2 records)" in first_summary
    assert "0 reported completion tokens (1 of 2 records)" in first_summary
    assert "(part 2 of 2)" in second_summary
    assert "Prompt token counts are unavailable." in second_summary
    assert "8 reported completion tokens." in second_summary


def test_unreported_reasoning_basis_leaves_inclusive_output_and_estimate_unknown():
    subject = UsageSubject(101, 12, HEAD)
    digest = "1" * 64
    journal = UsageJournal(subject, OP, scanned=True)
    tokens = normalize_usage(prompt=10, cached=0, output=5, reasoning=4)
    (marker,) = subject.parts(digest, (row(1, "primary", tokens=tokens),))
    read_detached(journal, marker)
    result = summarize_usage(
        journal,
        {digest: UsageSource(OP, ("batch", 1), 1, comment_id=1)},
        {OP: (1, False)},
        rates=rates(("m1", "USD", 0, "1", "1", "1")),
    )
    assert result["dispatch_inventory_complete"]
    assert result["tokens"]["completion_tokens"]["complete_total"] == 5
    assert result["tokens"]["reasoning_tokens"]["complete_total"] == 4
    assert result["tokens"]["inclusive_output_tokens"]["complete_total"] is None
    assert result["cost"]["estimated_known_subtotals"] == {}
    assert not result["cost"]["all_attempts_priced"]


def test_usage_caller_budget_reserves_app_and_coordinator_requests():
    comment_count = 12
    scan_bound = rest_scan_request_bound(comment_count)
    wf_budget = scan_bound
    caller_budget = scan_bound

    def ok_request(*_args, **_kwargs):
        return (
            200,
            {"X-RateLimit-Limit": "100", "X-RateLimit-Remaining": str(wf_budget)},
            {},
        )

    wire = SimpleNamespace(request=ok_request)
    client = DualCredentialGitHubClient(
        workflow_token_transport=wire, broker_app_transport=wire
    )
    coordinator_requests = 4
    engine = SimpleNamespace(
        client=client,
        usage_caller_allowance=lambda: caller_budget,
        usage_coordinator_requests=lambda: coordinator_requests,
    )
    auth = {
        "event": GitHubEventKind.PULL_REQUEST,
        "visibility": RepositoryVisibility.PUBLIC,
        "granted_scopes": ("pull-requests: read", "contents: read", "issues: read"),
    }
    client.execute(
        "pr_issue_comments",
        method="GET",
        path="/repos/o/r/issues/1/comments",
        **auth,
    )
    assert client.workflow_core_non_comment_reads == 0
    assert client.non_comment_requests == 0
    # Workflow quota allows scan_bound, but caller allowance must cover coordinator requests.
    assert not V6RecoveryEngine._usage_scan_can_fit(engine, comment_count)
    caller_budget = scan_bound + coordinator_requests
    assert V6RecoveryEngine._usage_scan_can_fit(engine, comment_count)
    # An App-broker non-comment request draws from the caller budget without moving workflow reads.
    client.execute(
        "write_intent_comment",
        method="POST",
        path="/repos/o/r/issues/1/comments",
        body={"body": "x"},
        **auth,
    )
    assert client.workflow_core_non_comment_reads == 0
    assert client.non_comment_requests == 1
    assert not V6RecoveryEngine._usage_scan_can_fit(engine, comment_count)
    caller_budget += 1
    assert V6RecoveryEngine._usage_scan_can_fit(engine, comment_count)


def test_canonical_ledger_write_survives_annotation_failure():
    subject = UsageSubject(101, 12, HEAD)
    record = BatchAttemptRecord("a", OP, "b", 1, "b" * 64, "failed", 1, "stop")

    def failing_inline_allowed() -> bool:
        raise RuntimeError("allowance callback failed")

    journal = UsageJournal(
        subject, OP, scanned=True, inline_allowed=failing_inline_allowed
    )
    posted_bodies: list[str] = []

    def execute(_endpoint, **kwargs):
        posted_bodies.append(kwargs["body"]["body"])
        return SimpleNamespace(
            status=201,
            body={
                "id": 77,
                "body": kwargs["body"]["body"],
                "performed_via_github_app": {"id": 42},
                "user": {"id": 7, "login": "bot[bot]", "type": "Bot"},
            },
        )

    engine = SimpleNamespace(
        client=SimpleNamespace(execute=execute),
        mutation_bound=SimpleNamespace(consume=lambda *_args, **_kwargs: None),
        _execute_with_throttle=lambda **kwargs: kwargs["call_fn"](1000.0),
        _make_write_pre_attempt_hook=lambda **_kwargs: lambda: None,
    )
    request = SimpleNamespace(
        owner="o",
        repo="r",
        pull_request=12,
        event=GitHubEventKind.PULL_REQUEST,
        visibility=RepositoryVisibility.PUBLIC,
        granted_scopes=("pull-requests: read", "contents: read", "issues: read"),
        effect_kind="pr_review_publish",
        expected_app_id=42,
        expected_bot_login="bot[bot]",
        expected_bot_user_id=7,
    )
    token = usage_journal.set(journal)
    try:
        cid = V6RecoveryEngine._post_ledger_marker_with_rescan(
            engine,
            request=request,
            guard=SimpleNamespace(),
            prior_hint=None,
            record=record,
            effect_kind_label="batch_attempt",
            find_existing_cid=lambda _collected: None,
            usage_rows=(row(1, "primary", tokens=normalize_usage(prompt=7)),),
        )
    finally:
        usage_journal.reset(token)

    assert cid == 77
    assert len(posted_bodies) == 1
    assert posted_bodies[0] == format_v6_record_marker(record) or posted_bodies[
        0
    ].startswith(format_v6_record_marker(record))
    result = summarize_usage(
        journal,
        {source_digest(record): UsageSource(OP, ("batch", 1), 1, comment_id=77)},
        {OP: (1, False)},
    )
    assert not result["dispatch_inventory_complete"]


def test_flush_usage_overflow_stops_at_release_deadline_margin():
    subject = UsageSubject(101, 12, HEAD)
    digest = "1" * 64
    (line,) = subject.parts(
        digest, (row(1, "primary", tokens=normalize_usage(prompt=3)),)
    )
    journal = UsageJournal(subject, OP, overflow=[line], scanned=True)

    calls: list[str] = []
    current_time = [1000.0]

    def execute(*_args, **_kwargs):
        calls.append("post")
        current_time[0] = 2000.0
        raise TimeoutError("lost response")

    def scan_rest(**_kwargs):
        calls.append("scan")
        return SimpleNamespace(records=())

    engine = SimpleNamespace(
        now_fn=lambda: current_time[0],
        client=SimpleNamespace(execute=execute),
        paginator=SimpleNamespace(scan_rest=scan_rest),
        mutation_bound=SimpleNamespace(
            writes_attempted=0, consume=lambda *_args, **_kwargs: None
        ),
        _make_write_pre_attempt_hook=lambda **_kwargs: lambda: None,
        _usage_scan_can_fit=lambda *_args, **_kwargs: True,
    )
    request = SimpleNamespace(
        owner="o",
        repo="r",
        pull_request=12,
        event=GitHubEventKind.PULL_REQUEST,
        visibility=RepositoryVisibility.PUBLIC,
        granted_scopes=("pull-requests: read", "contents: read", "issues: read"),
        expected_app_id=42,
        expected_bot_login="bot[bot]",
        expected_bot_user_id=7,
        clock_margin_ms=5_000,
        # Already inside clock_margin_ms + USAGE_FLUSH_RELEASE_MARGIN_MS.
        token_expires_at_ms=int(current_time[0] * 1000) + USAGE_FLUSH_RELEASE_MARGIN_MS,
    )
    V6RecoveryEngine._flush_usage_overflow(
        engine, request, SimpleNamespace(), journal, retained=0, scanned_comments=1
    )
    assert calls == []

    # Now allow the initial POST, then cross the release margin before readback.
    request.token_expires_at_ms = int(current_time[0] * 1000) + 120_000
    V6RecoveryEngine._flush_usage_overflow(
        engine, request, SimpleNamespace(), journal, retained=0, scanned_comments=1
    )
    assert calls == ["post"]


def test_flush_usage_overflow_honors_remaining_job_seconds_and_readback_pages():
    subject = UsageSubject(101, 12, HEAD)
    digest = "1" * 64
    (line,) = subject.parts(
        digest, (row(1, "primary", tokens=normalize_usage(prompt=3)),)
    )
    journal = UsageJournal(subject, OP, overflow=[line], scanned=True)
    calls: list[str] = []
    current_time = [1000.0]

    def execute_post_only(*_args, **_kwargs):
        calls.append("post")
        raise AssertionError("POST must not run inside job release margin")

    engine = SimpleNamespace(
        now_fn=lambda: current_time[0],
        remaining_job_seconds=10.0,
        client=SimpleNamespace(execute=execute_post_only),
        paginator=SimpleNamespace(scan_rest=lambda **_kwargs: None),
        mutation_bound=SimpleNamespace(
            writes_attempted=0, consume=lambda *_args, **_kwargs: None
        ),
        _make_write_pre_attempt_hook=lambda **_kwargs: lambda: None,
        _usage_scan_can_fit=lambda *_args, **_kwargs: True,
    )
    request = SimpleNamespace(
        owner="o",
        repo="r",
        pull_request=12,
        event=GitHubEventKind.PULL_REQUEST,
        visibility=RepositoryVisibility.PUBLIC,
        granted_scopes=("pull-requests: read", "contents: read", "issues: read"),
        expected_app_id=42,
        expected_bot_login="bot[bot]",
        expected_bot_user_id=7,
        clock_margin_ms=5_000,
        token_expires_at_ms=int((current_time[0] + 3600.0) * 1000),
    )
    V6RecoveryEngine._flush_usage_overflow(
        engine, request, SimpleNamespace(), journal, retained=0, scanned_comments=1
    )
    assert calls == []

    # Crossing the cutoff after page 1 must stop a multi-page readback before page 2.
    def transport_request(method, _path, **_kwargs):
        if method == "POST":
            calls.append("post")
            raise TimeoutError("lost response")
        calls.append("page")
        page = sum(1 for item in calls if item == "page")
        if page == 1:
            current_time[0] += 60.0
            return (
                200,
                {
                    "X-RateLimit-Limit": "100",
                    "X-RateLimit-Remaining": "100",
                    "Link": '<https://api.github.com/repos/o/r/issues/12/comments?per_page=100&page=2>; rel="next"',
                },
                [{"id": 1, "body": "other"}],
            )
        raise AssertionError("page 2 must not start past flush deadline")

    wire = SimpleNamespace(request=transport_request)
    client = DualCredentialGitHubClient(
        workflow_token_transport=wire, broker_app_transport=wire
    )
    engine.remaining_job_seconds = 120.0
    engine.client = client
    engine.paginator = StabilityVerifiedPaginator(client)
    V6RecoveryEngine._flush_usage_overflow(
        engine,
        request,
        NoProgressGuard(operation_id=OP),
        journal,
        retained=0,
        scanned_comments=1,
    )
    assert calls == ["post", "page"]


def test_usage_inline_admission_reserves_remaining_writes():
    comment_count = 12
    scan_bound = rest_scan_request_bound(comment_count)
    caller_budget = scan_bound + 4

    def ok_request(*_args, **_kwargs):
        return (
            200,
            {"X-RateLimit-Limit": "100", "X-RateLimit-Remaining": "100"},
            {},
        )

    wire = SimpleNamespace(request=ok_request)
    client = DualCredentialGitHubClient(
        workflow_token_transport=wire, broker_app_transport=wire
    )
    engine = SimpleNamespace(
        client=client,
        usage_caller_allowance=lambda: caller_budget,
        usage_coordinator_requests=lambda: 4,
    )
    assert V6RecoveryEngine._usage_scan_can_fit(
        engine, comment_count, remaining_writes=0
    )
    assert not V6RecoveryEngine._usage_scan_can_fit(
        engine, comment_count, remaining_writes=2
    )
    caller_budget += 8
    assert V6RecoveryEngine._usage_scan_can_fit(
        engine, comment_count, remaining_writes=2
    )
