"""A host callback cannot debit a second primary attempt during native send."""

import pytest

from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.request_packing import RequestHeld, dispatch_primary
from tests.core.test_sensei_core_3 import PrivacyDouble
from tests.core.test_sensei_core_4 import (
    API,
    TEXT,
    _native_journal,
    _native_ollama,
    _prepare,
    requires_posix_journal,
)


@requires_posix_journal
def test_nested_send_leaves_independent_grant_and_budget_unused(tmp_path, monkeypatch):
    outer_root, inner_root = tmp_path / "outer", tmp_path / "inner"
    outer_root.mkdir(mode=0o700)
    inner_root.mkdir(mode=0o700)
    outer_journal, inner_journal = (
        _native_journal(outer_root),
        _native_journal(inner_root),
    )
    outer_api, inner_api = API(), API()
    outer_provider = _native_ollama(monkeypatch, outer_api)
    inner_provider = _native_ollama(monkeypatch, inner_api)
    outer_tracker = ResourceBudgetTracker(ResourceBudget())
    inner_tracker = ResourceBudgetTracker(ResourceBudget())
    nested_calls = []
    inner_grant_checks = []

    def check_inner_grant(grant):
        inner_grant_checks.append(grant)
        return True

    def combined_send(endpoint, grant):
        if grant is outer.grant:
            assert endpoint == outer_provider.endpoint
            nested_calls.append(grant)
            with pytest.raises(RequestHeld, match="request_admission_mismatch"):
                dispatch_primary(
                    inner_provider,
                    inner_request,
                    inner_tracker,
                    plan=inner_plan,
                    adapted=inner,
                )
        return True

    with PrivacyDouble().scope(
        outer_provider.endpoint, combined_send_is_current=combined_send
    ):
        outer_request, outer_plan, outer = _prepare(outer_provider, outer_journal)
        inner_request, inner_plan, inner = _prepare(
            inner_provider, inner_journal, current=check_inner_grant
        )
        assert outer.grant.journal != inner.grant.journal
        inner_witness = inner_journal.path.with_suffix(".sqlite.continuity")
        before = inner_journal.path.read_bytes(), inner_witness.read_bytes()

        response = dispatch_primary(
            outer_provider, outer_request, outer_tracker, plan=outer_plan, adapted=outer
        )

        assert response.text == TEXT
        assert nested_calls == [outer.grant]
        assert len(outer_api.requests) == outer_tracker.provider_calls == 1
        assert outer_journal.observe(outer.grant)[0] == "response_received"
        assert inner_api.requests == []
        assert inner_journal.observe(inner.grant) == ("unclaimed", None)
        assert (inner_journal.path.read_bytes(), inner_witness.read_bytes()) == before
        assert inner_grant_checks == []
        assert inner_tracker.provider_calls == inner_tracker.charged_input_bytes == 0
        assert inner_tracker.response_bytes_reserved == 0

        response = dispatch_primary(
            inner_provider, inner_request, inner_tracker, plan=inner_plan, adapted=inner
        )

        assert response.text == TEXT
        assert len(inner_api.requests) == inner_tracker.provider_calls == 1
        assert inner_journal.observe(inner.grant)[0] == "response_received"
