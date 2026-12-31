"""Final transport admission checks against the native journal and wire."""

import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from dataclasses import replace
from io import BytesIO
from threading import Event
from unittest.mock import Mock

import pytest

from review_sensei.errors import ReviewInputError
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers import ollama
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from review_sensei.request_packing import (
    RequestHeld,
    dispatch_primary,
    encode_primary,
    pack_primary,
    primary_intent_digest,
)
from review_sensei.transport_intent import DispatchGrantFence, DispatchJournal
from tests.core.test_sensei_core_3 import REFERENCE, PrivacyDouble
from tests.core.test_sensei_core_4 import (
    API,
    TEXT,
    _native_journal,
    _native_ollama,
    _prepare,
    _send,
    requires_posix_journal,
)

pytestmark = requires_posix_journal


def test_used_plan_leaves_fresh_grant_unclaimed(tmp_path, monkeypatch):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    _send(provider, request, plan)
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = journal.path.read_bytes(), witness.read_bytes()
    tracker = ResourceBudgetTracker(ResourceBudget())

    with pytest.raises(ReviewInputError, match="request_admission_mismatch"):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert (journal.path.read_bytes(), witness.read_bytes()) == before
    assert len(api.requests) == 1
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0

    fresh_plan = pack_primary(provider, request, require_wire=True)
    _send(provider, request, fresh_plan, adapted)
    assert journal.observe(adapted.grant)[0] == "response_received"
    assert len(api.requests) == 2


def test_adapted_claim_reserves_plan_against_concurrent_dispatch(tmp_path, monkeypatch):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    entered, release = Event(), Event()
    claim = journal._claim

    def pause_before_claim(*args, **kwargs):
        entered.set()
        assert release.wait(timeout=5)
        return claim(*args, **kwargs)

    monkeypatch.setattr(journal, "_claim", pause_before_claim)
    with ThreadPoolExecutor(max_workers=1) as executor:
        sending = executor.submit(_send, provider, request, plan, adapted)
        try:
            assert entered.wait(timeout=5)
            with pytest.raises(ReviewInputError, match="request_admission_mismatch"):
                _send(provider, request, plan)
            assert api.requests == []
        finally:
            release.set()
        sending.result(timeout=5)

    assert journal.observe(adapted.grant)[0] == "response_received"
    assert len(api.requests) == 1


@pytest.mark.parametrize(
    ("expires", "diagnostic"),
    [("grant", "transport_grant_changed"), ("deadline", "deadline_exceeded")],
)
def test_expiry_waiting_for_writer_keeps_unclaimed_journal(
    tmp_path, monkeypatch, expires, diagnostic
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    now = 0.0
    checked_grants = []

    def current(grant):
        checked_grants.append(grant)
        return True

    tracker = ResourceBudgetTracker(
        ResourceBudget(timeout_ms=1000), monotonic=lambda: now
    )
    request, plan, adapted = _prepare(provider, journal, current=current)
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    reached_lock = Event()
    connect = journal._connect

    def mark_lock(sql):
        if sql == "BEGIN EXCLUSIVE":
            reached_lock.set()

    @contextmanager
    def observe_writer(*, readonly=False):
        with connect(readonly=readonly) as db:
            if not readonly:
                db.set_trace_callback(mark_lock)
            yield db

    monkeypatch.setattr(journal, "_connect", observe_writer)
    with (
        ThreadPoolExecutor(max_workers=1) as executor,
        closing(sqlite3.connect(journal.path)) as blocker,
    ):
        blocker.execute("BEGIN IMMEDIATE")
        try:
            sending = executor.submit(
                dispatch_primary, provider, request, tracker, plan=plan, adapted=adapted
            )
            assert reached_lock.wait(timeout=5)
            if expires == "grant":
                adapted.fence.revoke()
            else:
                now = 1.0
        finally:
            blocker.rollback()
        with pytest.raises(ReviewInputError) as refused:
            sending.result(timeout=5)

    assert refused.value.diagnostic == diagnostic
    assert api.requests == []
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert witness.read_bytes() == before
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0
    assert checked_grants == [adapted.grant]
    if expires == "grant":
        with pytest.raises(ReviewInputError, match=diagnostic):
            _send(provider, request, plan, adapted)
        successor = replace(adapted.grant, request="a" * 64)
        adapted = replace(adapted, grant=successor, fence=DispatchGrantFence(successor))
    _send(provider, request, plan, adapted)
    assert journal.observe(adapted.grant)[0] == "response_received"
    assert len(api.requests) == 1


@pytest.mark.parametrize(
    ("expires", "diagnostic"),
    [("grant", "transport_grant_changed"), ("deadline", "deadline_exceeded")],
)
def test_expiry_during_encoder_validation_keeps_unclaimed_journal(
    tmp_path, monkeypatch, expires, diagnostic
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    now = 0.0
    checked_grants = []

    def current(grant):
        checked_grants.append(grant)
        return True

    request, plan, adapted = _prepare(provider, journal, current=current)
    tracker = ResourceBudgetTracker(
        ResourceBudget(timeout_ms=1000), monotonic=lambda: now
    )
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    validate = ollama.validate_bounded_text

    def validate_then_expire(value, maximum, **kwargs):
        nonlocal now
        observed = validate(value, maximum, **kwargs)
        if kwargs["label"] == "Ollama model":
            assert tracker.dispatch_lock.locked()
            if expires == "grant":
                adapted.fence.revoke()
            else:
                now = 1.0
        return observed

    with monkeypatch.context() as patch:
        patch.setattr(ollama, "validate_bounded_text", validate_then_expire)
        with pytest.raises(ReviewInputError) as refused:
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert refused.value.diagnostic == diagnostic
    assert api.requests == []
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert witness.read_bytes() == before
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0
    assert checked_grants == [adapted.grant]
    if expires == "grant":
        successor = replace(adapted.grant, request="a" * 64)
        adapted = replace(adapted, grant=successor, fence=DispatchGrantFence(successor))
    _send(provider, request, plan, adapted)
    assert journal.observe(adapted.grant)[0] == "response_received"
    assert len(api.requests) == 1


@pytest.mark.parametrize("reserve_only", [False, True])
@pytest.mark.parametrize("hook", ["encode_request", "_encode_request"])
def test_host_encoder_is_refused_before_call_or_claim(
    tmp_path, monkeypatch, reserve_only, hook
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    tracker = ResourceBudgetTracker(ResourceBudget())
    wire = plan.wire
    assert wire is not None
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    calls = []
    native = getattr(provider, hook)

    def host_encoder(message):
        calls.append(tracker.dispatch_lock.locked())
        return native(message)

    with monkeypatch.context() as patch:
        patch.setattr(provider, hook, host_encoder)
        with pytest.raises(ReviewInputError) as refused:
            if reserve_only:
                adapted.claim(
                    wire,
                    provider=provider,
                    native_request=request,
                    packet_digest=adapted.grant.packet_digest,
                    response_bytes=request.max_response_bytes,
                    stage=adapted.grant.stage,
                    remaining_seconds=lambda: 5.0,
                )
            else:
                dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert refused.value.diagnostic == "transport_route_denied"
    assert calls == api.requests == []
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert witness.read_bytes() == before
    _send(provider, request, plan, adapted)
    assert journal.observe(adapted.grant)[0] == "response_received"
    assert len(api.requests) == 1


@pytest.mark.parametrize("hook", ["encode_request", "_encode_request"])
def test_host_encoder_installed_after_preflight_does_not_run(
    tmp_path, monkeypatch, hook
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    tracker = ResourceBudgetTracker(ResourceBudget())
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    calls = []
    native = getattr(provider, hook)
    connect = journal._connect
    installed = False

    def host_encoder(message):
        calls.append(tracker.dispatch_lock.locked())
        return native(message)

    with monkeypatch.context() as patch:

        @contextmanager
        def install_on_writer(*, readonly=False):
            nonlocal installed
            with connect(readonly=readonly) as db:
                if not readonly and not installed:
                    assert tracker.dispatch_lock.locked()
                    patch.setattr(provider, hook, host_encoder)
                    installed = True
                yield db

        patch.setattr(journal, "_connect", install_on_writer)
        with pytest.raises(ReviewInputError) as refused:
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert refused.value.diagnostic == "transport_route_denied"
    assert installed
    assert calls == api.requests == []
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert witness.read_bytes() == before


@pytest.mark.parametrize("phase", ["dispatch", "reserve_only", "tracker", "writer"])
def test_adapted_openrouter_refuses_subclass_policy_before_callback(
    tmp_path, monkeypatch, phase
):
    tracker = ResourceBudgetTracker(ResourceBudget())
    policy_calls = []
    sends = []
    refuse_hook = False

    class HostPolicy(OpenRouterRoutingPolicy):
        def to_request_provider(self):
            policy_calls.append(tracker.dispatch_lock.locked())
            if refuse_hook:
                raise RuntimeError("fixture entered host routing policy")
            return super().to_request_provider()

    native_policy = OpenRouterRoutingPolicy("anthropic")
    host_policy = HostPolicy("anthropic")
    provider = OpenRouterProvider(
        model="anthropic/synthetic",
        api_key="fixture-key",
        routing_policy=host_policy,
        max_output_tokens=None,
    )
    journal = _native_journal(tmp_path)
    options = (("upstream", "anthropic"),)

    def opener(request, **kwargs):
        sends.append(request)
        return BytesIO(
            json.dumps(
                {
                    "provider": "Anthropic",
                    "choices": [
                        {"finish_reason": "stop", "message": {"content": TEXT}},
                    ],
                }
            ).encode()
        )

    monkeypatch.setattr(provider._safe_opener, "open", opener)
    request, plan, _ = _prepare(provider, journal, options=options)
    assert _send(provider, request, plan).text == TEXT
    assert policy_calls and len(sends) == 1

    provider.routing_policy = native_policy
    request, plan, adapted = _prepare(provider, journal, options=options)
    wire = plan.wire
    assert wire is not None
    policy_calls.clear()
    sends.clear()
    refuse_hook = True
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = journal.path.read_bytes(), witness.read_bytes()

    with monkeypatch.context() as patch:
        if phase in ("dispatch", "reserve_only"):
            patch.setattr(provider, "routing_policy", host_policy)
        elif phase == "tracker":
            admit_call = tracker.admit_call

            def install_on_tracker(*args, **kwargs):
                assert tracker.dispatch_lock.locked()
                patch.setattr(provider, "routing_policy", host_policy)
                return admit_call(*args, **kwargs)

            patch.setattr(tracker, "admit_call", install_on_tracker)
        else:
            connect = journal._connect

            @contextmanager
            def install_on_writer(*, readonly=False):
                with connect(readonly=readonly) as db:
                    if not readonly:
                        patch.setattr(provider, "routing_policy", host_policy)
                    yield db

            patch.setattr(journal, "_connect", install_on_writer)

        with pytest.raises(ReviewInputError, match="^transport_route_denied$"):
            if phase == "reserve_only":
                adapted.claim(
                    wire,
                    provider=provider,
                    native_request=request,
                    packet_digest=adapted.grant.packet_digest,
                    response_bytes=request.max_response_bytes,
                    stage=adapted.grant.stage,
                    remaining_seconds=lambda: 5.0,
                )
            else:
                dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert policy_calls == sends == []
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert (journal.path.read_bytes(), witness.read_bytes()) == before
    _send(provider, request, plan, adapted)
    assert journal.observe(adapted.grant)[0] == "response_received"
    assert len(sends) == 1


def test_grant_approval_returned_after_deadline_leaves_claim_unwritten(
    tmp_path, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    now = 0.0
    checked_grants = []
    tracker = ResourceBudgetTracker(
        ResourceBudget(timeout_ms=1000), monotonic=lambda: now
    )

    def current(grant):
        nonlocal now
        checked_grants.append(grant)
        now = 1.0
        return True

    request, plan, adapted = _prepare(provider, journal, current=current)
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    with pytest.raises(ReviewInputError, match="deadline_exceeded"):
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert checked_grants == [adapted.grant]
    assert api.requests == []
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert witness.read_bytes() == before
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0


def test_host_grant_check_can_observe_journal_without_holding_dispatch_lock(
    tmp_path, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget())
    states = []

    def current(grant):
        assert tracker.dispatch_lock.acquire(blocking=False)
        tracker.dispatch_lock.release()
        states.append(DispatchJournal(journal.path).observe(grant)[0])
        return True

    request, plan, adapted = _prepare(provider, journal, current=current)
    dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
    assert states == ["unclaimed", "pending", "pending"]
    assert len(api.requests) == 1
    assert journal.observe(adapted.grant)[0] == "response_received"


def test_revoked_privacy_destination_does_not_consume_dispatch_grant(
    tmp_path, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    tracker = ResourceBudgetTracker(ResourceBudget())
    allowed = True
    admitted_grant = None
    individual_checks = []
    joint_checks = []

    def destination_is_current(endpoint):
        assert endpoint == provider.endpoint
        assert tracker.dispatch_lock.acquire(blocking=False)
        tracker.dispatch_lock.release()
        if admitted_grant is not None:
            state, _ = DispatchJournal(journal.path).observe(admitted_grant)
            individual_checks.append(state)
        return allowed

    def combined_send_is_current(endpoint, grant):
        joint_checks.append((endpoint, grant))
        return True

    with PrivacyDouble().scope(
        provider.endpoint,
        grant=destination_is_current,
        combined_send_is_current=combined_send_is_current,
    ):
        request, plan, adapted = _prepare(provider, journal)
        admitted_grant = adapted.grant
        witness = journal.path.with_suffix(".sqlite.continuity")
        before = journal.path.read_bytes(), witness.read_bytes()

        allowed = False
        with pytest.raises(ReviewInputError) as refusal:
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
        assert refusal.value.diagnostic == "sanitization_unavailable"
        assert journal.observe(adapted.grant) == ("unclaimed", None)
        assert (journal.path.read_bytes(), witness.read_bytes()) == before
        assert tracker.provider_calls == tracker.charged_input_bytes == 0
        assert tracker.response_bytes_reserved == 0
        assert individual_checks == ["unclaimed"]
        assert joint_checks == api.requests == []

        allowed = True
        dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
        assert journal.observe(adapted.grant)[0] == "response_received"
        assert individual_checks == ["unclaimed", "unclaimed"]
        assert joint_checks == [(provider.endpoint, adapted.grant)]
        assert len(api.requests) == 1


@pytest.mark.parametrize("case", ["sufficient", "call_cap", "input_cap"])
def test_combined_privacy_refusal_records_no_send_with_individual_grants_current(
    tmp_path, monkeypatch, case
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path, max_output_bytes=1024)
    tracker = ResourceBudgetTracker(
        ResourceBudget(max_provider_calls=1) if case == "call_cap" else ResourceBudget()
    )
    destination_is_current = Mock(return_value=True)
    dispatch_is_current = Mock(return_value=True)

    def refuse_combined(endpoint, grant):
        assert journal.observe(grant) == ("pending", None)
        assert tracker.response_bytes_reserved == request.max_response_bytes
        assert api.requests == []
        return False

    combined = Mock(side_effect=refuse_combined)
    with (
        PrivacyDouble().scope(
            provider.endpoint,
            grant=destination_is_current,
            combined_send_is_current=combined,
        ),
        capture_provider_usage() as usage,
    ):
        request, plan, adapted = _prepare(
            provider, journal, current=dispatch_is_current
        )
        with pytest.raises(RequestHeld, match="sanitization_unavailable"):
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    destination_is_current.assert_called_with(provider.endpoint)
    dispatch_is_current.assert_called_with(adapted.grant)
    combined.assert_called_once_with(provider.endpoint, adapted.grant)
    assert api.requests == []
    (observation,) = usage.snapshot()
    assert observation.state == "not_dispatched"
    assert observation.dispatched_at_ms is None
    state, raw = DispatchJournal(journal.path).observe(adapted.grant)
    assert state == "not_sent"
    assert raw is not None
    receipt = json.loads(raw)
    assert receipt["state"] == "not_sent"
    assert receipt["grant_binding"] == adapted.grant.binding
    assert tracker.provider_calls == 1
    assert tracker.charged_input_bytes == plan.input_bytes
    assert tracker.response_bytes == tracker.response_bytes_reserved == 0

    reopened = DispatchJournal(journal.path)
    next_request, next_plan, next_adapted = _prepare(provider, reopened, attempt=2)
    if case == "sufficient":
        assert _send(provider, next_request, next_plan, next_adapted).text == TEXT
        assert reopened.observe(next_adapted.grant)[0] == "response_received"
        assert len(api.requests) == 1
    else:
        max_total_input_bytes = (
            plan.input_bytes + next_plan.input_bytes - 1
            if case == "input_cap"
            else None
        )
        expected_diagnostic = (
            "provider_call_limit" if case == "call_cap" else "prompt_budget"
        )
        with pytest.raises(RequestHeld) as refused:
            dispatch_primary(
                provider,
                next_request,
                tracker,
                max_total_input_bytes=max_total_input_bytes,
                plan=next_plan,
                adapted=next_adapted,
                transport_retry=True,
            )
        assert refused.value.diagnostic == expected_diagnostic
        assert reopened.observe(next_adapted.grant) == ("unclaimed", None)
        assert api.requests == []


def test_reserve_only_claim_uses_host_preflight_and_local_deadline(
    tmp_path, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    states = []

    def current(grant):
        states.append(DispatchJournal(journal.path).observe(grant)[0])
        return True

    request, plan, adapted = _prepare(provider, journal, current=current)

    def claim(seconds, native_request=request):
        adapted.claim(
            plan.wire,
            provider=provider,
            native_request=native_request,
            packet_digest=primary_intent_digest(provider, request, plan),
            response_bytes=request.max_response_bytes,
            stage=adapted.grant.stage,
            remaining_seconds=lambda: seconds,
        )

    for seconds in (0.0, float("inf"), float("nan")):
        with pytest.raises(ReviewInputError, match="deadline_exceeded"):
            claim(seconds)
    assert states == []
    with pytest.raises(ReviewInputError, match="transport_route_denied"):
        claim(5.0, replace(request, prompt="a different original"))
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    claim(5.0)
    assert states == ["unclaimed", "unclaimed"]
    assert journal.observe(adapted.grant)[0] == "pending"
    assert api.requests == []


def test_revocation_during_host_check_overrides_returned_approval(
    tmp_path, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)

    def approve_after_revocation(grant):
        assert grant is adapted.grant
        adapted.fence.revoke()
        return True

    request, plan, adapted = _prepare(
        provider, journal, current=approve_after_revocation
    )
    with pytest.raises(ReviewInputError, match="^transport_grant_changed$"):
        _send(provider, request, plan, adapted)

    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert api.requests == []


def test_dispatch_fence_is_bound_to_the_exact_grant(tmp_path, monkeypatch):
    provider = _native_ollama(monkeypatch, API())
    _, _, adapted = _prepare(provider, _native_journal(tmp_path))
    other_grant = replace(adapted.grant)
    assert other_grant == adapted.grant and other_grant is not adapted.grant
    with pytest.raises(ReviewInputError, match="^transport_grant_invalid$"):
        replace(adapted, fence=DispatchGrantFence(other_grant))


@pytest.mark.parametrize(
    ("expires", "diagnostic"),
    [("grant", "transport_grant_changed"), ("deadline", "deadline_exceeded")],
)
def test_expiry_during_witness_sync_rolls_back_and_holds_the_journal(
    tmp_path, monkeypatch, expires, diagnostic
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    now = 0.0
    tracker = ResourceBudgetTracker(
        ResourceBudget(timeout_ms=1000), monotonic=lambda: now
    )
    request, plan, adapted = _prepare(provider, journal)
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    with closing(sqlite3.connect(journal.path)) as db:
        (original_inventory,) = db.execute(
            "SELECT inventory_digest FROM journal_state"
        ).fetchone()

    sync = os.fsync
    synced = []

    def expire_during_sync(fd):
        nonlocal now
        sync(fd)
        if os.path.samestat(os.fstat(fd), witness.stat()):
            synced.append(witness.read_bytes())
            if expires == "grant":
                adapted.fence.revoke()
            else:
                now = 1.0

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", expire_during_sync)
        with pytest.raises(ReviewInputError) as refused:
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)

    assert refused.value.diagnostic == diagnostic
    assert api.requests == []
    (advanced,) = synced
    assert advanced != before
    assert witness.read_bytes() == advanced
    with closing(sqlite3.connect(journal.path)) as db:
        assert db.execute("SELECT 1 FROM attempts").fetchall() == []
        assert db.execute("SELECT inventory_digest FROM journal_state").fetchone() == (
            original_inventory,
        )
    assert tracker.provider_calls == tracker.response_bytes_reserved == 0

    reopened = DispatchJournal(journal.path)
    with pytest.raises(ReviewInputError, match="^transport_continuity_invalid$"):
        reopened.observe(adapted.grant)
    successor = replace(adapted.grant, request="a" * 64)
    retry = replace(
        adapted, grant=successor, fence=DispatchGrantFence(successor), journal=reopened
    )
    with pytest.raises(ReviewInputError, match="^transport_continuity_invalid$"):
        _send(provider, request, plan, retry)
    assert witness.read_bytes() == advanced
    assert api.requests == []


@pytest.mark.parametrize("projected", [False, True])
def test_same_size_changed_original_body_does_not_consume_grant(
    tmp_path, projected, monkeypatch
):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, _, adapted = _prepare(provider, journal)
    request = replace(request, prompt=f"Review first synthetic item {REFERENCE}")
    stale = replace(request, prompt=f"Review other synthetic item {REFERENCE}")
    original_wire = encode_primary(provider, request)
    stale_wire = encode_primary(provider, stale)
    assert original_wire is not None and stale_wire is not None
    assert original_wire.route_digest == stale_wire.route_digest
    assert len(original_wire.body) == len(stale_wire.body)
    assert original_wire.digest != stale_wire.digest
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()

    def collapse_label(packet):
        # Both synthetic labels deliberately project to the same public text.
        return json.loads(
            json.dumps(packet).replace("other synthetic item", "first synthetic item")
        )

    scope = (
        PrivacyDouble(mutate=collapse_label).scope(
            provider.endpoint,
            combined_send_is_current=lambda endpoint, grant: (
                endpoint == provider.endpoint and grant == adapted.grant
            ),
        )
        if projected
        else nullcontext()
    )
    with scope:
        plan = pack_primary(provider, request, require_wire=True)
        wire = plan.wire
        assert wire is not None
        assert (wire.digest != original_wire.digest) is projected
        alternate_plan = pack_primary(provider, stale, require_wire=True)
        alternate_wire = alternate_plan.wire
        assert alternate_wire is not None
        assert (alternate_wire.body == wire.body) is projected
        grant = replace(
            adapted.grant,
            packet_digest=primary_intent_digest(provider, request, plan),
        )
        adapted = replace(adapted, grant=grant, fence=DispatchGrantFence(grant))
        with pytest.raises(ReviewInputError, match="^request_admission_mismatch$"):
            _send(provider, stale, plan, adapted)
        tracker = ResourceBudgetTracker(ResourceBudget())
        with pytest.raises(ReviewInputError, match="^transport_grant_changed$"):
            dispatch_primary(
                provider, stale, tracker, plan=alternate_plan, adapted=adapted
            )
        assert tracker.provider_calls == tracker.charged_input_bytes == 0
        assert tracker.response_bytes_reserved == 0
        assert tracker.stage_usage == {}
        assert api.requests == []
        assert journal.observe(adapted.grant) == ("unclaimed", None)
        assert witness.read_bytes() == before
        _send(provider, request, plan, adapted)

    assert journal.observe(adapted.grant)[0] == "response_received"
    assert [sent.data for sent in api.requests] == [wire.body]


@pytest.mark.parametrize("route", ["ollama", "openai_compatible", "openrouter"])
def test_adapted_dispatch_rejects_custom_http_openers_before_claim_and_at_send(
    tmp_path, monkeypatch, route
):
    from review_sensei.providers.ollama import OllamaProvider
    from review_sensei.providers.openai_compatible import OpenAICompatibleProvider

    calls = []

    def custom_opener(request, **kwargs):
        calls.append(request)
        raise AssertionError("custom opener must not be called")

    def make_provider(*, custom: bool):
        if route == "ollama":
            return OllamaProvider(
                model="synthetic:1",
                **({"opener": custom_opener} if custom else {}),
            )
        if route == "openai_compatible":
            return OpenAICompatibleProvider(
                model="synthetic:1",
                api_key="fixture-key",
                max_output_tokens=None,
                **({"opener": custom_opener} if custom else {}),
            )
        return OpenRouterProvider(
            model="anthropic/synthetic",
            api_key="fixture-key",
            routing_policy=OpenRouterRoutingPolicy("anthropic"),
            max_output_tokens=None,
            **({"_test_opener": custom_opener} if custom else {}),
        )

    options = (("upstream", "anthropic"),) if route == "openrouter" else ()
    journal = _native_journal(tmp_path)
    custom_provider = make_provider(custom=True)
    request, plan, adapted = _prepare(custom_provider, journal, options=options)
    tracker = ResourceBudgetTracker(ResourceBudget())
    with pytest.raises(ReviewInputError, match="^transport_route_denied$"):
        dispatch_primary(custom_provider, request, tracker, plan=plan, adapted=adapted)
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert tracker.provider_calls == 0
    assert calls == []

    # Installing a custom opener during final authorization must also fail
    # before sending and settle the durable claim as not_sent.
    native_provider = make_provider(custom=False)
    monkeypatch.setattr(native_provider._safe_opener, "open", custom_opener)

    def swap_opener_during_auth(grant):
        if journal.observe(grant) == ("pending", None):
            if route == "openrouter":
                native_provider._test_opener = custom_opener
            else:
                native_provider._opener = custom_opener
        return True

    request, plan, adapted = _prepare(
        native_provider,
        journal,
        current=swap_opener_during_auth,
        options=options,
    )
    tracker = ResourceBudgetTracker(ResourceBudget())
    with pytest.raises(RequestHeld, match="transport_route_denied"):
        dispatch_primary(native_provider, request, tracker, plan=plan, adapted=adapted)
    assert journal.observe(adapted.grant)[0] == "not_sent"
    assert tracker.response_bytes_reserved == 0
    assert calls == []
