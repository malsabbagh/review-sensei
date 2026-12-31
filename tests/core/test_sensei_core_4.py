"""Exact-route and durable primary dispatch tests with offline transports."""

import io
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.error import URLError

import pytest

from review_sensei import transport_intent
from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
from review_sensei.models import ProviderRequest, ProviderTokenUsage
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import (
    DispatchUsage,
    ProviderCharge,
    ProviderUsageObservation,
    capture_provider_usage,
    normalize_usage,
    reconcile_dispatch_usage,
    usage_receipt,
)
from review_sensei.providers import native_cli, ollama
from review_sensei.providers.native_cli import NativeCLIProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from review_sensei.request_packing import (
    dispatch_primary,
    pack_primary,
    primary_intent_digest,
)
from review_sensei.transport_intent import (
    AdaptedDispatch,
    DispatchGrant,
    DispatchGrantFence,
    DispatchJournal,
)
from tests.core.test_native_cli_provider import _binding

TASK = "1" * 64
REQUEST = "2" * 64
PROMPT = "Review this synthetic line containing test@example.invalid"
TEXT = '{"summary": "Synthetic review", "comments": []}'


requires_posix_journal = pytest.mark.skipif(
    os.name != "posix",
    reason="native dispatch journals require POSIX ownership and modes",
)


class API:
    def __init__(self):
        self.requests = []
        self.lose = False

    def __call__(self, request, *, timeout, context=None):
        self.requests.append(request)
        if self.lose:
            raise URLError("synthetic lost response")
        return io.BytesIO(
            json.dumps(dict(response=TEXT, prompt_eval_count=11, eval_count=7)).encode()
        )


class CompatibilityDouble:
    def __init__(self, compatible=True):
        self.compatible = compatible

    def is_compatible(self, request):
        assert set(request.required) <= {"complete-text"}
        return self.compatible


def _native_ollama(monkeypatch, opener, **options):
    provider = OllamaProvider(model="synthetic:1", **options)
    monkeypatch.setattr(provider._safe_opener, "open", opener)
    return provider


def _native_journal(tmp_path, *, calls=3, max_output_bytes=32_768):
    private = tmp_path / "native"
    private.mkdir(mode=0o700)
    return DispatchJournal.create(
        private / "dispatch.sqlite",
        task=TASK,
        max_calls=calls,
        max_input_bytes=32_768,
        max_output_bytes=max_output_bytes,
    )


def _prepare(provider, journal, *, attempt=1, current=lambda _: True, options=()):
    request = ProviderRequest(PROMPT, max_response_bytes=1024)
    route = TransportRequest(
        provider.name,
        provider.model,
        "native-cli" if isinstance(provider, NativeCLIProvider) else "api",
        "local-fixture",
        "operator",
        options=(
            (("reasoning_effort", provider.reasoning_effort),)
            if isinstance(provider, NativeCLIProvider)
            and provider.reasoning_effort is not None
            else options
        ),
        required=("complete-text",),
    )
    policy = NativeTransportPolicy(
        route, provider.endpoint, frozenset({"complete-text"})
    )
    plan = pack_primary(provider, request, require_wire=True)
    grant = DispatchGrant(
        journal.identity,
        TASK,
        "primary",
        REQUEST,
        attempt,
        policy.resolve(route, adapter=CompatibilityDouble()),
        primary_intent_digest(provider, request, plan),
        request.max_response_bytes,
    )
    return (
        request,
        plan,
        AdaptedDispatch(
            policy, route, grant, journal, current, fence=DispatchGrantFence(grant)
        ),
    )


def _send(provider, request, plan, adapted=None, *, budget=None):
    return dispatch_primary(
        provider,
        request,
        ResourceBudgetTracker(budget or ResourceBudget()),
        plan=plan,
        adapted=adapted,
        transport_retry=bool(adapted and adapted.grant.attempt > 1),
    )


@requires_posix_journal
@pytest.mark.parametrize("name", ["ollama", "openai-compatible", "openrouter"])
def test_adapted_dispatch_refuses_opaque_openers(tmp_path, monkeypatch, name):
    options = ()
    if name == "ollama":
        factory = OllamaProvider
        config = {"model": "synthetic:1"}
        opener_option = "opener"
        response = {"response": TEXT}
    else:
        config = {
            "model": "anthropic/synthetic",
            "api_key": "fixture-key",
            "max_output_tokens": None,
        }
        response = {
            "choices": [{"finish_reason": "stop", "message": {"content": TEXT}}]
        }
        if name == "openrouter":
            factory = OpenRouterProvider
            config["routing_policy"] = OpenRouterRoutingPolicy("anthropic")
            opener_option = "_test_opener"
            options = (("upstream", "anthropic"),)
            response["provider"] = "Anthropic"
        else:
            factory = OpenAICompatibleProvider
            opener_option = "opener"

    sends = []

    def opener(request, *, timeout, context=None):
        sends.append(request)
        return io.BytesIO(json.dumps(response).encode())

    provider = factory(**config, **{opener_option: opener})
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal, options=options)
    assert _send(provider, request, plan).text == TEXT
    assert len(sends) == 1

    request, plan, adapted = _prepare(provider, journal, options=options)
    witness = journal.path.with_suffix(".sqlite.continuity")
    before = witness.read_bytes()
    with pytest.raises(ReviewInputError, match="^transport_route_denied$"):
        _send(provider, request, plan, adapted)
    assert len(sends) == 1
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert witness.read_bytes() == before

    native = factory(**config)
    monkeypatch.setattr(native._safe_opener, "open", opener)
    assert _send(native, request, plan, adapted).text == TEXT
    assert sends[0].data == sends[1].data
    assert journal.observe(adapted.grant)[0] == "response_received"


@requires_posix_journal
def test_api_equivalence_one_use_and_usage(tmp_path, monkeypatch):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    with capture_provider_usage() as standalone_usage:
        standalone = _send(provider, request, plan)
    original = standalone_usage.snapshot()[0]
    request, plan, adapted = _prepare(provider, journal)
    with capture_provider_usage() as adapted_usage:
        actual = _send(provider, request, plan, adapted)
    assert actual.text == standalone.text == TEXT
    assert api.requests[0].data == api.requests[1].data
    assert b"test@example.invalid" not in api.requests[0].data
    obs = adapted_usage.snapshot()[0]
    assert obs.tokens == original.tokens
    receipt = usage_receipt(
        obs,
        task=TASK,
        request=REQUEST,
        attempt=1,
        stage="primary",
        provider="ollama",
        grant_binding=adapted.grant.binding,
    )
    assert journal.observe(adapted.grant) == ("response_received", receipt.to_json())
    assert receipt.charge is None
    assert reconcile_dispatch_usage([receipt, receipt]) == (receipt,)
    request, plan, duplicate = _prepare(provider, journal)
    with pytest.raises(ReviewInputError, match="consumed"):
        _send(provider, request, plan, duplicate)
    assert len(api.requests) == 2

    request, plan, retry = _prepare(provider, journal, attempt=2)
    with capture_provider_usage() as retry_usage:
        _send(provider, request, plan, retry)
    second = usage_receipt(
        retry_usage.snapshot()[0],
        task=TASK,
        request=REQUEST,
        attempt=2,
        stage="primary",
        provider="ollama",
        grant_binding=retry.grant.binding,
    )
    charge = ProviderCharge.from_report("0.0123", "USD")
    paid_retry = replace(second, charge=charge)
    unique = reconcile_dispatch_usage([paid_retry, receipt, paid_retry, receipt])
    assert sum(row.charge.amount for row in unique if row.charge) == charge.amount
    assert len(api.requests) == 3


@requires_posix_journal
@pytest.mark.parametrize("second_prompt_tokens", [11, 17])
def test_usage_replay_distinguishes_attempts_from_separate_journals(
    tmp_path, monkeypatch, second_prompt_tokens
):
    requests = []
    usage_counts = iter((11, second_prompt_tokens))

    def opener(request, *, timeout):
        requests.append(request)
        response = dict(
            response=TEXT, prompt_eval_count=next(usage_counts), eval_count=7
        )
        return io.BytesIO(json.dumps(response).encode())

    provider = _native_ollama(monkeypatch, opener)
    receipts = []
    claims = []
    for index in range(2):
        root = tmp_path / str(index)
        root.mkdir()
        journal = _native_journal(root)
        request, plan, adapted = _prepare(provider, journal)
        assert _send(provider, request, plan, adapted).text == TEXT
        journal = DispatchJournal(journal.path)
        status, raw = journal.observe(adapted.grant)
        assert status == "response_received" and raw is not None
        fields = json.loads(raw)
        assert fields.pop("schema") == "review-sensei.dispatch-usage/2"
        assert fields["grant_binding"] == adapted.grant.binding
        assert adapted.grant.journal not in raw
        fields["tokens"] = ProviderTokenUsage(**fields["tokens"])
        receipt = DispatchUsage(**fields)
        assert receipt.to_json() == raw
        before = journal.path.read_bytes()
        journal.reconcile(
            adapted.grant,
            receipt,
            output_bytes=len(TEXT.encode()),
            verify_native_receipt=lambda *_: True,
        )
        assert journal.path.read_bytes() == before
        receipts.append(receipt)
        claims.append((journal, adapted.grant))

    first, second = receipts
    assert requests[0].data == requests[1].data
    assert replace(claims[0][1], journal=claims[1][1].journal) == claims[1][1]
    unique = reconcile_dispatch_usage([first, second, first, second])
    assert len(unique) == 2 and set(unique) == {first, second}
    assert reconcile_dispatch_usage([first, first]) == (first,)
    with pytest.raises(ReviewInputError, match="transport_receipt_conflict"):
        reconcile_dispatch_usage([first, replace(first, provider="different")])
    journal, grant = claims[1]
    with pytest.raises(ReviewInputError, match="transport_receipt_invalid"):
        journal.reconcile(
            grant,
            first,
            output_bytes=len(TEXT.encode()),
            verify_native_receipt=lambda *_: True,
        )
    assert journal.observe(grant) == ("response_received", second.to_json())


@requires_posix_journal
@pytest.mark.parametrize("lost_response", [False, True])
def test_in_place_journal_rollback_cannot_reuse_grant(
    tmp_path, monkeypatch, lost_response
):
    api = API()
    api.lose = lost_response
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    before_claim = journal.path.read_bytes()
    original = journal.path.stat()

    if lost_response:
        with pytest.raises(ProviderError):
            _send(provider, request, plan, adapted)
    else:
        _send(provider, request, plan, adapted)
    request, plan, retry = _prepare(provider, journal)
    assert retry.grant == adapted.grant
    witness = journal.path.with_name("dispatch.sqlite.continuity")
    retained_witness = witness.read_bytes(), witness.stat().st_mtime_ns
    assert journal.observe(adapted.grant)[0] == (
        "pending" if lost_response else "response_received"
    )

    journal.path.write_bytes(before_claim)
    assert os.path.samestat(original, journal.path.stat())
    reopened = DispatchJournal(journal.path)
    with pytest.raises(ReviewInputError, match="transport_continuity_invalid"):
        reopened.observe(adapted.grant)
    with pytest.raises(ReviewInputError, match="transport_continuity_invalid"):
        _send(provider, request, plan, replace(retry, journal=reopened))
    assert len(api.requests) == 1
    assert journal.path.read_bytes() == before_claim
    assert (witness.read_bytes(), witness.stat().st_mtime_ns) == retained_witness


@requires_posix_journal
@pytest.mark.parametrize("missing", [True, False])
def test_reopen_refuses_missing_or_foreign_continuity(tmp_path, monkeypatch, missing):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    witness = journal.path.with_name("dispatch.sqlite.continuity")
    if missing:
        witness.unlink()
    else:
        other_root = tmp_path / "other"
        other_root.mkdir()
        other = _native_journal(other_root)
        foreign = other.path.with_name(witness.name).read_bytes()
        witness.write_bytes(foreign)

    reopened = DispatchJournal(journal.path)
    with pytest.raises(ReviewInputError, match="transport_continuity_invalid"):
        reopened.observe(adapted.grant)
    with pytest.raises(ReviewInputError, match="transport_continuity_invalid"):
        _send(provider, request, plan, replace(adapted, journal=reopened))
    assert not api.requests
    if missing:
        assert not witness.exists()
    else:
        assert witness.read_bytes() == foreign


@requires_posix_journal
def test_uncertain_continuity_update_holds_before_send(tmp_path, monkeypatch):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    sync = os.fsync

    def fail_after_sync(fd):
        sync(fd)
        raise OSError("synthetic failure after syncing the witness")

    with monkeypatch.context() as patched:
        patched.setattr(transport_intent.os, "fsync", fail_after_sync)
        with pytest.raises(ReviewInputError, match="transport_continuity_invalid"):
            _send(provider, request, plan, adapted)
    assert not api.requests
    reopened = DispatchJournal(journal.path)
    with pytest.raises(ReviewInputError, match="transport_continuity_invalid"):
        reopened.observe(adapted.grant)
    with pytest.raises(ReviewInputError, match="transport_continuity_invalid"):
        reopened.claim(adapted.grant, input_bytes=1)


def test_native_journal_refuses_unqualified_platform_without_writing(
    tmp_path, monkeypatch
):
    if os.name == "posix":
        monkeypatch.setattr(transport_intent, "os", SimpleNamespace(name="nt"))
    with pytest.raises(ReviewInputError, match="transport_journal_unavailable"):
        DispatchJournal.create(
            tmp_path / "dispatch.sqlite",
            task=TASK,
            max_calls=1,
            max_input_bytes=128,
            max_output_bytes=128,
        )
    assert list(tmp_path.iterdir()) == []


def test_native_route_rejects_unsupported_capabilities_without_a_journal():
    route = TransportRequest(
        "ollama",
        "synthetic:1",
        "api",
        "local-fixture",
        "operator",
        options=(("json_mode", True),),
        required=("complete-text",),
    )
    policy = NativeTransportPolicy(
        route, "http://127.0.0.1:11434/api/generate", frozenset({"complete-text"})
    )
    assert policy.resolve(route, adapter=CompatibilityDouble()) == policy.resolve(route)
    denied = replace(route, required=("imaginary-feature",))
    with pytest.raises(ReviewInputError, match="transport_route_denied"):
        policy.resolve(denied)
    with pytest.raises(ReviewInputError, match="transport_route_denied"):
        policy.resolve(route, adapter=CompatibilityDouble(False))


@pytest.mark.parametrize(
    ("provider", "transport", "endpoint"),
    [
        ("gemini-cli", "native-cli", "native-cli://gemini-cli"),
        ("codex", "api", "https://fixture.invalid/v1"),
        ("ollama", "native-cli", "native-cli://ollama"),
        ("unknown-provider", "api", "https://fixture.invalid/v1"),
    ],
)
def test_native_route_rejects_unsupported_pairs_without_options(
    provider, transport, endpoint
):
    request = TransportRequest(
        provider, "fixture-model", transport, "fixture-profile", "operator"
    )
    policy = NativeTransportPolicy(request, endpoint)
    checker = Mock()
    checker.is_compatible.return_value = True

    with pytest.raises(ReviewInputError, match="unsupported native transport options"):
        policy.resolve(request, adapter=checker)

    checker.is_compatible.assert_not_called()


@pytest.mark.parametrize("options", [(), (("max_output_tokens", 128),)])
def test_native_route_accepts_ollama_fixture(options):
    request = TransportRequest(
        "ollama",
        "fixture-model",
        "api",
        "fixture-profile",
        "operator",
        options=options,
        required=("complete-text",),
    )
    policy = NativeTransportPolicy(
        request, "http://127.0.0.1:18121/api/generate", frozenset({"complete-text"})
    )
    checker = Mock()
    checker.is_compatible.return_value = True

    assert policy.resolve(request, adapter=checker) == policy.resolve(request)
    checker.is_compatible.assert_called_once_with(request)


@pytest.mark.parametrize(
    ("selected_value", "requested_value"),
    [
        pytest.param(1, True, id="integer-selection"),
        pytest.param(True, 1, id="integer-request"),
        pytest.param(1, 1, id="matching-invalid-options"),
    ],
)
def test_native_route_rejects_integer_json_mode(selected_value, requested_value):
    selection = TransportRequest(
        "ollama",
        "synthetic:1",
        "api",
        "local-fixture",
        "operator",
        options=(("json_mode", selected_value),),
    )
    policy = NativeTransportPolicy(selection, "http://127.0.0.1:11434/api/generate")
    request = replace(selection, options=(("json_mode", requested_value),))
    adapter = Mock()
    adapter.is_compatible.return_value = True

    with pytest.raises(ReviewInputError, match="transport_route_denied"):
        policy.resolve(request, adapter=adapter)
    adapter.is_compatible.assert_not_called()


@requires_posix_journal
def test_refusals_precede_dispatch_and_debit(tmp_path, monkeypatch):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path, calls=0)
    request, plan, adapted = _prepare(provider, journal)
    with pytest.raises(ReviewInputError, match="provider_call_limit"):
        _send(
            provider,
            request,
            plan,
            adapted,
            budget=ResourceBudget(max_provider_calls=0),
        )
    with pytest.raises(ReviewInputError, match="transport_budget_exhausted"):
        _send(provider, request, plan, adapted)
    with pytest.raises(ReviewInputError, match="transport_grant_changed"):
        _send(
            provider, request, plan, replace(adapted, grant_is_current=lambda _: False)
        )
    other = _native_ollama(monkeypatch, api, base_url="http://127.0.0.1:12345/api")
    changed = pack_primary(other, request, require_wire=True)
    with pytest.raises(ReviewInputError, match="transport_grant_changed"):
        _send(other, request, changed, adapted)
    assert journal.observe(adapted.grant) == ("unclaimed", None)
    assert api.requests == []


@requires_posix_journal
@pytest.mark.parametrize("revoke_at", ["claim", "http_send"])
def test_revoked_http_grant_settles_without_sending(tmp_path, monkeypatch, revoke_at):
    api = API()
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    wire_consumptions = 0
    consume = ollama.consume_transport

    def observe_consumption(encoded, timeout):
        nonlocal wire_consumptions
        wire_consumptions += 1
        return consume(encoded, timeout)

    monkeypatch.setattr(ollama, "consume_transport", observe_consumption)
    if revoke_at == "claim":
        claim = journal._claim

        def revoke_after_claim(*args, **kwargs):
            claim(*args, **kwargs)
            adapted.fence.revoke()

        monkeypatch.setattr(journal, "_claim", revoke_after_claim)
    else:
        verify = ollama.verify_http_outbound

        def revoke_after_http_verification(*args, **kwargs):
            timeout = verify(*args, **kwargs)
            adapted.fence.revoke()
            return timeout

        monkeypatch.setattr(
            ollama, "verify_http_outbound", revoke_after_http_verification
        )

    with pytest.raises(ReviewInputError, match="^transport_grant_changed$"):
        _send(provider, request, plan, adapted)
    assert wire_consumptions == (0 if revoke_at == "claim" else 1)
    assert api.requests == []
    reopened = DispatchJournal(journal.path)
    state, receipt = reopened.observe(adapted.grant)
    assert state == "not_sent" and receipt is not None
    assert json.loads(receipt)["state"] == "not_sent"

    request, plan, duplicate = _prepare(provider, reopened)
    with pytest.raises(ReviewInputError, match="transport_grant_consumed"):
        _send(provider, request, plan, duplicate)
    assert api.requests == []


@requires_posix_journal
@pytest.mark.parametrize("pause_at", ["authorization", "opener", "body", "settlement"])
def test_live_sender_excludes_direct_settlement_and_recovery(
    tmp_path, monkeypatch, pause_at
):
    journal = _native_journal(tmp_path)
    api = API()
    entered, release = Event(), Event()

    def wait_for_recovery():
        entered.set()
        assert release.wait(15)

    if pause_at == "settlement":
        original_settle = journal._settle

        def pause_before_settle(*args, **kwargs):
            wait_for_recovery()
            return original_settle(*args, **kwargs)

        monkeypatch.setattr(journal, "_settle", pause_before_settle)

    class PausedBody(io.BytesIO):
        def read(self, size=-1, /):
            wait_for_recovery()
            return super().read(size)

    def open_response(request, *, timeout):
        with api(request, timeout=timeout) as response:
            if pause_at == "body":
                return PausedBody(response.read())
            if pause_at == "opener":
                wait_for_recovery()
            return io.BytesIO(response.read())

    provider = _native_ollama(
        monkeypatch, api if pause_at == "authorization" else open_response
    )

    def current(grant):
        state = DispatchJournal(journal.path).observe(grant)
        if state == ("unclaimed", None):
            return True
        assert state == ("pending", None)
        if pause_at == "authorization":
            wait_for_recovery()
        return True

    request, plan, adapted = _prepare(provider, journal, current=current)
    grant = adapted.grant
    recovery = DispatchJournal(journal.path)
    observation = ProviderUsageObservation(
        1, grant.stage, "initial", "not_dispatched", provider.name, provider.model
    )
    receipt = DispatchUsage(
        grant.task,
        grant.stage,
        grant.request,
        grant.attempt,
        "ollama",
        "not_sent",
        grant_binding=grant.binding,
    )
    verified = []

    def verify(*args):
        verified.append(args)
        return True

    recovery_script = """
import json
import sys
from pathlib import Path

from review_sensei.errors import ReviewInputError
from review_sensei.provider_usage import DispatchUsage
from review_sensei.transport_intent import DispatchGrant, DispatchJournal


def verify(*args):
    raise AssertionError("A live sender's receipt verifier must not run")


grant_data, receipt_data = json.load(sys.stdin)
grant = DispatchGrant(**grant_data)
receipt = DispatchUsage(**receipt_data)
journal = DispatchJournal(Path(sys.argv[1]))
try:
    journal.reconcile(grant, receipt, output_bytes=0, verify_native_receipt=verify)
except ReviewInputError as error:
    print(error.diagnostic)
else:
    raise AssertionError("Recovery unexpectedly proceeded while the sender was active")
assert journal.observe(grant) == ("pending", None)
"""
    with ThreadPoolExecutor(max_workers=1) as executor:
        sender = executor.submit(_send, provider, request, plan, adapted)
        try:
            assert entered.wait(5)
            assert len(api.requests) == (0 if pause_at == "authorization" else 1)
            original_requests = list(api.requests)
            witness = journal.path.with_suffix(".sqlite.continuity")
            pending_files = journal.path.read_bytes(), witness.read_bytes()
            for holder in (adapted, replace(adapted, journal=recovery)):
                with pytest.raises(
                    ReviewInputError, match="^transport_sender_required$"
                ):
                    holder.record(observation, output_bytes=0)
            with pytest.raises(ReviewInputError, match="^transport_sender_active$"):
                recovery.reconcile(
                    grant, receipt, output_bytes=0, verify_native_receipt=verify
                )
            assert verified == []
            child = subprocess.run(
                [sys.executable, "-B", "-c", recovery_script, str(journal.path)],
                input=json.dumps((asdict(grant), asdict(receipt))),
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
                env={
                    **os.environ,
                    "PYTHONPATH": str(
                        Path(transport_intent.__file__).resolve().parents[1]
                    ),
                },
            )
            assert child.returncode == 0, child.stderr
            assert child.stdout.strip() == "transport_sender_active"
            assert recovery.observe(grant) == ("pending", None)
            assert (journal.path.read_bytes(), witness.read_bytes()) == pending_files
            assert api.requests == original_requests
        finally:
            release.set()
        assert sender.result(timeout=5).text == TEXT

    assert len(api.requests) == 1
    assert recovery.observe(grant)[0] == "response_received"
    with pytest.raises(ReviewInputError, match="^transport_receipt_conflict$"):
        recovery.reconcile(grant, receipt, output_bytes=0, verify_native_receipt=verify)
    assert verified == [(grant, receipt, 0)]
    assert recovery.observe(grant)[0] == "response_received"


@requires_posix_journal
@pytest.mark.parametrize("legacy_settlement", [False, True])
def test_lost_response_holds_until_verified_native_receipt(
    tmp_path, monkeypatch, legacy_settlement
):
    api = API()
    api.lose = True
    provider = _native_ollama(monkeypatch, api)
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    with pytest.raises(ProviderError):
        _send(provider, request, plan, adapted)
    assert DispatchJournal(journal.path).observe(adapted.grant) == ("pending", None)
    request, plan, next_attempt = _prepare(provider, journal, attempt=2)
    with pytest.raises(ReviewInputError, match="transport_outcome_unsettled"):
        _send(provider, request, plan, next_attempt)
    assert len(api.requests) == 1
    receipt = DispatchUsage(
        TASK,
        "primary",
        REQUEST,
        1,
        "ollama",
        "response_received",
        tokens=normalize_usage(
            prompt=10, output=8, cached=5, reasoning=2, reasoning_in_completion=True
        ),
        token_basis="estimated",
        estimate=ProviderCharge.from_report("0.02", "USD"),
        price_version="synthetic-rates-1",
    )
    with pytest.raises(ReviewInputError, match="unverified"):
        journal.reconcile(
            adapted.grant,
            receipt,
            output_bytes=51,
            verify_native_receipt=lambda *args: False,
        )
    journal = DispatchJournal(journal.path)
    assert journal.observe(adapted.grant) == ("pending", None)
    # Pack the retry again to check the durable hold independently of plan use.
    request, plan, next_attempt = _prepare(provider, journal, attempt=2)
    with pytest.raises(ReviewInputError, match="transport_outcome_unsettled"):
        _send(provider, request, plan, next_attempt)
    assert journal.observe(next_attempt.grant) == ("unclaimed", None)
    assert len(api.requests) == 1

    with pytest.raises(ReviewInputError, match="^transport_receipt_invalid$"):
        journal.reconcile(
            adapted.grant,
            receipt,
            output_bytes=51,
            verify_native_receipt=lambda *_: True,
        )
    assert journal.observe(adapted.grant) == ("pending", None)
    bound_receipt = replace(receipt, grant_binding=adapted.grant.binding)
    expected_receipt = bound_receipt
    if legacy_settlement:
        # Write a settled v1 receipt as the previous implementation did.
        encode = DispatchUsage.to_json
        with monkeypatch.context() as old_writer:
            old_writer.setattr(
                DispatchUsage,
                "to_json",
                lambda value: encode(replace(value, grant_binding=None)),
            )
            journal.reconcile(
                adapted.grant,
                bound_receipt,
                output_bytes=51,
                verify_native_receipt=lambda *_: True,
            )
        expected_receipt = receipt

    for _ in range(2):
        journal.reconcile(
            adapted.grant,
            expected_receipt,
            output_bytes=51,
            verify_native_receipt=lambda *args: True,
        )
    if not legacy_settlement:
        with pytest.raises(ReviewInputError, match="^transport_receipt_conflict$"):
            journal.reconcile(
                adapted.grant,
                receipt,
                output_bytes=51,
                verify_native_receipt=lambda *_: True,
            )
    assert journal.observe(adapted.grant) == (
        "response_received",
        expected_receipt.to_json(),
    )
    assert receipt.tokens.cached_prompt_tokens == 5
    assert receipt.tokens.reasoning_tokens == 2
    assert receipt.charge is None
    assert len(api.requests) == 1

    api.lose = False
    journal = DispatchJournal(journal.path)
    request, plan, next_attempt = _prepare(provider, journal, attempt=2)
    with capture_provider_usage() as retry_usage:
        assert _send(provider, request, plan, next_attempt).text == TEXT
    second_receipt = usage_receipt(
        retry_usage.snapshot()[0],
        task=TASK,
        request=REQUEST,
        attempt=2,
        stage="primary",
        provider="ollama",
        grant_binding=next_attempt.grant.binding,
    )
    assert len(api.requests) == 2

    reopened = DispatchJournal(journal.path)
    assert reopened.observe(next_attempt.grant) == (
        "response_received",
        second_receipt.to_json(),
    )
    assert reopened.observe(adapted.grant) == (
        "response_received",
        expected_receipt.to_json(),
    )


@requires_posix_journal
def test_native_cli_grant_revoked_during_version_probe(tmp_path, monkeypatch):
    binding, calls, model, effort = _binding(tmp_path, monkeypatch, "codex")
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        binding=binding,
        timeout_seconds=25,
    )
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    execute = native_cli._execute

    def revoke_after_version(args, **kwargs):
        result = execute(args, **kwargs)
        if args[1:] == ("--version",):
            adapted.fence.revoke()
        return result

    monkeypatch.setattr(native_cli, "_execute", revoke_after_version)
    with pytest.raises(ReviewInputError, match="^transport_grant_changed$"):
        _send(provider, request, plan, adapted)
    assert calls.with_suffix(".probes").read_text().splitlines() == ["probe"]
    assert not calls.exists()
    assert DispatchJournal(journal.path).observe(adapted.grant)[0] == "not_sent"


@requires_posix_journal
def test_actual_native_cli_parity_and_launch_refusal(tmp_path, monkeypatch):
    binding, calls, model, effort = _binding(tmp_path, monkeypatch, "codex")
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        binding=binding,
        timeout_seconds=25,
    )
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    original = _send(provider, request, plan)
    request, plan, adapted = _prepare(provider, journal)
    assert _send(provider, request, plan, adapted).text == original.text
    assert calls.read_text().splitlines() == ["launch", "launch"]
    assert journal.observe(adapted.grant)[0] == "response_received"

    original_popen = native_cli.subprocess.Popen

    def fail_only_completion(args, **kwargs):
        if args[0] == str(binding.executable) and args[1:] != ("--version",):
            raise OSError("synthetic launch refusal")
        return original_popen(args, **kwargs)

    monkeypatch.setattr(native_cli.subprocess, "Popen", fail_only_completion)
    request, plan, retry = _prepare(provider, journal, attempt=2)
    with pytest.raises(ProviderError, match="could not start"):
        _send(provider, request, plan, retry)
    assert journal.observe(retry.grant)[0] == "not_sent"
    assert calls.read_text().splitlines() == ["launch", "launch"]


@requires_posix_journal
@pytest.mark.parametrize(
    ("stdout", "diagnostic", "state"),
    [
        pytest.param(
            b"{malformed}\n",
            "invalid native CLI event stream",
            "response_received",
            id="invalid-json",
        ),
        pytest.param(
            b'{"type":"turn.started"}\n',
            "Codex did not return a single completed text-only turn",
            "response_received",
            id="missing-terminal",
        ),
        pytest.param(
            b"",
            "invalid native CLI event stream",
            "outcome_unknown",
            id="no-stdout",
        ),
    ],
)
def test_native_cli_invalid_output_holds_dispatch(
    tmp_path, monkeypatch, stdout, diagnostic, state
):
    binding, calls, model, effort = _binding(
        tmp_path,
        monkeypatch,
        "codex",
        events=[],
        extra=f"sys.stdout.buffer.write({stdout!r})\n",
    )
    provider = NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        binding=binding,
        timeout_seconds=25,
    )
    journal = _native_journal(tmp_path)
    request, plan, adapted = _prepare(provider, journal)
    tracker = ResourceBudgetTracker(ResourceBudget())
    with capture_provider_usage() as usage:
        with pytest.raises(ProviderError, match=diagnostic):
            dispatch_primary(provider, request, tracker, plan=plan, adapted=adapted)
    (observation,) = usage.snapshot()
    assert observation.state == state
    assert observation.tokens is None
    assert observation.charge is None
    assert tracker.provider_calls == 1
    assert tracker.response_bytes_reserved == request.max_response_bytes

    reopened = DispatchJournal(journal.path)
    assert reopened.observe(adapted.grant) == ("pending", None)
    request, plan, retry = _prepare(provider, reopened, attempt=2)
    with pytest.raises(ReviewInputError, match="transport_outcome_unsettled"):
        _send(provider, request, plan, retry)
    assert reopened.observe(retry.grant) == ("unclaimed", None)
    assert calls.read_text().splitlines() == ["launch"]


@requires_posix_journal
@pytest.mark.parametrize("mode", ["journal", "adapted"])
def test_standalone_claim_is_excluded_while_recovery_verifier_runs(
    tmp_path, monkeypatch, mode
):
    journal = _native_journal(tmp_path)
    api = API()
    provider = _native_ollama(monkeypatch, api)
    request, plan, adapted = _prepare(provider, journal)
    grant = adapted.grant
    entered, release = Event(), Event()
    receipt = DispatchUsage(
        grant.task,
        grant.stage,
        grant.request,
        grant.attempt,
        "ollama",
        "not_sent",
        grant_binding=grant.binding,
    )

    def verify(*args):
        entered.set()
        assert release.wait(10)
        return False

    claim_script = """
import json
import sys
from pathlib import Path

from review_sensei.errors import ReviewInputError
from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
from review_sensei.models import ProviderRequest
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_packing import pack_primary
from review_sensei.transport_intent import (
    AdaptedDispatch,
    DispatchGrant,
    DispatchGrantFence,
    DispatchJournal,
)

payload = json.load(sys.stdin)
mode = sys.argv[2]
grant = DispatchGrant(**payload["grant"])
journal = DispatchJournal(Path(sys.argv[1]))
try:
    if mode == "journal":
        journal.claim(grant, input_bytes=payload["input_bytes"])
    else:
        provider = OllamaProvider(model=payload["model"])
        native_request = ProviderRequest(
            payload["prompt"], max_response_bytes=payload["max_response_bytes"]
        )
        route_data = payload["route"]
        route = TransportRequest(
            **{
                **route_data,
                "options": tuple(tuple(item) for item in route_data["options"]),
                "required": tuple(route_data["required"]),
            }
        )
        policy = NativeTransportPolicy(
            route, provider.endpoint, frozenset({"complete-text"})
        )
        plan = pack_primary(provider, native_request, require_wire=True)
        contending = AdaptedDispatch(
            policy,
            route,
            grant,
            journal,
            lambda _: True,
            fence=DispatchGrantFence(grant),
        )
        contending.claim(
            plan.wire,
            provider=provider,
            native_request=native_request,
            packet_digest=payload["packet_digest"],
            response_bytes=native_request.max_response_bytes,
            stage=grant.stage,
            remaining_seconds=lambda: 5.0,
        )
except ReviewInputError as error:
    print(error.diagnostic)
else:
    raise AssertionError("Claim unexpectedly succeeded while recovery verifier ran")
assert journal.observe(grant) == ("unclaimed", None)
"""
    with ThreadPoolExecutor(max_workers=1) as executor:
        recovery = executor.submit(
            journal.reconcile,
            grant,
            receipt,
            output_bytes=0,
            verify_native_receipt=verify,
        )
        try:
            assert entered.wait(5)
            witness = journal.path.with_suffix(".sqlite.continuity")
            before_files = journal.path.read_bytes(), witness.read_bytes()
            contender = DispatchJournal(journal.path)
            if mode == "journal":
                with pytest.raises(ReviewInputError, match="^transport_sender_active$"):
                    contender.claim(grant, input_bytes=len(plan.wire.body))
                child_payload = {
                    "grant": asdict(grant),
                    "input_bytes": len(plan.wire.body),
                }
            else:
                packet_digest = primary_intent_digest(provider, request, plan)
                contending_adapted = replace(adapted, journal=contender)
                with pytest.raises(ReviewInputError, match="^transport_sender_active$"):
                    contending_adapted.claim(
                        plan.wire,
                        provider=provider,
                        native_request=request,
                        packet_digest=packet_digest,
                        response_bytes=request.max_response_bytes,
                        stage=grant.stage,
                        remaining_seconds=lambda: 5.0,
                    )
                child_payload = {
                    "grant": asdict(grant),
                    "model": provider.model,
                    "prompt": request.prompt,
                    "max_response_bytes": request.max_response_bytes,
                    "packet_digest": packet_digest,
                    "route": asdict(adapted.request),
                }
            child = subprocess.run(
                [sys.executable, "-B", "-c", claim_script, str(journal.path), mode],
                input=json.dumps(child_payload),
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
                env={
                    **os.environ,
                    "PYTHONPATH": str(
                        Path(transport_intent.__file__).resolve().parents[1]
                    ),
                },
            )
            assert child.returncode == 0, child.stderr
            assert child.stdout.strip() == "transport_sender_active"
            assert contender.observe(grant) == ("unclaimed", None)
            assert (journal.path.read_bytes(), witness.read_bytes()) == before_files
        finally:
            release.set()
        with pytest.raises(ReviewInputError, match="^transport_receipt_unverified$"):
            recovery.result(timeout=5)
    assert DispatchJournal(journal.path).observe(grant) == ("unclaimed", None)
    assert api.requests == []
