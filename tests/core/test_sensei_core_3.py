"""Offline verification of optional privacy at the product's outbound sinks."""

from __future__ import annotations

import io
import json
import logging
import os
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from urllib.request import Request

import pytest
from review_sensei_github.v6_finding_history import PriorFinding
from review_sensei_github.v6_pilot_runner import V6PilotRunner
from review_sensei_github.v6_prior_finding_verification import (
    verify_carried_forward_prior_findings,
)

from review_sensei import cli
from review_sensei.conversation import ConversationService
from review_sensei.decision_diagnostics import DecisionUnavailable
from review_sensei.decision_execution import DecisionExecution
from review_sensei.models import (
    ConversationContext,
    ProviderRequest,
    ProviderResponse,
    ReviewResult,
)
from review_sensei.outbound_privacy import (
    OutboundPrivacyRefused,
    outbound_privacy_scope,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers import decision, native_cli, ollama
from review_sensei.providers.decision import OllamaDecisionProvider
from review_sensei.providers.gemini import GeminiProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from review_sensei.request_gateway import (
    BoundedInMemoryRequestCache,
    with_request_cache,
)
from review_sensei.request_packing import (
    RequestHeld,
    decision_adapter,
    dispatch_primary,
    observes_provider_transport,
    pack_primary,
    primary_adapter,
)
from review_sensei.sanitization import (
    SanitizationUnavailableError,
    sanitization_scope,
)
from tests.core.test_native_cli_provider import _binding
from tests.core.test_review_decision_adapters import (
    HTTP_DECISION_ADAPTERS,
    request_for,
    response_for,
    settings,
)

REFERENCE = "synthetic-patient-Moonstone"
HALVES = ("split-synthetic-left", "split-synthetic-right")
EMAIL = "review-canary@synthetic.example"
PHONE = "+1 (212) 555-0142"
TOKEN = "ghp_0123456789abcdef0123456789abcdef0123"
PEM = "-----BEGIN PRIVATE KEY-----\nsynthetic-key-material\n-----END PRIVATE KEY-----"
CANARIES = (REFERENCE, *HALVES, EMAIL, PHONE, TOKEN, "synthetic-key-material")
PATCH = (
    "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
    f"@@ -1 +1 @@\n-old = 1\n+old = 2  # {REFERENCE} {EMAIL}\n"
)
REVIEW = '{"summary":"Synthetic review","comments":[]}'
POLICY = ("local-privacy", 1)
AUTH = "synthetic-transport-credential"


class PrivacyDouble:
    """Test only. Task-local pseudonyms are cleared when its context closes."""

    def __init__(self, label="job", *, mutate=None, verify=None):
        self.label = label
        self.mutate = mutate
        self.verify = verify
        self.surfaces = []
        self.mapping = {}

    @contextmanager
    def session(self):
        try:
            yield self
        finally:
            self.mapping.clear()

    def sanitize(self, packet, *, native_action):
        assert native_action == "continue"
        assert all(term not in json.dumps(packet) for term in (EMAIL, PHONE, TOKEN))

        def mask(value):
            if isinstance(value, dict):
                return {key: mask(item) for key, item in value.items()}
            if isinstance(value, list):
                return [mask(item) for item in value]
            if isinstance(value, str):
                for term in (REFERENCE, *HALVES):
                    if term in value:
                        alias = self.mapping.setdefault(
                            term, f"<synthetic-{self.label}-{len(self.mapping) + 1}>"
                        )
                        value = value.replace(term, alias)
            return value

        projected = mask(packet)
        return self.mutate(projected) if self.mutate else projected

    def require_clean(self, packet, *, policy, native_action):
        assert policy is POLICY
        assert native_action == "continue"
        self.surfaces.append(packet["surface"])
        serialized = json.dumps(packet)
        _assert_clean(serialized)
        assert AUTH not in serialized
        if self.verify is not None:
            self.verify(packet)

    def scope(self, *endpoints, grant=lambda _: True, combined_send_is_current=None):
        return outbound_privacy_scope(
            self.session(),
            require_clean=self.require_clean,
            destinations=endpoints,
            grant_is_current=grant,
            policy=POLICY,
            combined_send_is_current=combined_send_is_current,
        )


class HTTP:
    def __init__(self, response):
        self.response = response
        self.requests = []

    def __call__(self, request, *, timeout, context=None):
        assert timeout > 0
        self.requests.append(request)
        stream = io.BytesIO(json.dumps(self.response).encode("utf-8"))
        stream.status = 200
        return stream


def _assert_clean(text):
    for value in CANARIES:
        assert value not in text


def _ollama(http, monkeypatch):
    provider = OllamaProvider(model="fixture:1")
    monkeypatch.setattr(provider._safe_opener, "open", http)
    return provider


def _ollama_decision(configuration, http, monkeypatch):
    monkeypatch.setattr(decision, "build_opener", lambda *_: SimpleNamespace(open=http))
    return OllamaDecisionProvider(configuration)


@pytest.mark.parametrize("route", ["ollama", "openai", "openrouter", "gemini"])
def test_final_http_payload_includes_only_filtered_content(route, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    if route == "ollama":
        http = HTTP({"response": REVIEW})
        provider = _ollama(http, monkeypatch)
    elif route == "gemini":
        http = HTTP(
            {
                "candidates": [
                    {"finishReason": "STOP", "content": {"parts": [{"text": REVIEW}]}}
                ]
            }
        )
        provider = GeminiProvider(model="gemini-3.8-flash", api_key=AUTH)
        monkeypatch.setattr(provider._api._opener, "open", http)
    else:
        http = HTTP({"choices": [{"message": {"content": REVIEW}}]})
        provider = (
            OpenAICompatibleProvider(
                base_url="https://api.openai.com/v1",
                api_key=AUTH,
                model="gpt-4o-mini",
            )
            if route == "openai"
            else OpenRouterProvider(
                model="openai/gpt-4o-mini",
                api_key=AUTH,
                routing_policy=OpenRouterRoutingPolicy(upstream_provider="openai"),
            )
        )
        monkeypatch.setattr(provider._safe_opener, "open", http)
    request = ProviderRequest(
        f"return old + 1\n{REFERENCE} and {REFERENCE}\n{EMAIL}\n{PHONE}\n{TOKEN}\n{PEM}"
    )
    for label in ("first", "second"):
        backend = PrivacyDouble(label)
        endpoint = provider.encode_request(request).endpoint
        with backend.scope(endpoint):
            assert provider.complete(request).text == REVIEW
        assert backend.mapping == {}
        assert backend.surfaces.count("model_request") == 1
        assert "review_response" in backend.surfaces

    one, two = http.requests
    if route != "ollama":
        header, expected = (
            ("X-goog-api-key", AUTH)
            if route == "gemini"
            else ("Authorization", f"Bearer {AUTH}")
        )
        assert one.get_header(header) == two.get_header(header) == expected
    first, second = one.data.decode(), two.data.decode()
    _assert_clean(first + second + caplog.text)
    assert "return old + 1" in first
    assert first.count("<synthetic-first-1>") == 2
    assert second.count("<synthetic-second-1>") == 2
    assert "<synthetic-first-1>" not in second
    assert AUTH not in caplog.text
    assert AUTH not in first + second


def test_sensitive_header_after_body_assembly_is_refused(monkeypatch):
    http = HTTP({"choices": [{"message": {"content": REVIEW}}]})
    provider = OpenRouterProvider(
        model="openai/gpt-4o-mini",
        api_key=AUTH,
        app_title=REFERENCE,
        routing_policy=OpenRouterRoutingPolicy(upstream_provider="openai"),
    )
    monkeypatch.setattr(provider._safe_opener, "open", http)
    with PrivacyDouble().scope(provider.endpoint), pytest.raises(RequestHeld):
        provider.complete(ProviderRequest("benign review"))
    assert not http.requests


@pytest.mark.parametrize("route", ["ollama", "openai", "openrouter"])
def test_privacy_refuses_injected_primary_openers(route):
    if route == "ollama":
        http = HTTP({"response": REVIEW})
        provider = OllamaProvider(model="fixture:1", opener=http)
    else:
        http = HTTP({"choices": [{"message": {"content": REVIEW}}]})
        provider = (
            OpenAICompatibleProvider(
                base_url="https://api.openai.com/v1",
                api_key=AUTH,
                model="gpt-4o-mini",
                opener=http,
            )
            if route == "openai"
            else OpenRouterProvider(
                model="openai/gpt-4o-mini",
                api_key=AUTH,
                _test_opener=http,
                routing_policy=OpenRouterRoutingPolicy(upstream_provider="openai"),
            )
        )
    request = ProviderRequest("Synthetic review")
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    with PrivacyDouble().scope(provider.endpoint):
        with pytest.raises(RequestHeld, match="sanitization_unavailable"):
            dispatch_primary(provider, request, tracker)
        with pytest.raises(RequestHeld, match="sanitization_unavailable"):
            provider.complete(request)
    assert http.requests == []
    assert tracker.provider_calls == 0

    assert provider.complete(request).text == REVIEW
    assert len(http.requests) == 1


@pytest.mark.parametrize(("name", "model", "adapter"), HTTP_DECISION_ADAPTERS)
def test_privacy_refuses_injected_decision_openers(name, model, adapter):
    remote = name != "ollama"
    configuration = settings(
        name,
        model=model,
        allow_remote=remote,
        api_key_env="DECISION_TEST_KEY" if remote else None,
    )
    http = HTTP(response_for(configuration))
    provider = adapter(configuration, opener=http, key=AUTH if remote else None)
    work = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), configuration, 3
    )
    with (
        PrivacyDouble().scope(provider.endpoint),
        pytest.raises(DecisionUnavailable, match="decision request held"),
    ):
        provider.evaluate(request_for(configuration), work)
    assert http.requests == []
    assert work.calls == 0


def test_privacy_refuses_opener_replaced_during_final_verification(monkeypatch):
    native, custom = HTTP({"response": REVIEW}), HTTP({"response": REVIEW})
    provider = _ollama(native, monkeypatch)

    def replace_opener(packet):
        if packet["surface"] == "model_request" and "headers" in packet:
            monkeypatch.setattr(provider, "_opener", custom)

    with (
        PrivacyDouble(verify=replace_opener).scope(provider.endpoint),
        pytest.raises(RequestHeld, match="sanitization_unavailable"),
    ):
        provider.complete(ProviderRequest("Synthetic review"))
    assert provider._opener is custom
    assert native.requests == custom.requests == []


def test_decision_filters_nested_split_state_and_meters_projected_bytes(monkeypatch):
    configuration = settings()
    http = HTTP(response_for(configuration))
    provider = _ollama_decision(configuration, http, monkeypatch)
    request = replace(
        request_for(configuration),
        state=json.dumps({"identifiers": list(HALVES), "contact": EMAIL}),
    )
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    work = DecisionExecution(tracker, configuration, 3)
    with PrivacyDouble().scope(provider.endpoint):
        result = provider.evaluate(request, work)
    (sent,) = http.requests
    assert work.input_bytes == len(sent.data)
    state = json.loads(json.loads(json.loads(sent.data)["prompt"])["untrusted_state"])
    assert state["identifiers"] == ["<synthetic-job-1>", "<synthetic-job-2>"]
    _assert_clean(sent.data.decode())
    assert result.request_sha256 == request.digest()
    assert result.answers[0].choice == "uncertain"
    assert HALVES[0] in request.state


def test_native_wire_must_fit_before_a_shrinking_privacy_projection(monkeypatch):
    http = HTTP({"response": REVIEW})
    provider = _ollama(http, monkeypatch)
    request = ProviderRequest("Synthetic line to review. " * 25)
    native_bytes = len(provider.encode_request(request).body)
    projections = []

    def shrink(packet):
        projections.append(packet["surface"])
        packet["body"]["prompt"] = "Short synthetic review"
        return packet

    with PrivacyDouble(mutate=shrink).scope(provider.endpoint):
        with pytest.raises(RequestHeld, match="prompt_budget"):
            provider.complete(replace(request, max_prompt_bytes=native_bytes - 1))
        assert projections == []
        assert http.requests == []

        assert (
            provider.complete(replace(request, max_prompt_bytes=native_bytes)).text
            == REVIEW
        )

    (sent,) = http.requests
    assert projections == ["model_request"]
    assert len(sent.data) < native_bytes
    assert json.loads(sent.data)["prompt"] == "Short synthetic review"


@pytest.mark.parametrize(
    "failure", ["recognizer", "verification", "expansion", "control", "opaque"]
)
def test_refused_packets_send_nothing(failure, caplog, monkeypatch):
    http = HTTP({"response": REVIEW})
    provider = _ollama(http, monkeypatch)

    def mutate(packet):
        if failure == "recognizer":
            raise RuntimeError(REFERENCE)
        if failure == "expansion":
            packet["body"]["prompt"] = "x" * 40_000
        if failure == "control":
            packet["body"]["stream"] = True
        if failure == "opaque":
            packet["body"]["attachments"] = ["unreadable.fixture"]
        return packet

    def verify(_):
        if failure == "verification":
            raise RuntimeError(REFERENCE)

    with (
        PrivacyDouble(mutate=mutate, verify=verify).scope(provider.endpoint),
        pytest.raises((RequestHeld, OutboundPrivacyRefused)) as error,
    ):
        provider.complete(ProviderRequest(REFERENCE, max_prompt_bytes=8192))
    assert not http.requests
    assert REFERENCE not in str(error.value) + caplog.text


@pytest.mark.parametrize(
    ("mutation", "diagnostic"),
    [
        ("body", "request_admission_mismatch"),
        ("host", "request_admission_mismatch"),
        ("verifier", "sanitization_unavailable"),
        ("grant", "sanitization_unavailable"),
    ],
)
def test_no_send_on_mutation_after_filter_or_revoked_grant(
    mutation, diagnostic, monkeypatch
):
    http = HTTP({"response": REVIEW})
    provider = _ollama(http, monkeypatch)
    requests = []
    verified_packets = []
    grants = []
    changed_body = b'{"prompt":"changed since verification"}'
    changed_host = "unapproved.synthetic.example"
    changed_prompt = "mutated verifier input"

    def new_request(*args, **kwargs):
        request = Request(*args, **kwargs)
        requests.append(request)
        return request

    def verify(packet):
        if packet["surface"] != "model_request" or "headers" not in packet:
            return
        verified_packets.append(packet)
        if mutation == "body":
            requests[-1].data = changed_body
        elif mutation == "host":
            requests[-1].host = changed_host
        elif mutation == "verifier":
            packet["body"]["prompt"] = changed_prompt

    def grant(endpoint):
        verified = bool(verified_packets)
        allowed = mutation != "grant" or not verified
        grants.append((endpoint, verified, allowed))
        return allowed

    monkeypatch.setattr(ollama, "Request", new_request)
    with (
        PrivacyDouble(verify=verify).scope(provider.endpoint, grant=grant),
        pytest.raises(RequestHeld) as refusal,
    ):
        provider.complete(ProviderRequest(REFERENCE))
    assert refusal.value.diagnostic == diagnostic
    assert verified_packets
    if mutation == "body":
        assert requests[-1].data == changed_body
    elif mutation == "host":
        assert requests[-1].host == changed_host
    elif mutation == "verifier":
        assert verified_packets[-1]["body"]["prompt"] == changed_prompt
    else:
        assert (provider.endpoint, False, True) in grants
        assert (provider.endpoint, True, False) in grants
    assert not http.requests


@pytest.mark.skipif(os.name != "posix", reason="native CLI transport is POSIX-only")
def test_privacy_refuses_runnable_native_cli_before_launch(tmp_path, monkeypatch):
    binding, calls, model, effort = _binding(tmp_path, monkeypatch, "codex")
    provider = native_cli.NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        timeout_seconds=10,
        binding=binding,
    )
    request = ProviderRequest("Review this synthetic change.")
    assert json.loads(provider.complete(request).text) == json.loads(REVIEW)
    assert calls.read_text().splitlines() == ["launch"]

    def unexpected_launch(*args, **kwargs):
        pytest.fail("privacy refusal must precede subprocess launch")

    def unexpected_projection(*args, **kwargs):
        pytest.fail("privacy refusal must precede optional projection")

    backend = PrivacyDouble()
    monkeypatch.setattr(backend, "sanitize", unexpected_projection)
    monkeypatch.setattr(native_cli.subprocess, "Popen", unexpected_launch)
    with (
        backend.scope(provider.endpoint),
        pytest.raises(RequestHeld) as refusal,
    ):
        provider.complete(request)
    assert refusal.value.diagnostic == "sanitization_unavailable"
    assert calls.read_text().splitlines() == ["launch"]


def test_native_sanitizer_refusal_precedes_optional_projection(monkeypatch):
    class RefusingNative:
        version = "test-v1"
        policy_id = "closed"

        def sanitize(self, text, *, session, surface):
            raise SanitizationUnavailableError("native test refusal")

    http = HTTP({"response": REVIEW})
    api = _ollama(http, monkeypatch)
    sanitized = []
    with (
        sanitization_scope(sanitizer=RefusingNative()),
        PrivacyDouble(mutate=lambda packet: sanitized.append(packet)).scope(
            api.endpoint
        ),
        pytest.raises(SanitizationUnavailableError, match="native test refusal"),
    ):
        api.complete(ProviderRequest(REFERENCE))
    assert not sanitized
    assert not http.requests


def test_cache_is_bypassed_and_sensitive_response_is_refused(monkeypatch):
    http = HTTP({"response": REVIEW})
    provider = _ollama(http, monkeypatch)
    cache = BoundedInMemoryRequestCache()
    request = ProviderRequest("benign review")
    with with_request_cache(cache):
        dispatch_primary(
            provider, request, ResourceBudgetTracker(ResourceBudget.create())
        )
        before = cache.stats()
        with PrivacyDouble().scope(provider.endpoint):
            dispatch_primary(
                provider, request, ResourceBudgetTracker(ResourceBudget.create())
            )
        http.response = {"response": json.dumps({"summary": REFERENCE, "comments": []})}
        with (
            PrivacyDouble().scope(provider.endpoint),
            pytest.raises(OutboundPrivacyRefused),
        ):
            dispatch_primary(
                provider, request, ResourceBudgetTracker(ResourceBudget.create())
            )
    assert len(http.requests) == 3
    assert cache.stats() == before
    assert before["entries"] == 1


def test_structural_retry_rechecks_assembled_pr_context(monkeypatch):
    class RepairingHTTP(HTTP):
        def __call__(self, request, **kwargs):
            if self.requests:
                self.response = {"response": '{"body":"Rechecked.","resolve":false}'}
            return super().__call__(request, **kwargs)

    http = RepairingHTTP({"response": "{"})
    provider = _ollama(http, monkeypatch)
    backend = PrivacyDouble()
    context = ConversationContext(
        pull_request_number=7,
        pull_request_title=f"Fix by {EMAIL}",
        pull_request_body=REFERENCE,
        diff_context=PATCH,
    )
    with backend.scope(provider.endpoint):
        reply = ConversationService(provider).reply(context)
    assert reply.body == "Rechecked."
    assert len(http.requests) == 2
    assert backend.surfaces.count("model_request") == 2
    for request in http.requests:
        _assert_clean(request.data.decode())
        assert b"<synthetic-job-1>" in request.data
    assert b"conversation-output-correction" in http.requests[1].data


def test_opaque_attachment_already_on_wire_refuses_before_recognition(
    tmp_path, monkeypatch
):
    origin = tmp_path / "unavailable.attachment"
    encode = OllamaProvider._encode_request

    def encode_attachment(provider, request):
        encoded = encode(provider, request)
        payload = json.loads(encoded.body)
        payload["images"] = [str(origin)]
        return replace(encoded, body=json.dumps(payload).encode())

    http = HTTP({"response": REVIEW})
    provider = OllamaProvider(model="fixture:1")
    monkeypatch.setattr(OllamaProvider, "_encode_request", encode_attachment)
    monkeypatch.setattr(provider._safe_opener, "open", http)
    backend = PrivacyDouble(
        mutate=lambda _: pytest.fail("opaque packet reached recognizer")
    )
    with backend.scope(provider.endpoint), pytest.raises(OutboundPrivacyRefused):
        provider.complete(ProviderRequest(REFERENCE))
    assert not origin.exists()
    assert not http.requests


@pytest.mark.parametrize("direct", [False, True])
def test_opaque_completion_with_builtin_encoder_is_never_entered(direct, monkeypatch):
    http = HTTP({"response": REVIEW})
    native = _ollama(http, monkeypatch)
    entered = []

    class OpaqueCompletion:
        name = native.name
        model = native.model
        endpoint = native.endpoint
        encode_request = staticmethod(native.encode_request)

        @observes_provider_transport
        @primary_adapter
        def complete(self, request):
            entered.append(request)
            return ProviderResponse(REVIEW, provider=self.name, model=self.model)

    provider = OpaqueCompletion()
    request = ProviderRequest(REFERENCE)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    with PrivacyDouble().scope(provider.endpoint):
        if direct:
            with pytest.raises(RequestHeld, match="sanitization_unavailable"):
                provider.complete(request)
        else:
            with pytest.raises(RequestHeld, match="sanitization_unavailable"):
                pack_primary(provider, request, require_wire=True)
            plan = pack_primary(native, request, require_wire=True)
            with pytest.raises(RequestHeld, match="sanitization_unavailable"):
                dispatch_primary(provider, request, tracker, plan=plan)

    assert entered == http.requests == []
    assert tracker.provider_calls == tracker.charged_input_bytes == 0


def test_opaque_decision_with_builtin_encoder_is_never_entered(monkeypatch):
    configuration = settings()
    http = HTTP(response_for(configuration))
    native = _ollama_decision(configuration, http, monkeypatch)
    entered = []

    class OpaqueDecision:
        name = native.name
        model = native.model
        endpoint = native.endpoint
        encode_request = staticmethod(native.encode_request)

        @observes_provider_transport
        @decision_adapter
        def evaluate(self, request, execution):
            entered.append(request)
            return native.evaluate(request, execution)

    work = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), configuration, 3
    )
    with (
        PrivacyDouble().scope(native.endpoint),
        pytest.raises(DecisionUnavailable, match="decision request held"),
    ):
        OpaqueDecision().evaluate(request_for(configuration), work)
    assert entered == http.requests == []
    assert work.calls == 0


def test_admission_cannot_escape_privacy_scope_or_change_source(monkeypatch):
    http = HTTP({"response": REVIEW})
    provider = _ollama(http, monkeypatch)
    request = ProviderRequest(REFERENCE)
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    with PrivacyDouble().scope(provider.endpoint):
        plan = pack_primary(provider, request)
        with pytest.raises(RequestHeld, match="request_admission_mismatch"):
            dispatch_primary(
                provider,
                replace(request, prompt="z" * len(REFERENCE)),
                tracker,
                plan=plan,
            )
    with pytest.raises(RequestHeld, match="sanitization_unavailable"):
        dispatch_primary(provider, request, tracker, plan=plan)
    assert not http.requests


def test_cached_response_does_not_bypass_privacy_proof_mismatch(monkeypatch):
    http = HTTP({"response": REVIEW})
    provider = _ollama(http, monkeypatch)
    cache = BoundedInMemoryRequestCache()
    request = ProviderRequest("benign review")
    with with_request_cache(cache):
        dispatch_primary(
            provider, request, ResourceBudgetTracker(ResourceBudget.create())
        )
        before = cache.stats()
        assert before["entries"] == 1
        with PrivacyDouble().scope(provider.endpoint):
            plan = pack_primary(provider, request)
        tracker = ResourceBudgetTracker(ResourceBudget.create())
        with pytest.raises(RequestHeld, match="sanitization_unavailable"):
            dispatch_primary(provider, request, tracker, plan=plan)
    assert cache.stats() == before
    assert len(http.requests) == 1
    assert tracker.provider_calls == 0


def test_hosted_prior_finding_reaches_guarded_http_with_original_inventory(monkeypatch):
    http = HTTP({"response": '{"assessments":[]}'})
    provider = _ollama(http, monkeypatch)
    prior = PriorFinding(
        fingerprint="1" * 64,
        path="app.py",
        line=1,
        side="RIGHT",
        body=f"Prior finding {REFERENCE}",
        thread_id="thread-synthetic",
    )
    merged = ReviewResult(
        summary="ok", comments=(), provider=provider.name, review_status="complete"
    )
    backend = PrivacyDouble()
    with backend.scope(provider.endpoint):
        verify_carried_forward_prior_findings(
            head_sha="a" * 40,
            prior_head_sha="b" * 40,
            prior_findings=[prior],
            merged_result=merged,
            incremental_changed_paths=["app.py"],
            incremental_diff_text=PATCH,
            provider=provider,
            remaining_provider_calls=1,
            timeout_seconds=30.0,
        )
        alias = backend.mapping[REFERENCE]
    (sent,) = http.requests
    _assert_clean(sent.data.decode())
    prompt = json.loads(sent.data)["prompt"]
    assert "app.py" in prompt
    assert prior.body.replace(REFERENCE, alias) in prompt
    assert REFERENCE in prior.body and EMAIL in PATCH


def test_cli_screens_rendered_export_before_write_and_leaves_diff_untouched(
    tmp_path, monkeypatch, capsys
):
    http = HTTP(
        {
            "response": REVIEW,
            "model": "fixture:1",
            "done": True,
            "done_reason": "stop",
            "prompt_eval_count": 21,
            "eval_count": 8,
        }
    )
    provider = _ollama(http, monkeypatch)
    monkeypatch.setattr(
        cli, "default_registry", lambda: SimpleNamespace(create=lambda *_: provider)
    )
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith("REVIEWSENSEI_") or key == "SENSEI_DIR":
            monkeypatch.delenv(key)
    config = tmp_path / ".reviewsensei.yml"
    config.write_text("schema: 1\ndecision:\n  enabled: false\n", encoding="utf-8")
    diff = tmp_path / "review.patch"
    diff_bytes = PATCH.encode("utf-8")
    diff.write_bytes(diff_bytes)
    output = tmp_path / "review.json"
    writes = []
    write_text = Path.write_text

    def observe_write(path, text, *args, **kwargs):
        if path == output:
            writes.append(text)
        return write_text(path, text, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", observe_write)

    args = [
        "--diff",
        str(diff),
        "--config",
        str(config),
        "--format",
        "json",
        "--output",
        str(output),
        "--provider",
        "local-ollama",
        "--model",
        provider.model,
        "--no-learning-proposals",
    ]

    def refuse_rendered(packet):
        if packet["surface"] == "rendered_review":
            raise RuntimeError(REFERENCE)

    refusing_backend = PrivacyDouble(verify=refuse_rendered)
    with refusing_backend.scope(provider.endpoint):
        assert cli.main(args) != 0
    assert refusing_backend.surfaces.count("rendered_review") == 1
    assert http.requests
    assert writes == []
    assert not output.exists()
    assert diff.read_bytes() == diff_bytes
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Synthetic review" not in captured.err
    _assert_clean(captured.err)
    with PrivacyDouble().scope(provider.endpoint):
        assert cli.main(args) == 0
    rendered = output.read_text(encoding="utf-8")
    assert writes == [rendered]
    _assert_clean(rendered)
    assert diff.read_bytes() == diff_bytes


@pytest.mark.parametrize("ledger_source", ["flag", "environment"])
def test_cli_refuses_legacy_session_ledger_in_privacy_scope(
    tmp_path, monkeypatch, capsys, ledger_source
):
    http = HTTP(
        {"response": REVIEW, "model": "fixture:1", "done": True, "done_reason": "stop"}
    )
    provider = _ollama(http, monkeypatch)
    monkeypatch.setattr(
        cli, "default_registry", lambda: SimpleNamespace(create=lambda *_: provider)
    )
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith("REVIEWSENSEI_") or key == "SENSEI_DIR":
            monkeypatch.delenv(key)
    config = tmp_path / ".reviewsensei.yml"
    config.write_text("schema: 1\ndecision:\n  enabled: false\n", encoding="utf-8")
    diff = tmp_path / "review.patch"
    # Preserve Git's LF framing even when text files default to CRLF.
    diff.write_bytes(PATCH.encode("utf-8"))
    output = tmp_path / "review.json"
    ledger = tmp_path / "ledger"
    args = [
        "--diff",
        str(diff),
        "--config",
        str(config),
        "--format",
        "json",
        "--output",
        str(output),
        "--provider",
        "local-ollama",
        "--model",
        provider.model,
        "--no-learning-proposals",
        "--repository",
        "example/project",
        "--pull-request",
        "7",
        "--base-sha",
        "a" * 40,
        "--head-sha",
        "b" * 40,
    ]
    if ledger_source == "flag":
        args.extend(("--session-ledger", str(ledger)))
    else:
        monkeypatch.setenv("REVIEWSENSEI_SESSION_LEDGER", str(ledger))
    with PrivacyDouble().scope(provider.endpoint):
        status = cli.main(args)
    assert status == 2
    assert "outbound privacy verification refused" in capsys.readouterr().err
    assert not ledger.exists()
    assert not output.exists()
    assert not http.requests

    assert cli.main(args) == 0
    assert any(path.is_file() for path in ledger.rglob("*"))
    assert output.is_file()
    assert http.requests


def test_unqualified_hosted_writer_stops_at_entry(monkeypatch):
    calls = []
    runner = V6PilotRunner.__new__(V6PilotRunner)
    monkeypatch.setattr(runner, "_run", lambda *args, **kwargs: calls.append(args))
    with PrivacyDouble().scope(), pytest.raises(OutboundPrivacyRefused):
        runner.run(SimpleNamespace())
    assert not calls
