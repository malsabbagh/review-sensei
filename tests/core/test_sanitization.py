"""Tests for local fail-closed sanitization, projection, and stage receipts."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any
from urllib.request import Request

import pytest

from review_sensei.autofix.admission import Admission, CodeIdentity, RepairScope
from review_sensei.conversation import ConversationService
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_diagnostics import DecisionUnavailable
from review_sensei.decision_execution import DecisionExecution
from review_sensei.evaluation import MeasuredProvider
from review_sensei.human_assessment import (
    HumanAssessmentService,
    HumanReviewFinding,
    PendingHumanReview,
)
from review_sensei.models import (
    ConversationContext,
    ConversationMessage,
    ProviderRequest,
    ProviderResponse,
    ReviewRequest,
)
from review_sensei.outcomes import (
    PUBLIC_DIAGNOSTICS,
    ResourceBudget,
    ResourceBudgetTracker,
)
from review_sensei.providers.gemini import GeminiProvider
from review_sensei.providers.gemini_decision import GeminiDecisionProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from review_sensei.request_packing import (
    RequestHeld,
    dispatch_decision,
    dispatch_primary,
    encode_decision,
    encode_primary,
    pack_primary,
    verify_primary,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionAnswer,
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
    ReviewDecisionResponse,
)
from review_sensei.sanitization import (
    DEFAULT_SANITIZER_POLICY,
    SANITIZATION_SURFACES,
    SANITIZER_VERSION,
    STAGE_RECEIPT_SCHEMA,
    SanitizationUnavailableError,
    SanitizedTextResult,
    build_stage_receipt,
    project_stage_input,
    sanitization_scope,
    sanitize_decision_request,
    sanitize_text,
)
from review_sensei.service import ReviewService

# Synthetic values only (never real credentials or PII).
SYNTH_GH_TOKEN = "ghp_0123456789abcdef0123456789abcdef0123"
SYNTH_SK_TOKEN = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"
SYNTH_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
SYNTH_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3RVc2VyIn0."
    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)
SYNTH_CRED_URL = "postgres://dbadmin:Sup3rS3cr3tPass@db.internal:5432/appdb"
SYNTH_BEARER = "Bearer eyTokenValueThatIsDefinitelyLongEnough999"
SYNTH_EMAIL = "jane.doe@synthetic.example"
SYNTH_PHONE = "+1-415-555-0199"
SYNTH_SSN = "123-45-6789"
SYNTH_CARD = "4532-0151-1283-0366"  # Luhn-valid synthetic Visa test number
SYNTH_PEM = "\n".join(
    [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mq",
        "K8e3h5j6l7m8n9o0p1q2r3s4t5u6v7w8x9y0z1a2b3c4d5e6f7",
        "-----END RSA PRIVATE KEY-----",
    ]
)

ALL_SYNTH_SENSITIVE = (
    SYNTH_GH_TOKEN,
    SYNTH_SK_TOKEN,
    SYNTH_AWS_KEY,
    SYNTH_JWT,
    "Sup3rS3cr3tPass",
    "eyTokenValueThatIsDefinitelyLongEnough999",
    SYNTH_EMAIL,
    SYNTH_PHONE,
    SYNTH_SSN,
    "4532-0151-1283-0366",
    "4532015112830366",
    "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mq",
)


class _FakeHTTPResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body
        self._done = False

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False

    def read(self, size: int = -1) -> bytes:
        if self._done:
            return b""
        self._done = True
        return self._body if size < 0 else self._body[:size]


class _CapturingPrimaryProvider:
    name = "fake-primary"
    model = "fake-model"
    endpoint = "https://example.invalid/v1"

    def __init__(self, reply: str = '{"summary":"ok","comments":[]}') -> None:
        self.requests: list[ProviderRequest] = []
        self._reply = reply

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.requests.append(request)
        return ProviderResponse(text=self._reply, provider=self.name, model=self.model)


class _CapturingDecisionProvider:
    name = "fake-decision"
    model = "fake-decision-model"
    endpoint = "https://example.invalid/decision"

    def __init__(self) -> None:
        self.requests: list[ReviewDecisionRequest] = []

    def evaluate(
        self, request: ReviewDecisionRequest, execution: DecisionExecution
    ) -> ReviewDecisionResponse:
        self.requests.append(request)
        execution._reserve(request.state, decision_api=True)
        return ReviewDecisionResponse(
            request_sha256=request.digest(),
            provider=request.provider,
            requested_model=request.model,
            actual_model=request.model,
            answers=tuple(
                ReviewDecisionAnswer(name=q.name, choice=q.choices[0])
                for q in request.questions
            ),
        )


@dataclass
class _RaisingSanitizer:
    version: str = "failing-v1"
    policy_id: str = "fail-closed"

    def sanitize(self, text: str, *, session: Any, surface: str) -> SanitizedTextResult:
        raise RuntimeError("boom: secret-must-not-leak")


@dataclass
class _CustomPrefixSanitizer:
    marker: str
    version: str = "daybreak-local-v1"
    policy_id: str = "daybreak-policy-v1"

    def sanitize(self, text: str, *, session: Any, surface: str) -> SanitizedTextResult:
        if self.marker not in text:
            return SanitizedTextResult(text=text)
        replaced = text.replace(self.marker, "<DB_REDACTED_001>")
        return SanitizedTextResult(
            text=replaced,
            categories=("daybreak_secret",),
            replacement_count=1,
            outcome="sanitized",
        )


def _assert_no_sensitive(payload: str | bytes) -> None:
    text = payload.decode("utf-8") if isinstance(payload, bytes) else payload
    for needle in ALL_SYNTH_SENSITIVE:
        assert needle not in text, f"sensitive value leaked: {needle[:12]}..."


def test_public_diagnostic_includes_sanitization_unavailable() -> None:
    assert "sanitization_unavailable" in PUBLIC_DIAGNOSTICS


def test_all_surfaces_sanitize_synthetic_secrets_and_pii() -> None:
    sample = (
        f"token={SYNTH_GH_TOKEN}\n"
        f"openai={SYNTH_SK_TOKEN}\n"
        f"aws={SYNTH_AWS_KEY}\n"
        f"jwt={SYNTH_JWT}\n"
        f"db={SYNTH_CRED_URL}\n"
        f"Authorization: {SYNTH_BEARER}\n"
        f"email={SYNTH_EMAIL}\n"
        f"phone={SYNTH_PHONE}\n"
        f"ssn={SYNTH_SSN}\n"
        f"card={SYNTH_CARD}\n"
        f"{SYNTH_PEM}\n"
    )
    for surface in sorted(SANITIZATION_SURFACES):
        sanitized, prov = sanitize_text(sample, surface=surface)
        _assert_no_sensitive(sanitized)
        assert prov.surface == surface
        assert prov.sanitizer_version == SANITIZER_VERSION
        assert prov.policy_id == DEFAULT_SANITIZER_POLICY
        assert prov.outcome in {"sanitized", "field_replaced"}
        assert prov.original_context_sha256 != prov.sanitized_context_sha256
        assert prov.replacement_count > 0
        assert "limitations" in prov.limitations_notice.lower()
        # Non-sensitive provenance must never carry original values.
        _assert_no_sensitive(json.dumps(prov.to_dict()))


def test_task_scoped_placeholder_consistency_and_isolation() -> None:
    with sanitization_scope(task_id="task-alpha", surface="primary_review") as s1:
        t1, _ = sanitize_text(
            f"owner {SYNTH_EMAIL} token {SYNTH_GH_TOKEN}", surface="primary_review"
        )
        t2, _ = sanitize_text(
            f"again {SYNTH_EMAIL} and {SYNTH_GH_TOKEN}", surface="decision"
        )
        assert t1.split()[1] == t2.split()[1]
        assert t1.split()[3] == t2.split()[3]
        assert s1.placeholder_for(
            "email", "other@synthetic.example"
        ) != s1.placeholder_for("email", SYNTH_EMAIL)
    with sanitization_scope(task_id="task-beta", surface="primary_review"):
        t3, _ = sanitize_text(f"other task {SYNTH_SK_TOKEN}", surface="primary_review")
        # Independent session starts at _001.
        assert "<RS_TOKEN_001>" in t3


def test_pem_in_unified_diff_preserves_line_count_and_prefixes() -> None:
    diff_lines = [
        "@@ -1,5 +1,5 @@",
        " # config",
        "+-----BEGIN RSA PRIVATE KEY-----",
        "+MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mq",
        "+K8e3h5j6l7m8n9o0p1q2r3s4t5u6v7w8x9y0z1a2b3c4d5e6f7",
        "+-----END RSA PRIVATE KEY-----",
        " # end",
    ]
    raw = "\n".join(diff_lines) + "\n"
    sanitized, prov = sanitize_text(raw, surface="primary_review")
    out_lines = sanitized.splitlines()
    assert len(out_lines) == len(diff_lines)
    assert out_lines[0] == diff_lines[0]
    assert out_lines[1] == diff_lines[1]
    assert out_lines[-1] == diff_lines[-1]
    for line in out_lines[2:6]:
        assert line.startswith("+<RS_KEY_")
    assert "private_key" in prov.categories_detected
    _assert_no_sensitive(sanitized)


def test_clean_inputs_are_byte_identical_and_preserve_anti_false_positives() -> None:
    sha1 = "a" * 40
    sha256 = "b" * 64
    uuid = "550e8400-e29b-41d4-a716-446655440000"
    clean = (
        f"commit {sha1}\n"
        f"digest {sha256}\n"
        f"id {uuid}\n"
        "time 2026-12-25T06:21:19Z\n"
        "version 0.9.11\n"
        "loopback http://127.0.0.1:11434/api and [::1]:8080\n"
        "repo owner/repo-name\n"
        "git git@github.com:owner/repo.git\n"
        "@pytest.mark.parametrize\n"
        "@reviewsensei please check\n"
        "port=8080 line=42\n"
        "password: str\n"
        "existing <RS_TOKEN_001> placeholder\n"
        "token_count=123 max_tokens=2048\n"
    )
    sanitized, prov = sanitize_text(clean, surface="primary_review")
    assert sanitized == clean
    assert prov.outcome == "clean"
    assert prov.replacement_count == 0
    assert prov.field_replacement_count == 0
    assert prov.original_context_sha256 == prov.sanitized_context_sha256


def test_whole_field_json_replacement_and_decision_request_roundtrip() -> None:
    state = json.dumps(
        {
            "summary": f"See {SYNTH_EMAIL}",
            "credentials": {
                "api_key": "unisolatable-custom-value-xyz",
                "connection_string": SYNTH_CRED_URL,
                "secret_blob": "opaque-multiline-blob",
            },
            "token_count": 42,
        }
    )
    question = ReviewDecisionQuestion(
        name="evidence_check",
        subject="finding_one",
        description=f"Check {SYNTH_EMAIL}",
        choices=("supported", "unsupported"),
    )
    req = ReviewDecisionRequest(
        state=state,
        questions=(question,),
        provider="fake-decision",
        model="fake-decision-model",
    )
    sanitized_req, prov = sanitize_decision_request(req)
    assert prov.outcome == "field_replaced"
    assert "sensitive_field" in prov.categories_detected
    parsed = json.loads(sanitized_req.state)
    assert parsed["credentials"]["api_key"].startswith("<RS_FIELD_")
    assert parsed["credentials"]["connection_string"].startswith("<RS_FIELD_")
    assert parsed["credentials"]["secret_blob"].startswith("<RS_FIELD_")
    assert parsed["token_count"] == 42
    assert SYNTH_EMAIL not in parsed["summary"]
    assert SYNTH_EMAIL not in sanitized_req.questions[0].description

    # Clean decision request is returned unchanged.
    clean_req = ReviewDecisionRequest(
        state='{"ok":true,"token_count":5}',
        questions=(
            ReviewDecisionQuestion(
                name="check",
                subject="item",
                description="Check item",
                choices=("yes", "no"),
            ),
        ),
        provider="fake-decision",
        model="fake-decision-model",
    )
    same, clean_prov = sanitize_decision_request(clean_req)
    assert same is clean_req
    assert clean_prov.outcome == "clean"


def test_dispatch_decision_validates_sanitized_and_rebinds_digest() -> None:
    provider = _CapturingDecisionProvider()
    req = ReviewDecisionRequest(
        state=json.dumps({"note": f"user={SYNTH_EMAIL}", "api_key": "secret-val-9876"}),
        questions=(
            ReviewDecisionQuestion(
                name="check",
                subject="item",
                description="Assess item",
                choices=("yes", "no"),
            ),
        ),
        provider=provider.name,
        model=provider.model,
    )
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    settings = DecisionConfiguration(
        enabled=True,
        provider=provider.name,
        model=provider.model,
        base_url="https://example.invalid/decision",
        allow_remote=True,
        api_key_env="FAKE_DECISION_KEY",
    )
    work = DecisionExecution(tracker=tracker, settings=settings, total_call_limit=4)
    response = dispatch_decision(provider, req, work)
    # Caller validates against original request seamlessly.
    response.validate(req)
    assert len(provider.requests) == 1
    sent = provider.requests[0]
    assert sent.digest() != req.digest()
    assert SYNTH_EMAIL not in sent.state
    assert "secret-val-9876" not in sent.state


def test_exact_outgoing_wire_bytes_across_all_adapters(
    caplog: pytest.LogCaptureFixture,
) -> None:
    prompt = f"Review diff:\n+token={SYNTH_GH_TOKEN}\n+email={SYNTH_EMAIL}\n+card={SYNTH_CARD}\n"
    req = ProviderRequest(prompt=prompt)
    caplog.set_level(logging.DEBUG)

    captured_ollama: list[Request] = []

    def ollama_opener(
        http_req: Request, timeout: float = 30, context: Any = None
    ) -> _FakeHTTPResponse:
        captured_ollama.append(http_req)
        return _FakeHTTPResponse(
            json.dumps({"response": '{"summary":"ok","comments":[]}'}).encode()
        )

    ollama = OllamaProvider(model="qwen3.5:4b", opener=ollama_opener)
    with sanitization_scope(task_id="wire-ollama", surface="primary_review"):
        ollama.complete(req)
    assert captured_ollama
    _assert_no_sensitive(captured_ollama[0].data or b"")

    captured_openai: list[Request] = []

    def openai_opener(
        http_req: Request, timeout: float = 30, context: Any = None
    ) -> _FakeHTTPResponse:
        captured_openai.append(http_req)
        body = json.dumps(
            {"choices": [{"message": {"content": '{"summary":"ok","comments":[]}'}}]}
        ).encode()
        return _FakeHTTPResponse(body)

    openai = OpenAICompatibleProvider(
        base_url="https://api.openai.com/v1",
        model="gpt-4o-mini",
        api_key="synthetic-key",
        opener=openai_opener,
    )
    with sanitization_scope(task_id="wire-openai", surface="primary_review"):
        openai.complete(req)
    assert captured_openai
    _assert_no_sensitive(captured_openai[0].data or b"")

    captured_or: list[Request] = []

    def or_opener(
        http_req: Request, timeout: float = 30, context: Any = None
    ) -> _FakeHTTPResponse:
        captured_or.append(http_req)
        body = json.dumps(
            {"choices": [{"message": {"content": '{"summary":"ok","comments":[]}'}}]}
        ).encode()
        return _FakeHTTPResponse(body)

    openrouter = OpenRouterProvider(
        model="openai/gpt-4o-mini",
        api_key="synthetic-or-key",
        routing_policy=OpenRouterRoutingPolicy(upstream_provider="openai"),
        _test_opener=or_opener,
    )
    with sanitization_scope(task_id="wire-openrouter", surface="primary_review"):
        openrouter.complete(req)
    assert captured_or
    _assert_no_sensitive(captured_or[0].data or b"")

    gemini = GeminiProvider(model="gemini-3.8-flash", api_key="synthetic-gemini-key")
    encoded_gemini = encode_primary(gemini, req)
    assert encoded_gemini is not None
    _assert_no_sensitive(encoded_gemini.body)

    dec_settings = DecisionConfiguration(
        enabled=True,
        provider="gemini",
        model="gemini-2.5-flash",
        allow_remote=True,
        api_key_env="GEMINI_API_KEY",
    )
    gemini_dec = GeminiDecisionProvider(dec_settings, key="synthetic-gemini-key")
    dec_req = ReviewDecisionRequest(
        state=json.dumps(
            {"diff": f"+{SYNTH_GH_TOKEN}\n+{SYNTH_EMAIL}", "secret": "raw-val-123"}
        ),
        questions=(
            ReviewDecisionQuestion(
                name="check", subject="item", description="Check", choices=("yes", "no")
            ),
        ),
        provider="gemini",
        model="gemini-2.5-flash",
    )
    encoded_dec = encode_decision(gemini_dec, dec_req)
    assert encoded_dec is not None
    _assert_no_sensitive(encoded_dec.body)

    # Zero original sensitive values in logs.
    _assert_no_sensitive(caplog.text)


def test_fail_closed_when_sanitizer_raises() -> None:
    provider = _CapturingPrimaryProvider()
    dec_provider = _CapturingDecisionProvider()
    req = ProviderRequest(prompt=f"secret={SYNTH_GH_TOKEN}")
    tracker = ResourceBudgetTracker(ResourceBudget.create())

    with sanitization_scope(task_id="fail-1", sanitizer=_RaisingSanitizer()):
        with pytest.raises(RequestHeld) as exc_info:
            dispatch_primary(provider, req, tracker)
        assert exc_info.value.diagnostic == "sanitization_unavailable"
        assert provider.requests == []

        with pytest.raises(SanitizationUnavailableError):
            encode_primary(provider, req)

        dec_req = ReviewDecisionRequest(
            state='{"a":"b"}',
            questions=(
                ReviewDecisionQuestion(
                    name="check",
                    subject="item",
                    description="Check",
                    choices=("yes", "no"),
                ),
            ),
            provider=dec_provider.name,
            model=dec_provider.model,
        )
        work = DecisionExecution(
            tracker=tracker,
            settings=DecisionConfiguration(
                enabled=True,
                provider=dec_provider.name,
                model=dec_provider.model,
                base_url="https://example.invalid/decision",
                allow_remote=True,
                api_key_env="FAKE_DECISION_KEY",
            ),
            total_call_limit=4,
        )
        with pytest.raises(DecisionUnavailable):
            dispatch_decision(dec_provider, dec_req, work)
        assert dec_provider.requests == []


def test_daybreak_sanitizer_composition_cannot_be_bypassed() -> None:
    outer = _CustomPrefixSanitizer(marker="DAYBREAK_INTERNAL_999")
    provider = _CapturingPrimaryProvider()
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    with sanitization_scope(task_id="outer-db", sanitizer=outer):
        # Inner scope without explicit sanitizer must keep outer sanitizer active.
        with sanitization_scope(task_id="outer-db", surface="evidence_followup"):
            req = ProviderRequest(
                prompt=f"custom=DAYBREAK_INTERNAL_999 token={SYNTH_GH_TOKEN}"
            )
            dispatch_primary(provider, req, tracker)
    assert len(provider.requests) == 1
    sent = provider.requests[0].prompt
    assert "DAYBREAK_INTERNAL_999" not in sent
    assert "<DB_REDACTED_001>" in sent
    assert SYNTH_GH_TOKEN not in sent


def test_project_stage_input_strips_unlisted_fields_and_builds_receipt() -> None:
    envelope, prov = project_stage_input(
        stage="decision",
        subject={"repository": "owner/repo", "pull_request": 7},
        payload={
            "allowed_note": f"contact {SYNTH_EMAIL}",
            "forbidden_sentinel": "MUST_BE_STRIPPED_999",
            "api_key": "raw-api-key-value",
        },
        allowed_fields=frozenset({"allowed_note", "api_key"}),
        upstream=[{"stage": "primary_review", "digest": "a" * 64}],
        surface="decision",
    )
    assert "forbidden_sentinel" not in envelope["payload"]
    assert "MUST_BE_STRIPPED_999" not in json.dumps(envelope)
    _assert_no_sensitive(json.dumps(envelope))
    assert envelope["payload"]["api_key"].startswith("<RS_FIELD_")
    assert len(envelope["request_digest"]) == 64

    receipt = build_stage_receipt(
        stage="decision",
        operation_id="op-1",
        attempt_id="att-1",
        requested_route={"provider": "fake", "model": "fake-m"},
        observed_route=None,
        method_version="m-1",
        prompt_version="p-1",
        input_digest=envelope["request_digest"],
        output_digest="c" * 64,
        predecessor_digests=("a" * 64,),
        provenance=prov,
        calls=1,
        usage=None,
        cost=None,
        status="completed",
        limitations=("heuristic-only",),
    )
    assert receipt["schema"] == STAGE_RECEIPT_SCHEMA
    assert receipt["requested_route"] == "fake:fake-m"
    assert receipt["observed_route"] == "unknown"
    assert receipt["usage"] is None
    assert receipt["sanitizer"]["mode"] == "field_replaced"
    assert receipt["sanitizer"]["policy_version"] == SANITIZER_VERSION
    from review_sensei.schemas import validate_public_document

    validate_public_document(receipt, "stage-receipt-1.0")
    assert receipt["cost"] is None
    _assert_no_sensitive(json.dumps(receipt))


def test_service_conversation_reassessment_evaluation_and_verify_primary() -> None:
    # ReviewService with retry + instructions + diff
    provider = _CapturingPrimaryProvider(reply='{"summary":"ok","comments":[]}')
    service = ReviewService(provider=provider)
    run = service.run(
        ReviewRequest(
            repository="owner/repo",
            pull_request_number=1,
            base_sha="a" * 40,
            head_sha="b" * 40,
            diff=f"diff --git a/app.py b/app.py\n--- /dev/null\n+++ b/app.py\n@@ -0,0 +1 @@\n+x = '{SYNTH_GH_TOKEN}'\n",
            instructions=f"Contact {SYNTH_EMAIL} for questions",
        )
    )
    assert provider.requests
    _assert_no_sensitive(provider.requests[0].prompt)
    assert run.sanitization_provenance
    _assert_no_sensitive(json.dumps(run.sanitization_provenance))

    # ConversationService
    conv_provider = _CapturingPrimaryProvider(reply='{"body":"thanks","resolve":false}')
    conv = ConversationService(conv_provider)
    conv.reply(
        ConversationContext(
            pull_request_number=1,
            base_sha="a" * 40,
            head_sha="b" * 40,
            messages=(
                ConversationMessage(
                    author="reviewer",
                    body=f"Can you check {SYNTH_EMAIL} and {SYNTH_SK_TOKEN}?",
                    created_at="2026-12-25T06:00:00Z",
                ),
            ),
            diff_context=f"path=app.py\n+token='{SYNTH_GH_TOKEN}'\n",
        )
    )
    assert conv_provider.requests
    _assert_no_sensitive(conv_provider.requests[0].prompt)

    # HumanAssessmentService
    ha_provider = _CapturingPrimaryProvider(
        reply=json.dumps(
            {
                "body": "checked",
                "assessments": [
                    {
                        "fingerprint": "d" * 64,
                        "decision": "unresolved",
                        "rationale": "pending",
                        "human_evidence": "",
                        "diff_evidence": "",
                    }
                ],
            }
        )
    )
    pending = PendingHumanReview(
        base_sha="a" * 40,
        findings=(
            HumanReviewFinding(
                fingerprint="d" * 64,
                path="app.py",
                body=f"Issue mentioning {SYNTH_EMAIL}",
            ),
        ),
    )
    HumanAssessmentService(ha_provider).reply(
        context=ConversationContext(
            pull_request_number=1,
            base_sha="a" * 40,
            head_sha="b" * 40,
            diff_context=f"path=app.py\n+secret='{SYNTH_GH_TOKEN}'\n",
        ),
        pending=pending,
        source_body=f"Reply from {SYNTH_PHONE}",
    )
    assert ha_provider.requests
    _assert_no_sensitive(ha_provider.requests[0].prompt)

    # MeasuredProvider
    eval_inner = _CapturingPrimaryProvider()
    measured = MeasuredProvider(eval_inner)
    measured.complete(ProviderRequest(prompt=f"eval {SYNTH_AWS_KEY} {SYNTH_SSN}"))
    assert eval_inner.requests
    _assert_no_sensitive(eval_inner.requests[0].prompt)

    # verify_primary
    vp = _CapturingPrimaryProvider(reply='{"ok":true}')
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    work = DecisionExecution(
        tracker=tracker,
        settings=DecisionConfiguration(
            enabled=True,
            provider="fake-decision",
            model="fake-decision-model",
            base_url="https://example.invalid/decision",
            allow_remote=True,
            api_key_env="FAKE_DECISION_KEY",
        ),
        total_call_limit=4,
    )
    verify_primary(vp, ProviderRequest(prompt=f"verify {SYNTH_JWT}"), work)
    assert vp.requests
    _assert_no_sensitive(vp.requests[0].prompt)

    # pack_primary + dispatch_primary roundtrip with secrets stays wire-identical
    p2 = _CapturingPrimaryProvider()
    p2_req = ProviderRequest(prompt=f"batch {SYNTH_GH_TOKEN}")
    plan = pack_primary(p2, p2_req)
    dispatch_primary(
        p2, p2_req, ResourceBudgetTracker(ResourceBudget.create()), plan=plan
    )
    assert p2.requests
    _assert_no_sensitive(p2.requests[0].prompt)


def test_autofix_admission_sanitizes_behavior_and_preserves_identities() -> None:
    scope = RepairScope(
        repository="owner/repo",
        repository_id=123,
        pull_request=4,
        head_sha="1" * 40,
        review_id=99,
        result_sha256="2" * 64,
        finding_id="3" * 64,
        path="app.py",
        reads=("tests/test_app.py",),
        behavior=f"Fix auth leak for {SYNTH_EMAIL} using {SYNTH_GH_TOKEN}",
        oracle_sha256="4" * 64,
        expires_at=2_000_000_000,
        diff_sha256="5" * 64,
        policy_commit_sha="6" * 40,
        policy_file_sha256="7" * 64,
        review_policy_sha256="8" * 64,
        review_configuration_sha256="9" * 64,
        enabled=True,
        mode="propose",
    )
    admission = Admission(
        scope=scope,
        head_ref="feat/fix",
        base_sha="a" * 40,
        merge_base_sha="a" * 40,
        tree_sha="b" * 40,
        evidence_sha256="c" * 64,
        actor_id=42,
        source_id=None,
        source_sha256="d" * 64,
        files=(
            ("app.py", "100644", "e" * 40),
            ("tests/test_app.py", "100644", "f" * 40),
        ),
    )
    route = CodeIdentity(provider="codex", model="gpt-5", configuration_sha256="0" * 64)
    doc = admission.request(route, now=1_000_000_000)
    _assert_no_sensitive(doc["behavior"])
    assert doc["repository"] == "owner/repo"
    assert doc["head_sha"] == "1" * 40
    assert doc["base_sha"] == "a" * 40
    assert doc["diff_sha256"] == "5" * 64
    assert doc["finding_id"] == "3" * 64
    assert doc["policy_sha256"] == scope.policy_digest()


def test_sanitization_linear_time_on_large_adversarial_inputs() -> None:
    import time

    adversarial = [
        "a" * 500_000,
        "1" * 500_000,
        "http://" + ("a" * 200_000) + "@" + ("b" * 200_000),
        "a://b:c " * 50_000 + "@",
        "-----BEGIN RSA PRIVATE KEY-----" * 1_000 + "A" * 200_000,
        "secret = " + "x" * 300_000,
        "Bearer " + "y" * 300_000,
        "a." * 50_000 + "@example.com",
    ]
    start = time.perf_counter()
    for payload in adversarial:
        sanitize_text(payload, surface="primary_review")
    elapsed = time.perf_counter() - start
    assert elapsed < 5.0, f"sanitization took too long: {elapsed:.2f}s"
