"""EN-R3 (#965): Native authorization fence for HTTP Review and Decision dispatch.

Covers every acceptance criterion of review-sensei#965 using isolated synthetic
fixtures and offline/loopback transports only:
- AC1: outbound_privacy_scope bound to task & policy, confirmed destination,
  exact screened request, AdaptedDispatch, DispatchJournal, DispatchGrantFence,
  and immediate pre-send revocation recheck for both Review and Decision.
- AC2: Separate permitted synthetic HTTP Review and HTTP Decision dispatches
  through the production paths, distinct intent digests, reservations, usage
  attribution (including failed attempts), and strict non-reuse across routes.
- AC3: Late mutation of final serialized field, attachment/tool injection,
  destination, opener, or grant between preparation and send stops at the exact
  boundary with zero sends; private canaries refused in responses and outward
  rendered artifacts before write/publication.
- AC4: Protected native CLI, opaque callback, unsupported tool, unverified
  writer, autofix publisher, and hosted/transactional paths lacking required
  checks refuse without downgrade or automatic publication; held-path inventory.
- AC5: Read-only audit, snapshot preview, and transport inspection cannot
  approve, submit, or publish a review; parallel tasks keep independent
  journals, privacy scopes, fences, and final verifiers.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.error import URLError
from urllib.request import Request

import pytest

from review_sensei import cli
from review_sensei.architecture_audit.contract import digest as audit_digest
from review_sensei.architecture_audit.impact import audit_impact, native_impact
from review_sensei.architecture_audit.inventory import inventory
from review_sensei.autofix.publish import PublisherEnrollment, _invoke_authenticated
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_diagnostics import DecisionUnavailable
from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ReviewInputError
from review_sensei.execution_ledger import observe_execution_effects
from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
from review_sensei.models import ProviderRequest, ProviderResponse
from review_sensei.outbound_privacy import (
    HELD_HOSTED_AND_PUBLICATION_PATHS,
    OutboundPrivacyRefused,
    outbound_privacy_scope,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import (
    capture_provider_usage,
    reconcile_dispatch_usage,
    usage_receipt,
)
from review_sensei.providers import decision as decision_mod
from review_sensei.providers import native_cli
from review_sensei.providers.decision import (
    OllamaCloudDecisionProvider,
    OllamaDecisionProvider,
    OpenAIDecisionProvider,
    OpenRouterDecisionProvider,
)
from review_sensei.providers.gemini_decision import GeminiDecisionProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.ollama_cli import OllamaCLIDecisionProvider
from review_sensei.recovery_authority import Access, AuthorityRefusal, Funding
from review_sensei.request_packing import (
    RequestHeld,
    decision_adapter,
    decision_intent_digest,
    dispatch_decision,
    dispatch_primary,
    observes_provider_transport,
    pack_decision,
    pack_primary,
    primary_intent_digest,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
)
from review_sensei.transport_intent import (
    AdaptedDispatch,
    DispatchGrant,
    DispatchGrantFence,
    DispatchJournal,
)
from review_sensei.workspace_checkpoint.local_session import (
    prepare_native_evidence_binding,
)
from review_sensei.workspace_checkpoint.timeline import inspect_native_dispatch
from review_sensei.writer_containment import (
    LIVE_CANONICAL_CUTOVER_ENABLED,
    ContainedForwardingCoordinator,
    WireDispatchOutcome,
    WriterContainmentPosture,
)
from tests.core.test_native_cli_provider import _binding
from tests.support.synthetic_knowledge import commit, encode, fact, init, projection

pytestmark = pytest.mark.skipif(
    os.name != "posix",
    reason="native dispatch journals require POSIX ownership and modes",
)

TASK_A = "a" * 64
TASK_B = "b" * 64
REVIEW_REQ_ID = "1" * 64
DECISION_REQ_ID = "2" * 64
CANARY = "synthetic-canary-Obsidian"
EMAIL_CANARY = "en-r3-canary@synthetic.example"
POLICY = ("en-r3-privacy-policy", 1)
REVIEW_JSON = '{"summary":"Synthetic review ok","comments":[]}'
DECISION_ANSWERS_JSON = '{"verify_finding":"uncertain"}'


class _PrivacyBackend:
    """Task-local synthetic privacy double with isolated pseudonym state."""

    def __init__(self, label: str = "task", *, mutate=None, verify=None) -> None:
        self.label = label
        self.mutate = mutate
        self.verify = verify
        self.mapping: dict[str, str] = {}
        self.surfaces: list[str] = []

    @contextmanager
    def session(self):
        try:
            yield self
        finally:
            self.mapping.clear()

    def sanitize(self, packet, *, native_action: str):
        assert native_action == "continue"

        def mask(value):
            if isinstance(value, dict):
                return {k: mask(v) for k, v in value.items()}
            if isinstance(value, list):
                return [mask(v) for v in value]
            if isinstance(value, str) and CANARY in value:
                alias = self.mapping.setdefault(
                    CANARY, f"<redacted-{self.label}-{len(self.mapping) + 1}>"
                )
                return value.replace(CANARY, alias)
            return value

        projected = mask(packet)
        return self.mutate(projected) if self.mutate is not None else projected

    def require_clean(self, packet, *, policy, native_action: str):
        assert policy is POLICY
        assert native_action == "continue"
        self.surfaces.append(str(packet["surface"]))
        serialized = json.dumps(packet)
        if CANARY in serialized or EMAIL_CANARY in serialized:
            raise ValueError("private canary detected in outbound surface")
        if self.verify is not None:
            self.verify(packet)

    def scope(
        self,
        *endpoints: str,
        grant=lambda _: True,
        combined_send_is_current=None,
    ):
        return outbound_privacy_scope(
            self.session(),
            require_clean=self.require_clean,
            destinations=endpoints,
            grant_is_current=grant,
            policy=POLICY,
            combined_send_is_current=combined_send_is_current,
        )


class _HTTPDouble:
    """In-memory deterministic HTTP responder double."""

    def __init__(self, response_factory) -> None:
        self.response_factory = response_factory
        self.requests: list[Request] = []
        self.fail_transport = False

    def __call__(self, request: Request, *, timeout: float, context=None):
        assert timeout > 0
        self.requests.append(request)
        if self.fail_transport:
            raise URLError("synthetic transport loss")
        payload = (
            self.response_factory(request)
            if callable(self.response_factory)
            else self.response_factory
        )
        stream = io.BytesIO(json.dumps(payload).encode("utf-8"))
        stream.status = 200  # type: ignore[attr-defined]
        return stream


class _LoopbackOllamaServer:
    """Real loopback HTTP server handling both Review and Decision /api/generate calls."""

    def __init__(self) -> None:
        self.requests: list[dict[str, object]] = []
        self.next_status = 200
        self.next_response_body: dict[str, object] | None = None
        self.drop_connection = False
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/api"

    def __enter__(self) -> _LoopbackOllamaServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                body = json.loads(raw.decode("utf-8"))
                with outer._lock:
                    outer.requests.append({"path": self.path, "body": body})
                    drop = outer.drop_connection
                    status = outer.next_status
                    override = outer.next_response_body
                    outer.drop_connection = False
                    outer.next_status = 200
                    outer.next_response_body = None
                if drop:
                    self.connection.close()
                    return
                if override is not None:
                    payload = override
                elif isinstance(body.get("format"), dict):
                    payload = {
                        "model": body.get("model"),
                        "done": True,
                        "done_reason": "stop",
                        "response": DECISION_ANSWERS_JSON,
                        "prompt_eval_count": 19,
                        "eval_count": 6,
                    }
                else:
                    payload = {
                        "model": body.get("model"),
                        "done": True,
                        "done_reason": "stop",
                        "response": REVIEW_JSON,
                        "prompt_eval_count": 23,
                        "eval_count": 9,
                    }
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: object) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


def _journal(
    tmp_path: Path, name: str = "native", *, task: str = TASK_A
) -> DispatchJournal:
    root = tmp_path / name
    root.mkdir(mode=0o700, exist_ok=True)
    return DispatchJournal.create(
        root / "dispatch.sqlite",
        task=task,
        max_calls=8,
        max_input_bytes=128_000,
        max_output_bytes=128_000,
    )


def _decision_settings(
    base_url: str | None = "http://127.0.0.1:11434/api",
    *,
    provider: str = "ollama",
    model: str = "synthetic:1",
    allow_remote: bool = False,
    api_key_env: str | None = None,
    upstream_provider: str | None = None,
) -> DecisionConfiguration:
    return DecisionConfiguration(
        enabled=True,
        provider=provider,
        model=model,
        base_url=base_url,
        allow_remote=allow_remote,
        api_key_env=api_key_env,
        upstream_provider=upstream_provider,
    )


def _decision_request(
    settings: DecisionConfiguration,
    *,
    state_obj: dict[str, object] | None = None,
) -> ReviewDecisionRequest:
    return ReviewDecisionRequest(
        provider=settings.provider or "ollama",
        model=settings.model or "synthetic:1",
        state=json.dumps(
            state_obj
            if state_obj is not None
            else {"finding": f"Check value {CANARY}", "email": EMAIL_CANARY},
            sort_keys=True,
        ),
        questions=(
            ReviewDecisionQuestion(
                name="verify_finding",
                subject="finding_1",
                description=f"Evaluate {CANARY} carefully",
                choices=("confirmed", "false_positive", "uncertain"),
            ),
        ),
    )


def _prepare_review(
    provider: OllamaProvider,
    journal: DispatchJournal,
    *,
    task: str = TASK_A,
    request_id: str = REVIEW_REQ_ID,
    attempt: int = 1,
    prompt: str | None = None,
    current=lambda _: True,
) -> tuple[ProviderRequest, object, AdaptedDispatch]:
    req = ProviderRequest(
        prompt or f"Review synthetic diff with {CANARY} and {EMAIL_CANARY}",
        max_response_bytes=1024,
    )
    route = TransportRequest(
        provider.name,
        provider.model or "synthetic:1",
        "api",
        "local-loopback",
        "operator",
        required=("complete-text",),
    )
    policy = NativeTransportPolicy(
        route, provider.endpoint, frozenset({"complete-text"})
    )
    plan = pack_primary(provider, req, require_wire=True)
    grant = DispatchGrant(
        journal.identity,
        task,
        "primary",
        request_id,
        attempt,
        policy.resolve(route),
        primary_intent_digest(provider, req, plan),
        req.max_response_bytes,
    )
    adapted = AdaptedDispatch(
        policy, route, grant, journal, current, fence=DispatchGrantFence(grant)
    )
    return req, plan, adapted


def _prepare_decision(
    provider,
    settings: DecisionConfiguration,
    journal: DispatchJournal,
    work: DecisionExecution,
    *,
    task: str = TASK_A,
    request_id: str = DECISION_REQ_ID,
    attempt: int = 1,
    state_obj: dict[str, object] | None = None,
    current=lambda _: True,
    options: tuple[tuple[str, str | int | bool], ...] = (),
) -> tuple[ReviewDecisionRequest, object, AdaptedDispatch]:
    req = _decision_request(settings, state_obj=state_obj)
    route = TransportRequest(
        provider.name,
        provider.model,
        "api",
        "local-loopback",
        "operator",
        options=options,
        required=("decision",),
    )
    policy = NativeTransportPolicy(route, provider.endpoint, frozenset({"decision"}))
    plan = pack_decision(
        provider, req, window=work.remaining_input_bytes(), require_wire=True
    )
    max_out = work.remaining_response_bytes()
    grant = DispatchGrant(
        journal.identity,
        task,
        "decision",
        request_id,
        attempt,
        policy.resolve(route),
        decision_intent_digest(provider, req, plan, max_output_bytes=max_out),
        max_out,
    )
    adapted = AdaptedDispatch(
        policy, route, grant, journal, current, fence=DispatchGrantFence(grant)
    )
    return req, plan, adapted


# ---------------------------------------------------------------------------
# AC1 + AC2: Protected HTTP Review & Decision through loopback production path
# ---------------------------------------------------------------------------


def test_en_r3_review_and_decision_loopback_distinct_intent_usage_and_no_reuse(
    tmp_path: Path,
):
    """AC1+AC2: Both HTTP Review and Decision run via production loopback with distinct
    intents, reservations, usage receipts, failed-attempt attribution, and zero reuse."""
    with _LoopbackOllamaServer() as server:
        review_provider = OllamaProvider(model="synthetic:1", base_url=server.base_url)
        dec_settings = _decision_settings(base_url=server.base_url)
        decision_provider = OllamaDecisionProvider(dec_settings)
        journal = _journal(tmp_path, "shared-task")
        tracker = ResourceBudgetTracker(ResourceBudget.create())
        work = DecisionExecution(tracker, dec_settings, total_call_limit=5)

        authorized_decisions: list[tuple[str, str, str]] = []
        active_grants: dict[str, DispatchGrant] = {}

        def combined_send(endpoint: str, grant: DispatchGrant) -> bool:
            expected = active_grants.get(grant.stage)
            ok = expected is not None and grant == expected
            authorized_decisions.append((grant.stage, endpoint, grant.binding))
            return ok

        backend = _PrivacyBackend("loopback")
        with backend.scope(
            review_provider.endpoint,
            decision_provider.endpoint,
            combined_send_is_current=combined_send,
        ):
            # 1. Permitted synthetic HTTP Review
            rev_req, rev_plan, rev_adapted = _prepare_review(review_provider, journal)
            active_grants["primary"] = rev_adapted.grant
            with capture_provider_usage() as rev_usage:
                rev_resp = dispatch_primary(
                    review_provider,
                    rev_req,
                    tracker,
                    plan=rev_plan,
                    adapted=rev_adapted,
                )
            assert rev_resp.text == REVIEW_JSON
            rev_state, rev_receipt_raw = journal.observe(rev_adapted.grant)
            assert rev_state == "response_received" and rev_receipt_raw is not None
            rev_obs = rev_usage.snapshot()[0]
            assert rev_obs.tokens is not None
            assert rev_obs.tokens.prompt_tokens == 23
            assert rev_obs.tokens.completion_tokens == 9

            # 2. Separate permitted synthetic HTTP Decision
            dec_req, dec_plan, dec_adapted = _prepare_decision(
                decision_provider, dec_settings, journal, work
            )
            active_grants["decision"] = dec_adapted.grant
            with capture_provider_usage() as dec_usage:
                dec_resp = dispatch_decision(
                    decision_provider,
                    dec_req,
                    work,
                    plan=dec_plan,
                    adapted=dec_adapted,
                )
            assert dec_resp.answers[0].choice == "uncertain"
            dec_state, dec_receipt_raw = journal.observe(dec_adapted.grant)
            assert dec_state == "response_received" and dec_receipt_raw is not None
            dec_obs = dec_usage.snapshot()[0]
            assert dec_obs.tokens is not None
            assert dec_obs.tokens.prompt_tokens == 19
            assert dec_obs.tokens.completion_tokens == 6

            # Distinct intents, bindings, and usage attribution
            assert rev_adapted.grant.packet_digest != dec_adapted.grant.packet_digest
            assert rev_adapted.grant.binding != dec_adapted.grant.binding
            assert rev_adapted.grant.stage == "primary"
            assert dec_adapted.grant.stage == "decision"
            rev_receipt = usage_receipt(
                rev_obs,
                task=TASK_A,
                request=REVIEW_REQ_ID,
                attempt=1,
                stage="primary",
                provider="ollama",
                grant_binding=rev_adapted.grant.binding,
            )
            dec_receipt = usage_receipt(
                dec_obs,
                task=TASK_A,
                request=DECISION_REQ_ID,
                attempt=1,
                stage="decision",
                provider="ollama",
                grant_binding=dec_adapted.grant.binding,
            )
            assert json.loads(rev_receipt_raw) == json.loads(rev_receipt.to_json())
            assert json.loads(dec_receipt_raw) == json.loads(dec_receipt.to_json())
            assert len(reconcile_dispatch_usage([rev_receipt, dec_receipt])) == 2

            # Never reuse Review approval for Decision or Decision approval for Review
            _, fresh_dec_plan, _ = _prepare_decision(
                decision_provider, dec_settings, journal, work, attempt=2
            )
            with pytest.raises(ReviewInputError, match="transport_grant_changed"):
                dispatch_decision(
                    decision_provider,
                    dec_req,
                    work,
                    plan=fresh_dec_plan,
                    adapted=rev_adapted,
                )
            _, fresh_rev_plan, _ = _prepare_review(review_provider, journal, attempt=2)
            with pytest.raises(ReviewInputError, match="transport_grant_changed"):
                dispatch_primary(
                    review_provider,
                    rev_req,
                    tracker,
                    plan=fresh_rev_plan,
                    adapted=dec_adapted,
                )

            # 3. Failed Decision attempt (lost transport) retains pending reservation
            #    until independent reconciliation and blocks subsequent attempts
            server.drop_connection = True
            fail_req, fail_plan, fail_adapted = _prepare_decision(
                decision_provider, dec_settings, journal, work, attempt=2
            )
            active_grants["decision"] = fail_adapted.grant
            with pytest.raises(DecisionUnavailable):
                dispatch_decision(
                    decision_provider,
                    fail_req,
                    work,
                    plan=fail_plan,
                    adapted=fail_adapted,
                )
            assert journal.observe(fail_adapted.grant) == ("pending", None)
            # Subsequent attempt held while prior failed attempt is unsettled
            next_req, next_plan, next_adapted = _prepare_decision(
                decision_provider, dec_settings, journal, work, attempt=3
            )
            with pytest.raises(ReviewInputError, match="transport_outcome_unsettled"):
                dispatch_decision(
                    decision_provider,
                    next_req,
                    work,
                    plan=next_plan,
                    adapted=next_adapted,
                )

        # Verify wire payloads never leaked any private canary
        assert len(server.requests) == 3
        for wire_req in server.requests:
            serialized = json.dumps(wire_req)
            assert CANARY not in serialized
            assert EMAIL_CANARY not in serialized
        assert [row[0] for row in authorized_decisions] == [
            "primary",
            "decision",
            "decision",
        ]
        assert backend.mapping == {}


@pytest.mark.parametrize("revoke_in_combined", [True, False])
def test_en_r3_decision_revocation_rechecked_immediately_before_send(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, revoke_in_combined: bool
):
    """AC1: Revoking DispatchGrantFence or denying combined_send_is_current right
    before Decision HTTP send stops with zero sends and settles journal as not_sent."""
    dec_settings = _decision_settings()
    http = _HTTPDouble(
        {
            "model": "synthetic:1",
            "done": True,
            "done_reason": "stop",
            "response": DECISION_ANSWERS_JSON,
        }
    )
    monkeypatch.setattr(
        decision_mod, "build_opener", lambda *_: SimpleNamespace(open=http)
    )
    provider = OllamaDecisionProvider(dec_settings)
    journal = _journal(tmp_path, "dec-revoke")
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    work = DecisionExecution(tracker, dec_settings, total_call_limit=4)

    def combined_send(endpoint: str, grant: DispatchGrant) -> bool:
        assert endpoint == provider.endpoint
        if revoke_in_combined:
            adapted.fence.revoke()
            return True
        return False

    with _PrivacyBackend("rev").scope(
        provider.endpoint, combined_send_is_current=combined_send
    ):
        req, plan, adapted = _prepare_decision(provider, dec_settings, journal, work)
        expected_match = (
            "transport_grant_changed"
            if revoke_in_combined
            else "sanitization_unavailable"
        )
        with (
            capture_provider_usage() as usage,
            pytest.raises(ReviewInputError, match=expected_match),
        ):
            dispatch_decision(provider, req, work, plan=plan, adapted=adapted)

    assert http.requests == []
    assert usage.snapshot()[0].state == "not_dispatched"
    assert journal.observe(adapted.grant)[0] == "not_sent"
    assert work.output_reserved == 0
    assert tracker.response_bytes_reserved == 0


def test_en_r3_decision_requires_combined_send_callback_under_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """AC1: Adapted Decision under outbound_privacy_scope refuses without combined_send_is_current."""
    dec_settings = _decision_settings()
    http = _HTTPDouble({"response": DECISION_ANSWERS_JSON})
    monkeypatch.setattr(
        decision_mod, "build_opener", lambda *_: SimpleNamespace(open=http)
    )
    provider = OllamaDecisionProvider(dec_settings)
    journal = _journal(tmp_path, "missing-combined")
    work = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), dec_settings, 3
    )

    with _PrivacyBackend("no-comb").scope(provider.endpoint):
        req, plan, adapted = _prepare_decision(provider, dec_settings, journal, work)
        with pytest.raises(RequestHeld, match="sanitization_unavailable"):
            dispatch_decision(provider, req, work, plan=plan, adapted=adapted)

    assert http.requests == []
    assert journal.observe(adapted.grant) == ("unclaimed", None)


@pytest.mark.parametrize(
    ("provider_name", "model", "endpoint", "cls", "extra_cfg", "options", "response"),
    [
        (
            "openai",
            "gpt-4o-mini",
            "https://api.openai.com/v1",
            OpenAIDecisionProvider,
            {"allow_remote": True, "api_key_env": "OPENAI_API_KEY"},
            (),
            {
                "model": "gpt-4o-mini",
                "answers": [
                    {
                        "type": "choice",
                        "name": "verify_finding",
                        "choice": "uncertain",
                        "confidence": 0.8,
                        "probabilities": [
                            {"value": "confirmed", "probability": 0.1},
                            {"value": "false_positive", "probability": 0.1},
                            {"value": "uncertain", "probability": 0.8},
                        ],
                    }
                ],
                "usage": {"input_tokens": 12, "output_tokens": 4, "total_tokens": 16},
            },
        ),
        (
            "openrouter",
            "openai/gpt-4o-mini",
            "https://openrouter.ai/api/v1",
            OpenRouterDecisionProvider,
            {
                "allow_remote": True,
                "api_key_env": "OPENROUTER_API_KEY",
                "upstream_provider": "openai",
            },
            (("upstream", "openai"),),
            {
                "model": "openai/gpt-4o-mini",
                "provider": "OpenAI",
                "answers": {
                    "verify_finding": {
                        "type": "choice",
                        "choice": "uncertain",
                        "confidence": 0.8,
                        "probabilities": {
                            "confirmed": 0.1,
                            "false_positive": 0.1,
                            "uncertain": 0.8,
                        },
                    }
                },
                "usage": {"input_tokens": 15, "output_tokens": 5, "cost": 0.001},
            },
        ),
        (
            "cloud-ollama",
            "clef",
            "https://ollama.com/v1",
            OllamaCloudDecisionProvider,
            {"allow_remote": True, "api_key_env": "OLLAMA_API_KEY"},
            (),
            {
                "model": "clef",
                "answers": {
                    "verify_finding": {
                        "type": "choice",
                        "choice": "uncertain",
                        "confidence": 0.8,
                        "probabilities": {
                            "confirmed": 0.1,
                            "false_positive": 0.1,
                            "uncertain": 0.8,
                        },
                    }
                },
                "usage": {"input_tokens": 11, "output_tokens": 3},
            },
        ),
        (
            "gemini",
            "gemini-2.5-flash",
            "https://generativelanguage.googleapis.com/v1beta",
            GeminiDecisionProvider,
            {"allow_remote": True, "api_key_env": "GEMINI_API_KEY"},
            (),
            {
                "answers": {
                    "verify_finding": {
                        "type": "choice",
                        "choice": "uncertain",
                        "confidence": 0.8,
                        "probabilities": {
                            "confirmed": 0.1,
                            "false_positive": 0.1,
                            "uncertain": 0.8,
                        },
                    }
                },
                "usage": {"total_input_tokens": 14, "total_output_tokens": 0},
            },
        ),
    ],
)
def test_en_r3_all_http_decision_adapters_supported_through_fence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    provider_name: str,
    model: str,
    endpoint: str,
    cls,
    extra_cfg: dict[str, object],
    options: tuple[tuple[str, str | int | bool], ...],
    response: dict[str, object],
):
    """AC1+AC2: All concrete HTTP Decision adapters pass through the native fence."""
    cfg = _decision_settings(
        base_url=None,
        provider=provider_name,
        model=model,
        **extra_cfg,  # type: ignore[arg-type]
    )
    http = _HTTPDouble(response)
    if cls is GeminiDecisionProvider:
        provider = cls(cfg, key="synthetic-test-key")
        monkeypatch.setattr(provider._api._opener, "open", http)
    else:
        monkeypatch.setattr(
            decision_mod, "build_opener", lambda *_: SimpleNamespace(open=http)
        )
        provider = cls(cfg, key="synthetic-test-key")

    journal = _journal(tmp_path, f"dec-{provider_name}")
    work = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), cfg, total_call_limit=3
    )

    with _PrivacyBackend(provider_name).scope(
        provider.endpoint,
        combined_send_is_current=lambda ep, _g: ep == provider.endpoint,
    ):
        req, plan, adapted = _prepare_decision(
            provider, cfg, journal, work, options=options
        )
        result = dispatch_decision(provider, req, work, plan=plan, adapted=adapted)

    assert result.answers[0].choice == "uncertain"
    assert len(http.requests) == 1
    assert CANARY not in http.requests[0].data.decode("utf-8")
    assert journal.observe(adapted.grant)[0] == "response_received"


# ---------------------------------------------------------------------------
# AC3: Late mutation (field, attachment, destination, opener, grant) & canaries
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutation", "expected_diag"),
    [
        ("field", "request_admission_mismatch"),
        ("destination", "request_admission_mismatch"),
        ("opener", "sanitization_unavailable"),
        ("grant", "transport_grant_changed"),
    ],
)
def test_en_r3_late_mutation_between_prepare_and_send_stops_decision(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
    expected_diag: str,
):
    """AC3: Mutating serialized field, destination, opener, or grant on Decision
    between preparation and send stops at the exact boundary with zero sends."""
    dec_settings = _decision_settings()
    http = _HTTPDouble({"response": DECISION_ANSWERS_JSON})
    monkeypatch.setattr(
        decision_mod, "build_opener", lambda *_: SimpleNamespace(open=http)
    )
    provider = OllamaDecisionProvider(dec_settings)
    journal = _journal(tmp_path, f"mut-{mutation}")
    work = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), dec_settings, 3
    )

    created_requests: list[Request] = []
    real_request = decision_mod.Request

    def capture_request(*args, **kwargs):
        req_obj = real_request(*args, **kwargs)
        created_requests.append(req_obj)
        return req_obj

    monkeypatch.setattr(decision_mod, "Request", capture_request)

    def verify(packet):
        if packet["surface"] != "model_request" or "headers" not in packet:
            return
        if mutation == "field":
            created_requests[-1].data = b'{"model":"synthetic:1","prompt":"tampered"}'
        elif mutation == "destination":
            created_requests[-1].host = "unapproved.invalid"
        elif mutation == "opener":
            provider._opener = http
        elif mutation == "grant":
            adapted.fence.revoke()

    with _PrivacyBackend("mut", verify=verify).scope(
        provider.endpoint,
        combined_send_is_current=lambda ep, _g: ep == provider.endpoint,
    ):
        req, plan, adapted = _prepare_decision(provider, dec_settings, journal, work)
        with pytest.raises(ReviewInputError) as exc_info:
            dispatch_decision(provider, req, work, plan=plan, adapted=adapted)

    assert exc_info.value.diagnostic == expected_diag
    assert http.requests == []
    assert journal.observe(adapted.grant)[0] == "not_sent"


@pytest.mark.parametrize("inject_key", ["attachments", "images", "tools"])
def test_en_r3_attachment_or_tool_injection_refused_before_send(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, inject_key: str
):
    """AC3+AC4: Injected attachment, image, or tool field stops with zero sends."""
    dec_settings = _decision_settings()
    http = _HTTPDouble({"response": DECISION_ANSWERS_JSON})
    monkeypatch.setattr(
        decision_mod, "build_opener", lambda *_: SimpleNamespace(open=http)
    )
    provider = OllamaDecisionProvider(dec_settings)
    work = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), dec_settings, 3
    )

    def mutate(packet):
        packet["body"][inject_key] = ["opaque.bin"]
        return packet

    with _PrivacyBackend("inj", mutate=mutate).scope(
        provider.endpoint,
        combined_send_is_current=lambda ep, _g: ep == provider.endpoint,
    ):
        req = _decision_request(dec_settings)
        with pytest.raises(RequestHeld, match="sanitization_unavailable"):
            pack_decision(
                provider, req, window=work.remaining_input_bytes(), require_wire=True
            )

    assert http.requests == []


def test_en_r3_private_canary_in_decision_and_review_responses_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """AC3: Private canaries in Review and Decision responses are refused before release."""
    # 1. Decision response canary
    dec_settings = _decision_settings()
    canary_decision_http = _HTTPDouble(
        {
            "model": "synthetic:1",
            "done": True,
            "done_reason": "stop",
            "response": json.dumps({"verify_finding": "uncertain", "leak": CANARY}),
        }
    )
    monkeypatch.setattr(
        decision_mod,
        "build_opener",
        lambda *_: SimpleNamespace(open=canary_decision_http),
    )
    dec_provider = OllamaDecisionProvider(dec_settings)
    dec_journal = _journal(tmp_path, "canary-dec")
    work = DecisionExecution(
        ResourceBudgetTracker(ResourceBudget.create()), dec_settings, 3
    )
    with _PrivacyBackend("canary-dec").scope(
        dec_provider.endpoint,
        combined_send_is_current=lambda ep, _g: ep == dec_provider.endpoint,
    ):
        req, plan, adapted = _prepare_decision(
            dec_provider, dec_settings, dec_journal, work
        )
        with pytest.raises(DecisionUnavailable, match="privacy verification refused"):
            dispatch_decision(dec_provider, req, work, plan=plan, adapted=adapted)
    # Response bytes were received and accounted in journal despite refusal to release
    assert dec_journal.observe(adapted.grant)[0] == "response_received"

    # 2. Primary Review response canary
    canary_review_http = _HTTPDouble(
        {
            "model": "synthetic:1",
            "done": True,
            "done_reason": "stop",
            "response": json.dumps({"summary": f"Leaked {CANARY}", "comments": []}),
        }
    )
    rev_provider = OllamaProvider(model="synthetic:1")
    monkeypatch.setattr(rev_provider._safe_opener, "open", canary_review_http)
    rev_journal = _journal(tmp_path, "canary-rev")
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    with _PrivacyBackend("canary-rev").scope(
        rev_provider.endpoint,
        combined_send_is_current=lambda ep, _g: ep == rev_provider.endpoint,
    ):
        r_req, r_plan, r_adapted = _prepare_review(rev_provider, rev_journal)
        with pytest.raises(OutboundPrivacyRefused):
            dispatch_primary(
                rev_provider, r_req, tracker, plan=r_plan, adapted=r_adapted
            )
    # Raw HTTP body caught at model_response surface before JSON parsing:
    # response is withheld and journal conservatively retains pending hold.
    assert rev_journal.observe(r_adapted.grant) == ("pending", None)


def test_en_r3_outward_artifact_canary_refused_before_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """AC3: Canary in outward rendered artifact is refused before disk write."""
    http = _HTTPDouble(
        {
            "response": REVIEW_JSON,
            "model": "synthetic:1",
            "done": True,
            "done_reason": "stop",
        }
    )
    provider = OllamaProvider(model="synthetic:1")
    monkeypatch.setattr(provider._safe_opener, "open", http)
    monkeypatch.setattr(
        cli, "default_registry", lambda: SimpleNamespace(create=lambda *_: provider)
    )
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith("REVIEWSENSEI_") or key == "SENSEI_DIR":
            monkeypatch.delenv(key)

    config = tmp_path / ".reviewsensei.yml"
    config.write_text("schema: 1\ndecision:\n  enabled: false\n", encoding="utf-8")
    diff = tmp_path / "change.patch"
    diff.write_bytes(
        b"diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
        b"@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    )
    out = tmp_path / "out.json"

    def reject_rendered(packet):
        if packet["surface"] == "rendered_review":
            raise ValueError("canary found in rendered artifact")

    with _PrivacyBackend("artifact", verify=reject_rendered).scope(provider.endpoint):
        exit_code = cli.main(
            [
                "--diff",
                str(diff),
                "--config",
                str(config),
                "--format",
                "json",
                "--output",
                str(out),
                "--provider",
                "local-ollama",
                "--model",
                "synthetic:1",
                "--no-learning-proposals",
            ]
        )

    assert exit_code != 0
    assert not out.exists()


# ---------------------------------------------------------------------------
# AC4: Refuse protected native CLI, opaque callback, unverified writer, hosted
# ---------------------------------------------------------------------------


def test_en_r3_refuses_native_cli_opaque_callback_unverified_writer_and_held_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """AC4: Protected native CLI, Ollama CLI Decision, opaque callback, unverified
    writer, autofix publisher, and hosted/transactional CLI paths all refuse."""
    # 1. Protected NativeCLIProvider (primary) refused before launch
    binding, calls_log, model, effort = _binding(tmp_path, monkeypatch, "codex")
    cli_provider = native_cli.NativeCLIProvider(
        name="codex",
        model=model,
        reasoning_effort=effort,
        timeout_seconds=10,
        binding=binding,
    )
    tracker = ResourceBudgetTracker(ResourceBudget.create())
    with (
        _PrivacyBackend("cli-refuse").scope(cli_provider.endpoint),
        pytest.raises(RequestHeld, match="sanitization_unavailable"),
    ):
        dispatch_primary(cli_provider, ProviderRequest("synthetic diff"), tracker)
    assert not calls_log.exists()

    # 2. Protected OllamaCLIDecisionProvider refused under both privacy & adapted fence
    cli_dec_cfg = _decision_settings(
        base_url=None,
        provider="ollama-cli",
        model="synthetic:1",
    )
    cli_dec_provider = OllamaCLIDecisionProvider(cli_dec_cfg)
    work = DecisionExecution(tracker, cli_dec_cfg, 3)
    with (
        _PrivacyBackend("ollama-cli-dec").scope("native-cli://ollama-cli"),
        pytest.raises(DecisionUnavailable, match="decision request held"),
    ):
        dispatch_decision(cli_dec_provider, _decision_request(cli_dec_cfg), work)
    assert work.calls == 0

    # 3. Opaque callback refused for both Review and Decision under adapted fence
    journal = _journal(tmp_path, "opaque")

    class OpaqueReview:
        name = "ollama"
        model = "synthetic:1"
        endpoint = "http://127.0.0.1:11434/api/generate"

        @observes_provider_transport
        def complete(self, request):
            return ProviderResponse(REVIEW_JSON, provider=self.name, model=self.model)

    class OpaqueDecision:
        name = "ollama"
        model = "synthetic:1"
        endpoint = "http://127.0.0.1:11434/api/generate"

        @observes_provider_transport
        @decision_adapter
        def evaluate(self, request, execution):
            raise AssertionError("opaque decision callback must never be entered")

    real_ollama = OllamaProvider(model="synthetic:1")
    r_req, r_plan, r_adapted = _prepare_review(real_ollama, journal)
    with pytest.raises(RequestHeld, match="transport_route_denied"):
        dispatch_primary(
            OpaqueReview(),  # type: ignore[arg-type]
            r_req,
            tracker,
            plan=r_plan,
            adapted=r_adapted,
        )

    real_dec_cfg = _decision_settings()
    real_dec = OllamaDecisionProvider(real_dec_cfg)
    d_work = DecisionExecution(tracker, real_dec_cfg, 3)
    d_req, d_plan, d_adapted = _prepare_decision(
        real_dec, real_dec_cfg, journal, d_work
    )
    with pytest.raises(RequestHeld, match="transport_route_denied"):
        dispatch_decision(
            OpaqueDecision(),  # type: ignore[arg-type]
            d_req,
            d_work,
            plan=d_plan,
            adapted=d_adapted,
        )

    # 4. Unverified writer / live canonical cutover disabled by default
    assert LIVE_CANONICAL_CUTOVER_ENABLED is False
    wire_calls: list[object] = []
    coord = ContainedForwardingCoordinator(
        tmp_path / "writer",
        posture=WriterContainmentPosture.unfenced_broker(),
        wire_forwarder=lambda *a: (
            wire_calls.append(a) or WireDispatchOutcome(200, b"{}")
        ),
    )
    with pytest.raises(AuthorityRefusal):
        coord.enroll_initial_writer(
            base_access=Access(
                repository="example/repo",
                repository_id=1,
                pull_request=7,
                store_id="c" * 64,
                epoch=1,
                caller_sha256="d" * 64,
                source_sha256="e" * 64,
                head_sha="f" * 40,
                configuration_sha256="1" * 64,
                run_id=1,
                attempt=1,
                actor_id=42,
                actor_role="maintainer",
                workflow_sha="2" * 40,
                policy_commit="3" * 40,
                funding=Funding(
                    reference="synthetic",
                    calls=4,
                    protected_calls=2,
                    deadline_ms=30_000,
                    retained_bytes=65_536,
                    retained_parts=4,
                    comments=10,
                ),
                native_exclusive=True,
            ),
            writer_route="actions_hosted",
        )
    assert wire_calls == []

    # 5. External autofix publisher refused immediately under privacy scope
    dummy_enrollment = PublisherEnrollment(
        executable=tmp_path / "missing-publisher",
        executable_sha256="e" * 64,
        state_dir=tmp_path,
        route="local",
        qualification="synthetic",
        review_build_sha256="1" * 64,
        code_build_sha256="2" * 64,
        publisher_id=1,
        committer_id=2,
        proposal_key=b"p" * 32,
        authorization_key=b"a" * 32,
        receipt_key=b"r" * 32,
        expires_at=9_999_999,
        signature_required=False,
        dco_required=False,
        enabled=True,
    )
    with (
        _PrivacyBackend("autofix-refuse").scope(),
        pytest.raises(OutboundPrivacyRefused),
    ):
        _invoke_authenticated(dummy_enrollment, {}, {}, read_only=False, now=100)

    # 6. Held hosted & publication paths catalog is explicit and non-empty
    held_paths = {item["path"] for item in HELD_HOSTED_AND_PUBLICATION_PATHS}
    assert "review_sensei_github.v6_pilot_runner.V6PilotRunner" in held_paths
    assert "review_sensei.autofix.publish.invoke_publisher" in held_paths
    assert (
        "review_sensei.writer_containment.LIVE_CANONICAL_CUTOVER_ENABLED" in held_paths
    )
    assert all(item["status"] == "held" for item in HELD_HOSTED_AND_PUBLICATION_PATHS)


def test_en_r3_hosted_v6_runner_refused_under_privacy_scope(
    monkeypatch: pytest.MonkeyPatch,
):
    """AC4: Hosted V6PilotRunner stops at entry under outbound_privacy_scope."""
    pytest.importorskip("ijson")
    from review_sensei_github.v6_pilot_runner import V6PilotRunner

    entered: list[object] = []
    runner = V6PilotRunner.__new__(V6PilotRunner)
    monkeypatch.setattr(runner, "_run", lambda *a, **kw: entered.append(a))
    with _PrivacyBackend("hosted").scope(), pytest.raises(OutboundPrivacyRefused):
        runner.run(SimpleNamespace())
    assert entered == []


# ---------------------------------------------------------------------------
# AC5: Read-only audit/evidence cannot approve; parallel tasks stay independent
# ---------------------------------------------------------------------------


def test_en_r3_read_only_audit_and_evidence_cannot_approve_or_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """AC5: Read-only audit_impact and inspect_native_dispatch cannot approve,
    submit, or publish a review."""
    app = init(tmp_path / "app")
    base_pin = commit(app, {"app/service.py": "def call(): return 1\n"})
    head_pin = commit(app, {"app/service.py": "def call(): return 2\n"})
    baseline = {
        "schema": "review-sensei.architecture-baseline/1",
        "rules": [],
    }
    policy_digest = audit_digest(baseline)
    manifest, grant = projection(
        [head_pin],
        [fact(app, "app/service.py", "symbol", "call")],
        {"app": ["app/service.py"]},
        policy_digest=policy_digest,
    )
    req = {
        "repo_id": "app",
        "baseline": baseline,
        "baseline_digest": policy_digest,
        "snapshot": [
            {"repo_id": "app", "commit": head_pin["commit"], "tree": head_pin["tree"]}
        ],
        "paths": {"app": ["app/service.py"]},
        "exclude": [],
        "exclusions": [],
    }
    roots = {"app": app}

    # Prepare checkpointed transport dispatch and inspect read-only
    http = _HTTPDouble({"response": REVIEW_JSON})
    provider = OllamaProvider(model="synthetic:1")
    monkeypatch.setattr(provider._safe_opener, "open", http)
    journal = _journal(tmp_path, "ro-audit")
    r_req, r_plan, r_adapted = _prepare_review(provider, journal)
    selection = b'{"selection":"app/service.py"}'
    evidence = prepare_native_evidence_binding(
        snapshot=encode(manifest),
        snapshot_grant=grant,
        roots=roots,
        selection=selection,
        selection_digest=hashlib.sha256(selection).hexdigest(),
        approved_policy=policy_digest,
        request_digest=r_adapted.grant.packet_digest,
    )
    cp_grant = replace(r_adapted.grant, checkpoint=evidence.digest)
    cp_adapted = replace(r_adapted, grant=cp_grant, fence=DispatchGrantFence(cp_grant))
    journal.bind_checkpoint(cp_grant, evidence)
    dispatch_primary(
        provider,
        r_req,
        ResourceBudgetTracker(ResourceBudget.create()),
        plan=r_plan,
        adapted=cp_adapted,
    )
    assert len(http.requests) == 1

    with observe_execution_effects(
        watch_dirs=(app,), journal_path=journal.path
    ) as ledger:
        inv = inventory(req, roots)
        nat = native_impact(req, roots, inv, base_pin["commit"], base_pin["tree"])
        impact_res = audit_impact(req, nat, encode(manifest), grant, roots)
        inspect_res = inspect_native_dispatch(journal, cp_grant, evidence)

    verdict = ledger.replay_verdict()
    assert impact_res["status"] == "verified"
    assert inspect_res == {
        "schema": "review-sensei.private-dispatch-status/1",
        "state": "response_received",
        "next_action": "inspect",
        "authority": "inspect_only",
    }
    assert verdict.clean is True
    assert verdict.grants_approval is False
    assert verdict.effects["approvals"] == 0
    assert verdict.effects["publications"] == 0
    assert verdict.effects["reviews_created"] == 0
    assert verdict.effects["provider_attempts"] == 0
    assert verdict.maintenance["read_only_exports"] == 2
    assert len(http.requests) == 1


def test_en_r3_parallel_tasks_keep_independent_journals_and_verifiers(tmp_path: Path):
    """AC5: Two concurrent tasks retain completely independent DispatchJournals,
    outbound_privacy_scope sessions, fences, and final verifiers."""
    with _LoopbackOllamaServer() as server:
        barrier = threading.Barrier(2)

        def run_task(task_id: str, label: str, req_id: str) -> dict[str, object]:
            journal = _journal(tmp_path, f"parallel-{label}", task=task_id)
            rev_provider = OllamaProvider(model="synthetic:1", base_url=server.base_url)
            dec_cfg = _decision_settings(base_url=server.base_url)
            dec_provider = OllamaDecisionProvider(dec_cfg)
            tracker = ResourceBudgetTracker(ResourceBudget.create())
            work = DecisionExecution(tracker, dec_cfg, total_call_limit=4)
            backend = _PrivacyBackend(label)
            seen_grants: list[str] = []

            def combined(endpoint: str, grant: DispatchGrant) -> bool:
                assert grant.task == task_id
                assert grant.journal == journal.identity
                seen_grants.append(grant.stage)
                return endpoint in {rev_provider.endpoint, dec_provider.endpoint}

            with backend.scope(
                rev_provider.endpoint,
                dec_provider.endpoint,
                combined_send_is_current=combined,
            ):
                r_req, r_plan, r_adapted = _prepare_review(
                    rev_provider, journal, task=task_id, request_id=req_id
                )
                d_req, d_plan, d_adapted = _prepare_decision(
                    dec_provider,
                    dec_cfg,
                    journal,
                    work,
                    task=task_id,
                    request_id=hashlib.sha256(f"dec-{label}".encode()).hexdigest(),
                )
                barrier.wait(timeout=10)
                r_resp = dispatch_primary(
                    rev_provider, r_req, tracker, plan=r_plan, adapted=r_adapted
                )
                d_resp = dispatch_decision(
                    dec_provider, d_req, work, plan=d_plan, adapted=d_adapted
                )
                alias = backend.mapping.get(CANARY)

            return {
                "task": task_id,
                "journal_id": journal.identity,
                "alias": alias,
                "seen_grants": seen_grants,
                "review_state": journal.observe(r_adapted.grant)[0],
                "decision_state": journal.observe(d_adapted.grant)[0],
                "review_ok": r_resp.text == REVIEW_JSON,
                "decision_ok": d_resp.answers[0].choice == "uncertain",
                "mapping_cleared": backend.mapping == {},
            }

        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_a = pool.submit(run_task, TASK_A, "alpha", "a1" * 32)
            fut_b = pool.submit(run_task, TASK_B, "beta", "b2" * 32)
            res_a = fut_a.result(timeout=15)
            res_b = fut_b.result(timeout=15)

        assert res_a["journal_id"] != res_b["journal_id"]
        assert res_a["alias"] == "<redacted-alpha-1>"
        assert res_b["alias"] == "<redacted-beta-1>"
        assert res_a["seen_grants"] == ["primary", "decision"]
        assert res_b["seen_grants"] == ["primary", "decision"]
        assert res_a["review_state"] == res_b["review_state"] == "response_received"
        assert res_a["decision_state"] == res_b["decision_state"] == "response_received"
        assert res_a["review_ok"] and res_b["review_ok"]
        assert res_a["decision_ok"] and res_b["decision_ok"]
        assert res_a["mapping_cleared"] and res_b["mapping_cleared"]
        assert len(server.requests) == 4
        for wire in server.requests:
            assert CANARY not in json.dumps(wire)
