"""Tests for single-entry RequestExecutionGateway, channel limits, and scoped cache."""

from __future__ import annotations

import json
import threading
import unittest
from dataclasses import replace
from unittest.mock import patch

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_diagnostics import DecisionReason, DecisionUnavailable
from review_sensei.decision_execution import DecisionExecution
from review_sensei.errors import ReviewInputError
from review_sensei.models import (
    DEFAULT_REVIEW_LIMITS,
    ProviderRequest,
    ProviderResponse,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.request_gateway import (
    BoundedInMemoryRequestCache,
    ChannelLimits,
    NullRequestCache,
    RequestCacheEntry,
    RequestExecutionGateway,
    active_request_cache,
    build_request_cache_key,
    with_request_cache,
)
from review_sensei.request_packing import (
    RequestHeld,
    dispatch_decision,
    dispatch_primary,
    verify_primary,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionAnswer,
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
    ReviewDecisionResponse,
)


class _StubLLMProvider:
    name = "stub-llm"
    model = "stub-model"
    endpoint = "https://user:secret@api.example.com/v1/chat?api_key=RAW_SECRET#frag"

    def __init__(self, *, text: str = '{"comments": []}') -> None:
        self.calls = 0
        self.text = text

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls += 1
        return ProviderResponse(
            text=self.text,
            provider=self.name,
            model=self.model,
            limits=request.limits,
        )


class _StubDecisionProvider:
    name = "openai"
    model = "gpt-5-mini"
    endpoint = "https://token:secret@decision.example.com/v1/eval?key=RAW#section"

    def __init__(self, *, raise_exc: Exception | None = None) -> None:
        self.calls = 0
        self.raise_exc = raise_exc

    def serialize_request(self, request: ReviewDecisionRequest) -> str:
        return json.dumps(
            {
                "digest": request.digest(),
                "questions": [q.name for q in request.questions],
            },
            sort_keys=True,
        )

    def evaluate(
        self, request: ReviewDecisionRequest, execution: DecisionExecution
    ) -> ReviewDecisionResponse:
        self.calls += 1
        if self.raise_exc is not None:
            raise self.raise_exc
        wire = self.serialize_request(request)
        execution.execute(wire, lambda _t, _m: '{"ok": true}')
        answers = tuple(
            ReviewDecisionAnswer(q.name, "supported") for q in request.questions
        )
        return ReviewDecisionResponse(
            request.digest(),
            self.name,
            self.model,
            self.model,
            answers,
        )


def _sample_decision_request(
    question_name: str = "c1_evidence",
) -> ReviewDecisionRequest:
    return ReviewDecisionRequest(
        state=json.dumps({"prompt": "verify finding"}),
        questions=(
            ReviewDecisionQuestion(
                question_name,
                "candidate",
                "verify finding",
                ("supported", "unsupported"),
            ),
        ),
        provider="openai",
        model="gpt-5-mini",
    )


class RequestGatewayTests(unittest.TestCase):
    def test_cache_key_strips_secrets_and_isolates_channels_and_inputs(self) -> None:
        payload_sha = "a" * 64
        k1 = build_request_cache_key(
            "primary_llm",
            provider="openai",
            model="gpt-5-mini",
            endpoint="https://user:supersecret@api.example.com:8443/v1/responses?api_key=123#frag",
            payload_sha256=payload_sha,
            policy_version="v1",
        )
        k2 = build_request_cache_key(
            "primary_llm",
            provider="openai",
            model="gpt-5-mini",
            endpoint="https://api.example.com:8443/v1/responses",
            payload_sha256=payload_sha,
            policy_version="v1",
        )
        self.assertEqual(k1.digest, k2.digest)
        self.assertEqual(k1.endpoint, "https://api.example.com:8443/v1/responses")
        self.assertNotIn("supersecret", k1.endpoint)
        self.assertNotIn("123", k1.endpoint)

        k_decision = build_request_cache_key(
            "decision_api",
            provider="openai",
            model="gpt-5-mini",
            endpoint="https://api.example.com:8443/v1/responses",
            payload_sha256=payload_sha,
            policy_version="v1",
        )
        k_verify = build_request_cache_key(
            "decision_verify_llm",
            provider="openai",
            model="gpt-5-mini",
            endpoint="https://api.example.com:8443/v1/responses",
            payload_sha256=payload_sha,
            policy_version="v1",
        )
        self.assertEqual(len({k1.digest, k_decision.digest, k_verify.digest}), 3)

    def test_scheme_less_authorities_strip_userinfo_but_keep_the_route(self):
        for prefix in ("", "//"):
            with self.subTest(prefix=prefix):
                route = "example.test:8443/v1/eval"
                key = build_request_cache_key(
                    "decision_api",
                    provider="stub",
                    model="stub-model",
                    endpoint=f"{prefix}user:secret@{route}?key=value#frag",
                    payload_sha256="a" * 64,
                    policy_version="v1",
                )
                self.assertEqual(key.endpoint, prefix + route)

    def test_cache_key_parses_authority_separately_from_a_named_route(self):
        for prefix in ("", "//", "https://"):
            with self.subTest(prefix=prefix):
                route = "example.test:8443/v1/@models/eval"
                key = build_request_cache_key(
                    "decision_api",
                    provider="stub",
                    model="stub-model",
                    endpoint=f"{prefix}user:encoded%2Fvalue@{route}",
                    payload_sha256="a" * 64,
                    policy_version="v1",
                )
                self.assertEqual(key.endpoint, prefix + route)

    def test_gateway_enforces_channel_limits_before_cache_and_dispatch(self) -> None:
        cache = BoundedInMemoryRequestCache()
        gateway = RequestExecutionGateway(cache)
        limits = ChannelLimits(
            channel="decision_api",
            max_input_bytes=64,
            max_output_bytes=128,
            timeout_seconds=1.0,
        )
        called = 0

        def _send() -> str:
            nonlocal called
            called += 1
            return "ok"

        with self.assertRaises(RequestHeld) as ctx:
            gateway.execute(
                channel_limits=limits,
                provider="openai",
                model="gpt-5-mini",
                endpoint="https://api.example.com/eval",
                payload_sha256="b" * 64,
                input_bytes=65,
                policy_version="v1",
                admit_and_send=_send,
            )
        self.assertEqual(ctx.exception.diagnostic, "prompt_budget")
        self.assertEqual(called, 0)

    def test_fail_closed_on_corrupt_cross_channel_and_unvalidated_entries(self) -> None:
        cache = BoundedInMemoryRequestCache(max_entries=8, max_total_bytes=4096)
        gateway = RequestExecutionGateway(cache)
        limits = ChannelLimits(
            channel="decision_api", max_input_bytes=1024, max_output_bytes=64
        )
        key = build_request_cache_key(
            "decision_api",
            provider="openai",
            model="gpt-5-mini",
            endpoint="https://api.example.com/eval",
            payload_sha256="c" * 64,
            policy_version="v1",
        )
        # 1) Wrong channel on entry -> miss.
        cache.put(
            RequestCacheEntry(
                key_digest=key.digest,
                channel="primary_llm",
                payload={"answer": "wrong-channel"},
                response_bytes=16,
                created_monotonic=1.0,
            )
        )
        # 2) Valid key/channel, but validate_cached is None -> miss (fail closed).
        live_calls = 0

        def _send() -> dict[str, str]:
            nonlocal live_calls
            live_calls += 1
            return {"answer": f"live-{live_calls}"}

        res1 = gateway.execute(
            channel_limits=limits,
            provider="openai",
            model="gpt-5-mini",
            endpoint="https://api.example.com/eval",
            payload_sha256="c" * 64,
            input_bytes=32,
            policy_version="v1",
            admit_and_send=_send,
            validate_cached=None,
            serialize_for_cache=lambda val: (val, 16),
        )
        self.assertEqual(res1, {"answer": "live-1"})
        self.assertEqual(live_calls, 1)

        # 3) Stored entry present, but validate_cached raises -> treat as miss and call live.
        def _reject(_payload: object) -> dict[str, str]:
            raise ValueError("schema corrupt")

        res2 = gateway.execute(
            channel_limits=limits,
            provider="openai",
            model="gpt-5-mini",
            endpoint="https://api.example.com/eval",
            payload_sha256="c" * 64,
            input_bytes=32,
            policy_version="v1",
            admit_and_send=_send,
            validate_cached=_reject,
            serialize_for_cache=lambda val: (val, 16),
        )
        self.assertEqual(res2, {"answer": "live-2"})
        self.assertEqual(live_calls, 2)

        # 4) Valid validator accepts cached entry without live call.
        res3 = gateway.execute(
            channel_limits=limits,
            provider="openai",
            model="gpt-5-mini",
            endpoint="https://api.example.com/eval",
            payload_sha256="c" * 64,
            input_bytes=32,
            policy_version="v1",
            admit_and_send=_send,
            validate_cached=lambda payload: dict(payload),
            serialize_for_cache=lambda val: (val, 16),
        )
        self.assertEqual(res3, {"answer": "live-2"})
        self.assertEqual(live_calls, 2)

    def test_errors_are_never_cached_and_lru_bounds_evict_thread_safely(self) -> None:
        cache = BoundedInMemoryRequestCache(max_entries=2, max_total_bytes=40)
        gateway = RequestExecutionGateway(cache)
        limits = ChannelLimits(channel="primary_llm", max_input_bytes=1024)

        def _failing() -> str:
            raise RequestHeld("rate_limited")

        with self.assertRaises(RequestHeld):
            gateway.execute(
                channel_limits=limits,
                provider="openai",
                model="gpt-5-mini",
                endpoint="https://api.example.com/chat",
                payload_sha256="d" * 64,
                input_bytes=10,
                policy_version="v1",
                admit_and_send=_failing,
                validate_cached=lambda p: str(p),
                serialize_for_cache=lambda s: (s, len(s)),
            )
        self.assertEqual(cache.stats()["entries"], 0)

        # Concurrent puts enforce max_entries=2 and max_total_bytes=40.
        def _worker(idx: int) -> None:
            for j in range(10):
                digest_hex = f"{(idx * 10 + j):064x}"
                cache.put(
                    RequestCacheEntry(
                        key_digest=digest_hex,
                        channel="primary_llm",
                        payload=f"val-{idx}-{j}",
                        response_bytes=18,
                        created_monotonic=float(idx * 10 + j),
                    )
                )

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        stats = cache.stats()
        self.assertLessEqual(stats["entries"], 2)
        self.assertLessEqual(stats["bytes"], 40)

    def test_contextvar_scope_resets_cleanly(self) -> None:
        self.assertIsInstance(active_request_cache(), NullRequestCache)
        scoped = BoundedInMemoryRequestCache()
        with self.assertRaises(RuntimeError):
            with with_request_cache(scoped):
                self.assertIs(active_request_cache(), scoped)
                raise RuntimeError("boom")
        self.assertIsInstance(active_request_cache(), NullRequestCache)

    def test_dispatch_primary_decision_and_verify_route_through_gateway_with_distinct_limits(
        self,
    ) -> None:
        budget = ResourceBudget(
            max_provider_calls=4, max_prompt_bytes=65_536, max_output_bytes=8_192
        )
        tracker = ResourceBudgetTracker(budget=budget)
        tracker.count_decision_api_against_call_limit = False
        primary_provider = _StubLLMProvider()
        primary_req = ProviderRequest(
            prompt="Review diff body",
            model="stub-model",
            max_prompt_bytes=4096,
            max_response_bytes=4096,
            limits=DEFAULT_REVIEW_LIMITS,
        )

        # Without cache scope: pass-through always calls provider.
        r1 = dispatch_primary(primary_provider, primary_req, tracker)
        r2 = dispatch_primary(primary_provider, primary_req, tracker)
        self.assertEqual(r1.text, r2.text)
        self.assertEqual(primary_provider.calls, 2)

        # With scoped cache: primary_llm, decision_api, and decision_verify_llm all hit cleanly.
        scoped_cache = BoundedInMemoryRequestCache()
        dec_cfg = DecisionConfiguration(
            enabled=True,
            provider="openai",
            model="gpt-5-mini",
            allow_remote=True,
            api_key_env="OPENAI_API_KEY",
            max_input_bytes=32_768,
            max_output_bytes=4096,
            max_calls=6,
        )
        dec_tracker = ResourceBudgetTracker(
            budget=ResourceBudget(
                max_provider_calls=8, max_prompt_bytes=65_536, max_output_bytes=8_192
            )
        )
        dec_tracker.count_decision_api_against_call_limit = False
        work = DecisionExecution(dec_tracker, dec_cfg, 6)
        dec_provider = _StubDecisionProvider()
        dec_req = _sample_decision_request()
        verify_provider = _StubLLMProvider(text="VERIFIED")
        verify_req = replace(primary_req, prompt="Verify finding payload")

        with with_request_cache(scoped_cache):
            p1 = dispatch_primary(primary_provider, primary_req, tracker)
            p2 = dispatch_primary(primary_provider, primary_req, tracker)
            self.assertEqual(p1.text, p2.text)
            self.assertEqual(primary_provider.calls, 3)

            d1 = dispatch_decision(dec_provider, dec_req, work, allow_cache=True)
            d2 = dispatch_decision(dec_provider, dec_req, work, allow_cache=True)
            self.assertEqual(d1.request_sha256, d2.request_sha256)
            self.assertEqual(dec_provider.calls, 1)
            self.assertEqual(work.calls, 1)

            # Default callers require one admitted dispatch even on a warm cache.
            d3 = dispatch_decision(dec_provider, dec_req, work)
            self.assertEqual(d3.request_sha256, d1.request_sha256)
            self.assertEqual(dec_provider.calls, 2)
            self.assertEqual(work.calls, 2)

            v1 = verify_primary(verify_provider, verify_req, work, allow_cache=True)
            reserved = work.remaining_response_bytes()
            spent = (dec_tracker.response_bytes, work.output_bytes, work.calls)
            v2 = verify_primary(verify_provider, verify_req, work, allow_cache=True)
            self.assertEqual(work.remaining_response_bytes(), reserved)
            self.assertEqual(
                (dec_tracker.response_bytes, work.output_bytes, work.calls), spent
            )
            self.assertEqual(dec_tracker.response_bytes_reserved, 0)
            self.assertEqual(v1, "VERIFIED")
            self.assertEqual(v2, "VERIFIED")
            self.assertEqual(verify_provider.calls, 1)

            # Verification defaults to a metered call even with a populated cache.
            v3 = verify_primary(verify_provider, verify_req, work)
            self.assertEqual(dec_tracker.response_bytes, spent[0] + len("VERIFIED"))
            self.assertEqual(
                work.remaining_response_bytes(), reserved - len("VERIFIED")
            )
            self.assertEqual(v3, "VERIFIED")
            self.assertEqual(verify_provider.calls, 2)

            # Non-wire fallback key separates json_mode=True (default) vs json_mode=False.
            verify_text = replace(verify_req, json_mode=False)
            v4 = verify_primary(verify_provider, verify_text, work, allow_cache=True)
            self.assertEqual(v4, "VERIFIED")
            self.assertEqual(verify_provider.calls, 3)

        stats = scoped_cache.stats()
        self.assertGreaterEqual(stats["hits"], 3)
        self.assertEqual(stats["entries"], 4)

    def test_live_decision_requires_one_debit_before_it_can_be_cached(self):
        from review_sensei.review_decision import dispatch_exception_batch

        class NonWireAdapter:
            endpoint = "https://example.test/decision"

            def evaluate(self, request, execution):
                for _ in range(debits):
                    execution.execute(request.state, lambda _t, _m: "ok")
                return ReviewDecisionResponse(
                    request.digest(),
                    request.provider,
                    request.model,
                    request.model,
                    tuple(
                        ReviewDecisionAnswer(q.name, "supported")
                        for q in request.questions
                    ),
                )

        req = _sample_decision_request()
        for debits in (0, 2):
            cache = BoundedInMemoryRequestCache()
            work = DecisionExecution(
                ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=4)),
                DecisionConfiguration(
                    enabled=True,
                    provider=req.provider,
                    model=req.model,
                    allow_remote=True,
                    api_key_env="OPENAI_API_KEY",
                    max_calls=4,
                ),
                4,
            )
            with self.subTest(debits=debits), with_request_cache(cache):
                with self.assertRaisesRegex(ReviewInputError, "one admitted dispatch"):
                    dispatch_decision(NonWireAdapter(), req, work, allow_cache=True)
                self.assertEqual(work.calls, debits)
                self.assertEqual(cache.stats()["entries"], 0)

                # The exception path translates a live debit mismatch to an
                # unresolved attempt, not an assessment or a safe pre-send.
                record = {"dispatch_state": "never_sent", "attempt_ids": []}
                result, reason = dispatch_exception_batch(
                    [{"candidate_id": "candidate"}],
                    req,
                    NonWireAdapter(),
                    work,
                    {"candidate": record},
                    {},
                )
                self.assertIsNone(result)
                self.assertEqual(reason, DecisionReason.UNKNOWN.value)
                self.assertEqual(record["dispatch_state"], "possibly_accepted")
                self.assertEqual(record["attempt_ids"], [req.digest()])
                self.assertEqual(work.calls, 2 * debits)

    def test_non_wire_cache_requires_a_route_and_binds_request_limits(self):
        req = ProviderRequest(prompt="check", model="stub-model")
        for verification in (False, True):
            tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=8))
            work = DecisionExecution(
                tracker,
                DecisionConfiguration(
                    enabled=True, provider="ollama", model="local", max_calls=8
                ),
                8,
            )

            def send(provider, request):
                if verification:
                    return verify_primary(provider, request, work, allow_cache=True)
                return dispatch_primary(provider, request, tracker).text

            cache = BoundedInMemoryRequestCache()
            with with_request_cache(cache):
                with self.subTest(verification=verification, route="missing"):
                    for text in ("first", "second"):
                        callback = _StubLLMProvider(text=text)
                        callback.endpoint = ""
                        self.assertEqual(send(callback, req), text)
                        self.assertEqual(callback.calls, 1)
                    self.assertEqual(cache.stats()["entries"], 0)
                with self.subTest(verification=verification, route="known"):
                    provider = _StubLLMProvider(text="original")
                    self.assertEqual(send(provider, req), "original")
                    provider.text = "timeout"
                    self.assertEqual(send(provider, req), "original")
                    self.assertEqual(
                        send(provider, replace(req, timeout_seconds=1)), "timeout"
                    )
                    provider.text = "limits"
                    limited = replace(req, limits=replace(req.limits, max_comments=5))
                    self.assertEqual(send(provider, limited), "limits")
                    self.assertEqual(provider.calls, 3)

    def test_cache_reuse_neither_creates_nor_refunds_provider_allowance(self):
        req = ProviderRequest(prompt="check", model="stub-model")
        provider = _StubLLMProvider(text="1234")
        tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=1))
        with with_request_cache(BoundedInMemoryRequestCache()):
            for _ in range(3):
                self.assertEqual(dispatch_primary(provider, req, tracker).text, "1234")
            self.assertEqual(
                (tracker.provider_calls, tracker.charged_input_bytes), (1, 5)
            )
            with self.assertRaises(RequestHeld) as exc:
                dispatch_primary(provider, req, tracker, structural_retry=True)
            self.assertEqual(exc.exception.diagnostic, "provider_call_limit")
            tracker.request_window_bytes = 4
            with self.assertRaises(RequestHeld) as exc:
                dispatch_primary(provider, req, tracker)
            self.assertEqual(exc.exception.diagnostic, "prompt_budget")
            self.assertEqual(provider.calls, 1)

        work = DecisionExecution(
            ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=4)),
            DecisionConfiguration(
                enabled=True, provider="ollama", model="local", max_output_bytes=8
            ),
            4,
        )
        with with_request_cache(BoundedInMemoryRequestCache()):
            for _ in range(3):
                self.assertEqual(
                    verify_primary(provider, req, work, allow_cache=True), "1234"
                )
            self.assertEqual((work.calls, work.tracker.response_bytes), (1, 4))
            self.assertEqual(verify_primary(provider, req, work), "1234")
            self.assertEqual((work.calls, work.tracker.response_bytes), (2, 8))
            with self.assertRaises(DecisionUnavailable) as exc:
                verify_primary(provider, req, work, allow_cache=True)
            self.assertEqual(exc.exception.reason, DecisionReason.BUDGET)
            self.assertEqual(work.tracker.response_bytes_reserved, 0)
            self.assertEqual(provider.calls, 3)

    def test_non_wire_verification_cache_is_bound_to_host_and_route(self):
        provider = _StubLLMProvider(text="first")
        request = ProviderRequest(
            prompt="Verify",
            model=provider.model,
            max_prompt_bytes=4096,
            max_response_bytes=4096,
            limits=DEFAULT_REVIEW_LIMITS,
        )
        work = DecisionExecution(
            ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=4)),
            DecisionConfiguration(
                enabled=True,
                provider="openai",
                model="gpt-5-mini",
                allow_remote=True,
                api_key_env="OPENAI_API_KEY",
                max_calls=4,
            ),
            4,
        )
        with with_request_cache(BoundedInMemoryRequestCache()):
            for host_and_path, text, calls in (
                ("one.example/verify", "first", 1),
                ("one.example/verify", "first", 1),
                ("two.example/verify", "second", 2),
                ("two.example/recheck", "third", 3),
            ):
                provider.endpoint = "https://" + host_and_path
                provider.text = text
                self.assertEqual(
                    verify_primary(provider, request, work, allow_cache=True), text
                )
                self.assertEqual((provider.calls, work.calls), (calls, calls))

    def test_invalid_cached_decision_after_a_hit_reverts_to_metered_dispatch(self):
        provider = _StubDecisionProvider()
        request = _sample_decision_request()
        work = DecisionExecution(
            ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=4)),
            DecisionConfiguration(
                enabled=True,
                provider=provider.name,
                model=provider.model,
                allow_remote=True,
                api_key_env="OPENAI_API_KEY",
                max_calls=4,
            ),
            4,
        )
        with with_request_cache(BoundedInMemoryRequestCache()):
            dispatch_decision(provider, request, work, allow_cache=True)
            dispatch_decision(provider, request, work, allow_cache=True)
            self.assertEqual((provider.calls, work.calls), (1, 1))
            with patch(
                "review_sensei.request_packing._validate_cached_decision_response",
                side_effect=ValueError("invalid cached response"),
            ) as validate:
                dispatch_decision(provider, request, work, allow_cache=True)
            validate.assert_called_once()
            self.assertEqual((provider.calls, work.calls), (2, 2))

    def test_cached_verification_respects_remaining_response_reservation(self):
        provider = _StubLLMProvider(text="long response")
        request = ProviderRequest(
            prompt="Verify",
            model=provider.model,
            max_prompt_bytes=4096,
            max_response_bytes=4096,
            limits=DEFAULT_REVIEW_LIMITS,
        )
        work = DecisionExecution(
            ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=4)),
            DecisionConfiguration(
                enabled=True,
                provider="openai",
                model="gpt-5-mini",
                allow_remote=True,
                api_key_env="OPENAI_API_KEY",
                max_calls=4,
            ),
            4,
            total_output_limit=len(provider.text) + 2,
        )
        with with_request_cache(BoundedInMemoryRequestCache()):
            self.assertEqual(
                verify_primary(provider, request, work, allow_cache=True),
                "long response",
            )
            self.assertEqual(work.remaining_response_bytes(), 2)
            provider.text = "OK"
            self.assertEqual(
                verify_primary(provider, request, work, allow_cache=True), "OK"
            )
            self.assertEqual((provider.calls, work.calls), (2, 2))
            with self.assertRaises(DecisionUnavailable) as exc:
                verify_primary(provider, request, work, allow_cache=True)
            self.assertEqual(exc.exception.reason, DecisionReason.BUDGET)
            self.assertEqual(provider.calls, 2)

    def test_cached_verification_rechecks_allowance_after_lookup(self):
        provider = _StubLLMProvider(text="seed")
        request = ProviderRequest(
            prompt="Verify",
            model=provider.model,
            max_prompt_bytes=4096,
            max_response_bytes=4096,
            limits=DEFAULT_REVIEW_LIMITS,
        )
        work = DecisionExecution(
            ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=4)),
            DecisionConfiguration(
                enabled=True,
                provider="openai",
                model="gpt-5-mini",
                allow_remote=True,
                api_key_env="OPENAI_API_KEY",
                max_calls=4,
            ),
            4,
            total_output_limit=8,
        )
        cache = BoundedInMemoryRequestCache()
        lookup = cache.get

        def concurrent_settlement(key):
            entry = lookup(key)
            work.execute_primary("other", lambda _t, _m: "abc")
            return entry

        with with_request_cache(cache):
            self.assertEqual(
                verify_primary(provider, request, work, allow_cache=True), "seed"
            )
            provider.text = "x"
            with patch.object(cache, "get", side_effect=concurrent_settlement):
                self.assertEqual(
                    verify_primary(provider, request, work, allow_cache=True), "x"
                )
            self.assertEqual((provider.calls, work.calls), (2, 3))
            self.assertEqual(work.tracker.response_bytes, 8)
            self.assertEqual(work.remaining_response_bytes(), 0)

    def test_verification_callers_disable_gateway_cache_for_charge_accounting(
        self,
    ) -> None:
        from review_sensei.models import ReviewComment
        from review_sensei.request_packing import pack_primary
        from review_sensei.review_verification import (
            VerificationRequest,
            execute_verification,
        )

        budget = ResourceBudget(
            max_provider_calls=4, max_prompt_bytes=65_536, max_output_bytes=8_192
        )
        tracker = ResourceBudgetTracker(budget=budget)
        cfg = DecisionConfiguration(
            enabled=True,
            provider="openai",
            model="gpt-5-mini",
            allow_remote=True,
            api_key_env="OPENAI_API_KEY",
            max_calls=4,
        )
        work = DecisionExecution(tracker, cfg, 4)
        verify_provider = _StubLLMProvider(
            text=json.dumps(
                {
                    "c0000": {
                        "outcome": "supported",
                        "evidence_sha256": ["a" * 64],
                    }
                }
            )
        )
        req = ProviderRequest(
            prompt='{"candidates": []}',
            model="stub-model",
            max_prompt_bytes=4096,
            max_response_bytes=4096,
            limits=DEFAULT_REVIEW_LIMITS,
        )
        pkt = {
            "candidate_id": "c0000",
            "comment": ReviewComment("src/a.py", 1, "Issue", blocking=True),
            "evidence": [{"sha256": "a" * 64}],
        }
        vitem1 = VerificationRequest(
            candidates=(pkt,),
            request=req,
            plan=pack_primary(verify_provider, req, window=4096),
        )
        vitem2 = VerificationRequest(
            candidates=(pkt,),
            request=req,
            plan=pack_primary(verify_provider, req, window=4096),
        )
        records = {"c0000": {"status": "assessed", "action": "verify_further"}}
        with with_request_cache(BoundedInMemoryRequestCache()):
            self.assertIsNone(
                execute_verification(vitem1, verify_provider, work, records)
            )
            self.assertIsNone(
                execute_verification(vitem2, verify_provider, work, records)
            )
        self.assertEqual(verify_provider.calls, 2)
        self.assertEqual(work.calls, 2)

    def test_decision_api_failure_is_never_cached(self) -> None:
        scoped_cache = BoundedInMemoryRequestCache()
        dec_cfg = DecisionConfiguration(
            enabled=True,
            provider="openai",
            model="gpt-5-mini",
            allow_remote=True,
            api_key_env="OPENAI_API_KEY",
            max_calls=2,
        )
        fail_tracker = ResourceBudgetTracker(
            budget=ResourceBudget(max_provider_calls=4),
        )
        fail_tracker.count_decision_api_against_call_limit = False
        work = DecisionExecution(fail_tracker, dec_cfg, 4)
        failing = _StubDecisionProvider(
            raise_exc=DecisionUnavailable(DecisionReason.TRANSPORT_ERROR, "boom")
        )
        req = _sample_decision_request("c_err")
        with with_request_cache(scoped_cache), self.assertRaises(DecisionUnavailable):
            dispatch_decision(failing, req, work, allow_cache=True)
        self.assertEqual(scoped_cache.stats()["entries"], 0)


if __name__ == "__main__":
    unittest.main()
