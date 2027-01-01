from __future__ import annotations

import json
import socket
import tempfile
import unittest
from dataclasses import replace
from http.client import RemoteDisconnected
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.errors import ProviderError, ProviderHTTPRejected, ReviewFormatError
from review_sensei.execution import execute_call
from review_sensei.models import ProviderRequest, ProviderResponse
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.fixture import FixtureProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.openrouter import (
    OpenRouterProvider,
    OpenRouterRoutingPolicy,
)
from review_sensei.request_packing import (
    RequestHeld,
    dispatch_primary,
    primary_wire_adapter,
)
from review_sensei.validation import ReviewLimits


class _Response:
    def __init__(self, body: bytes):
        self.body = body
        self._offset = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self, size: int):
        if size <= 0:
            return b""
        chunk = self.body[self._offset : self._offset + size]
        self._offset += len(chunk)
        return chunk


def _ollama(opener, **kwargs):
    return OllamaProvider(
        base_url=kwargs.get("base_url", "http://127.0.0.1:11434/api"),
        model="qwen3.5:4b",
        api_key=kwargs.get("api_key"),
        opener=opener,
    )


def _openai(opener, **kwargs):
    return OpenAICompatibleProvider(
        model="gpt-4o-mini",
        api_key=kwargs.get("api_key", "secret"),
        opener=opener,
    )


def _openrouter(opener, **kwargs):
    return OpenRouterProvider(
        model="anthropic/claude-3.5-sonnet",
        api_key=kwargs.get("api_key", "secret"),
        routing_policy=OpenRouterRoutingPolicy(upstream_provider="anthropic"),
        _test_opener=opener,
    )


class ProviderConformanceTests(unittest.TestCase):
    """Shared adapter contracts for fixture, Ollama, openai-compatible, and openrouter."""

    def test_per_request_output_and_deadline_caps_do_not_expand_adapter_defaults(self):
        for factory in (_ollama, _openai, _openrouter):
            with self.subTest(adapter=factory.__name__):
                calls = []

                def opener(request, timeout, context):
                    calls.append((json.loads(request.data), timeout))
                    return _Response(
                        b'{"response":"ok"}'
                        if factory is _ollama
                        else b'{"choices":[{"message":{"content":"ok"}}]}'
                    )

                provider = factory(opener)
                provider.complete(
                    ProviderRequest(
                        prompt="review", max_output_tokens=512, timeout_seconds=2
                    )
                )
                payload, timeout = calls[-1]
                self.assertGreater(timeout, 0)
                self.assertLessEqual(timeout, 2)
                self.assertEqual(
                    payload["options"]["num_predict"]
                    if factory is _ollama
                    else payload[
                        "max_completion_tokens" if factory is _openai else "max_tokens"
                    ],
                    512,
                )
                with patch("review_sensei.request_packing.monotonic", return_value=100):
                    provider.complete(ProviderRequest(prompt="review"))
                self.assertEqual(calls[-1][1], provider.timeout_seconds)
                if factory is _ollama:
                    self.assertNotIn("options", calls[-1][0])
                else:
                    field = (
                        "max_completion_tokens" if factory is _openai else "max_tokens"
                    )
                    self.assertEqual(provider.max_output_tokens, 32768)
                    self.assertEqual(calls[-1][0][field], 32768)
                    for requested, expected in ((16384, 16384), (65536, 32768)):
                        provider.complete(
                            ProviderRequest(
                                prompt="review", max_output_tokens=requested
                            )
                        )
                        self.assertEqual(calls[-1][0][field], expected)

    def test_pure_encoding_matches_post_body_for_primary_routes(self):
        for name, factory, flags in (
            ("local Ollama", _ollama, {}),
            ("Ollama Cloud", _ollama, {"base_url": "https://ollama.com/api"}),
            ("OpenAI-compatible", _openai, {}),
            ("OpenRouter", _openrouter, {}),
        ):
            with self.subTest(provider=name):
                calls = []
                prompt = 'review café 🐇\n+text = "a\\b"'

                def opener(request, timeout, context):
                    calls.append((request, timeout))
                    return _Response(
                        b'{"response":"ok"}'
                        if factory is _ollama
                        else b'{"choices":[{"message":{"content":"ok"}}]}'
                    )

                provider = factory(opener, api_key="synthetic-secret", **flags)
                request = ProviderRequest(
                    prompt,
                    max_output_tokens=19,
                    timeout_seconds=2,
                    json_mode=True,
                )
                encoded = provider.encode_request(request)
                self.assertEqual(calls, [])
                self.assertEqual(encoded.provider, provider.name)
                self.assertEqual(encoded.model, provider.model)
                self.assertEqual(encoded.output_tokens, 19)
                self.assertNotIn(b"synthetic-secret", encoded.body)
                self.assertNotIn(encoded.endpoint, repr(encoded))
                self.assertNotIn("caf", repr(encoded))
                self.assertEqual(provider.complete(request).text, "ok")
                [(sent, timeout)] = calls
                self.assertEqual(sent.full_url, encoded.endpoint)
                self.assertEqual(sent.data, encoded.body)
                self.assertGreater(timeout, 0)
                self.assertLessEqual(timeout, 2)
                payload = json.loads(encoded.body)
                if factory is _ollama:
                    self.assertEqual(payload["prompt"], prompt)
                    self.assertEqual(payload["format"], "json")
                    self.assertEqual(payload["options"]["num_predict"], 19)
                else:
                    self.assertEqual(payload["messages"][0]["content"], prompt)
                    self.assertEqual(
                        payload["response_format"], {"type": "json_object"}
                    )
                    self.assertEqual(
                        payload[
                            "max_completion_tokens"
                            if factory is _openai
                            else "max_tokens"
                        ],
                        19,
                    )
                if factory is _openrouter:
                    self.assertEqual(
                        payload["provider"],
                        provider.routing_policy.to_request_provider(),
                    )
                self.assertFalse(payload["stream"])

    def test_wire_budget_blocks_overflowed_correction_before_its_call_charge(self):
        opened = []

        def opener(sent, timeout, context):
            opened.append(sent.data)
            return _Response(b'{"response":"malformed"}')

        def validate(response):
            raise ReviewFormatError("synthetic malformed output")

        provider = _ollama(opener)
        request = ProviderRequest('input: café 🐇 and quotes "x"')
        ceiling = len(provider.encode_request(request).body)
        correction = "Only JSON."
        self.assertLess(len((request.prompt + "\n\n" + correction).encode()), ceiling)
        resource = ResourceBudget.create(max_provider_calls=3)
        budgets = replace(
            ReviewWorkBudgets(mode="unified").effective(
                limits=request.limits, resource=resource, mode="discovery"
            ),
            batch_prompt_bytes=ceiling,
            primary_wire_admission=True,
        )
        tracker = ResourceBudgetTracker(resource)
        result = execute_call(
            request,
            provider=provider,
            validate=validate,
            tracker=tracker,
            budgets=budgets,
            correction=correction,
        )
        self.assertEqual(result.diagnostic, "prompt_budget")
        self.assertEqual(tracker.provider_calls, 1)
        self.assertEqual(opened, [provider.encode_request(request).body])

    def test_primary_wire_identity_drift_fails_before_transport(self):
        class DriftProvider(OllamaProvider):
            @primary_wire_adapter
            def complete(self, request):
                return super().complete(
                    replace(request, prompt="changed after admission")
                )

        def opener(sent, timeout, context):
            self.fail("the unadmitted request reached the opener")

        provider = DriftProvider(opener=opener, model="qwen3.5:4b")
        request = ProviderRequest("admitted prompt")
        resource = ResourceBudget.create(max_provider_calls=3)
        budgets = replace(
            ReviewWorkBudgets(mode="unified").effective(
                limits=request.limits, resource=resource, mode="discovery"
            ),
            primary_wire_admission=True,
        )
        tracker = ResourceBudgetTracker(resource)
        result = execute_call(
            request,
            provider=provider,
            validate=lambda value: value,
            tracker=tracker,
            budgets=budgets,
        )
        self.assertEqual(result.diagnostic, "request_admission_mismatch")
        self.assertEqual(tracker.provider_calls, 1)

    def test_successful_complete_returns_provider_and_model(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ok.json"
            path.write_text('{"summary":"ok"}', encoding="utf-8")
            fixture = FixtureProvider(path, model="fixture-v1")
            result = fixture.complete(ProviderRequest(prompt="review"))
        self.assertIsInstance(result, ProviderResponse)
        self.assertEqual(result.provider, "fixture")
        self.assertEqual(result.model, "fixture-v1")

        ollama = _ollama(
            lambda request, timeout, context: _Response(
                b'{"response":"{\\"summary\\":\\"ok\\"}","model":"qwen3.5:4b"}'
            )
        )
        ollama_result = ollama.complete(ProviderRequest(prompt="review"))
        self.assertEqual(ollama_result.provider, "ollama")
        self.assertEqual(ollama_result.model, "qwen3.5:4b")
        self.assertIsNone(ollama_result.revision)

        ollama_without_revision = _ollama(
            lambda request, timeout, context: _Response(
                b'{"response":"{\\"summary\\":\\"ok\\"}"}'
            )
        )
        absent_revision = ollama_without_revision.complete(
            ProviderRequest(prompt="review")
        )
        self.assertIsNone(absent_revision.revision)

        ollama_with_distinct_revision = _ollama(
            lambda request, timeout, context: _Response(
                b'{"response":"{\\"summary\\":\\"ok\\"}","model":"qwen3.5:4b-cloud"}'
            )
        )
        distinct_revision = ollama_with_distinct_revision.complete(
            ProviderRequest(prompt="review")
        )
        self.assertEqual(distinct_revision.revision, "qwen3.5:4b-cloud")

        openai = _openai(
            lambda request, timeout, context: _Response(
                b'{"choices":[{"message":{"content":"ok"}}],'
                b'"model":"gpt-4o-mini-2024-07-18",'
                b'"system_fingerprint":"fp_test"}'
            )
        )
        openai_result = openai.complete(ProviderRequest(prompt="review"))
        self.assertEqual(openai_result.provider, "openai-compatible")
        self.assertEqual(openai_result.model, "gpt-4o-mini")
        self.assertEqual(openai_result.revision, "fp_test")

        openrouter = _openrouter(
            lambda request, timeout, context: _Response(
                b'{"choices":[{"message":{"content":"ok"}}],'
                b'"model":"anthropic/claude-3.5-sonnet",'
                b'"system_fingerprint":"fp_or"}'
            )
        )
        openrouter_result = openrouter.complete(ProviderRequest(prompt="review"))
        self.assertEqual(openrouter_result.provider, "openrouter")
        self.assertEqual(openrouter_result.revision, "fp_or")
        self.assertEqual(
            openrouter_result.observed_model, "anthropic/claude-3.5-sonnet"
        )
        self.assertIsNone(openai_result.token_usage)
        self.assertIsNone(ollama_result.observed_model)

    def test_malformed_output_is_sanitized(self) -> None:
        prompt = "private prompt with secret"
        ollama = _ollama(lambda request, timeout, context: _Response(b"{}"))
        with self.assertRaisesRegex(
            ProviderError, "did not contain review text"
        ) as raised:
            ollama.complete(ProviderRequest(prompt=prompt))
        self.assertNotIn(prompt, str(raised.exception))

        openai = _openai(lambda request, timeout, context: _Response(b"{}"))
        with self.assertRaisesRegex(
            ProviderError, "did not contain review text"
        ) as raised:
            openai.complete(ProviderRequest(prompt=prompt))
        self.assertNotIn(prompt, str(raised.exception))

        openrouter = _openrouter(lambda request, timeout, context: _Response(b"{}"))
        with self.assertRaisesRegex(
            ProviderError, "did not contain review text"
        ) as raised:
            openrouter.complete(ProviderRequest(prompt=prompt))
        self.assertNotIn(prompt, str(raised.exception))

    def test_resource_limit_rejects_oversized_bodies(self) -> None:
        oversized_marker = "oversized-response-marker"
        limits = ReviewLimits(max_provider_response_bytes=8)
        request = ProviderRequest(prompt="review", limits=limits)
        for factory, label, body in (
            (
                _ollama,
                "Ollama",
                b'{"response":"' + oversized_marker.encode() + b'"}',
            ),
            (
                _openai,
                "OpenAI-compatible",
                b'{"choices":[{"message":{"content":"'
                + oversized_marker.encode()
                + b'"}}]}',
            ),
            (
                _openrouter,
                "OpenRouter",
                b'{"choices":[{"message":{"content":"'
                + oversized_marker.encode()
                + b'"}}]}',
            ),
        ):
            with self.subTest(adapter=label):
                provider = factory(
                    lambda request, timeout, context, body=body: _Response(body)
                )
                with self.assertRaisesRegex(
                    ProviderError, "exceeded the configured size limit"
                ) as raised:
                    provider.complete(request)
                self.assertNotIn(oversized_marker, str(raised.exception))
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "big.json"
            path.write_text(oversized_marker, encoding="utf-8")
            with self.assertRaises(ProviderError) as raised:
                FixtureProvider(path).complete(request)
            self.assertFalse(raised.exception.transient)
            self.assertNotIn(oversized_marker, str(raised.exception))
            self.assertRegex(str(raised.exception), "size|read safely")

    def test_fixture_provider_does_not_use_transient_transport(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ok.json"
            path.write_text('{"summary":"ok"}', encoding="utf-8")
            result = FixtureProvider(path).complete(ProviderRequest(prompt="review"))
        self.assertEqual(result.provider, "fixture")

    def test_timeout_and_cancellation_are_transient_and_sanitized(self) -> None:
        secret = "private-secret"
        for factory, label in (
            (_ollama, "Ollama"),
            (_openai, "OpenAI-compatible"),
            (_openrouter, "OpenRouter"),
        ):
            with self.subTest(adapter=label):
                provider = factory(
                    lambda request, timeout, context: (_ for _ in ()).throw(
                        TimeoutError(f"timed out {secret}")
                    ),
                    api_key=secret if label == "Ollama" else "secret",
                )
                with self.assertRaisesRegex(ProviderError, "timed out") as raised:
                    provider.complete(ProviderRequest(prompt="private"))
                self.assertTrue(raised.exception.transient)
                self.assertNotIn(secret, str(raised.exception))

                cancelled = factory(
                    lambda request, timeout, context: (_ for _ in ()).throw(
                        RemoteDisconnected(f"closed {secret}")
                    ),
                    api_key=secret if label == "Ollama" else "secret",
                )
                with self.assertRaises(ProviderError) as raised:
                    cancelled.complete(ProviderRequest(prompt="private"))
                self.assertTrue(raised.exception.transient)
                self.assertNotIn(secret, str(raised.exception))

    def test_retryability_depends_on_the_adapter_and_response(self) -> None:
        for factory in (_ollama, _openai, _openrouter):
            for code in (429, 503):
                with self.subTest(adapter=factory.__name__, code=code):
                    provider = factory(
                        lambda request, timeout, context: (_ for _ in ()).throw(
                            HTTPError("https://example.test", code, "err", {}, None)
                        )
                    )
                    with self.assertRaises(ProviderError) as raised:
                        provider.complete(ProviderRequest(prompt="private"))
                    self.assertEqual(
                        raised.exception.transient,
                        factory is not _openai or code == 429,
                    )
                    self.assertIn(str(code), str(raised.exception))

    def test_direct_http_rejection_has_no_output_charge_but_retries_meter_input(self):
        maximum = 256
        for factory in (_ollama, _openai, _openrouter):
            with self.subTest(adapter=factory.__name__):
                calls = 0
                # OpenAI server errors may follow generation. Use two
                # proven rejections here to exercise metered retries.
                rejections = (429, 429) if factory is _openai else (429, 503)
                response = (
                    b'{"response":"ok"}'
                    if factory is _ollama
                    else b'{"choices":[{"message":{"content":"ok"}}]}'
                )

                class UnreadErrorBody(_Response):
                    def read(self, size):
                        raise AssertionError("HTTP rejection body must not be read")

                    def close(self):
                        pass

                def opener(request, timeout, context):
                    nonlocal calls
                    calls += 1
                    if calls < 3:
                        code = rejections[calls - 1]
                        raise HTTPError(
                            request.full_url,
                            code,
                            "fixture",
                            {},
                            UnreadErrorBody(b"ignored"),
                        )
                    # Padding the transport envelope to the exact limit is legal.
                    return _Response(response + b" " * (maximum - len(response)))

                provider = factory(opener)
                request = ProviderRequest("review", max_response_bytes=maximum)
                tracker = ResourceBudgetTracker(
                    ResourceBudget.create(max_provider_calls=4)
                )

                def dispatch():
                    return dispatch_primary(
                        provider, request, tracker, max_total_output_bytes=maximum
                    )

                for code in rejections:
                    with self.assertRaisesRegex(ProviderHTTPRejected, f"HTTP {code}"):
                        dispatch()
                    self.assertEqual(
                        (tracker.response_bytes, tracker.response_bytes_reserved),
                        (0, 0),
                    )
                self.assertEqual(dispatch().text, "ok")
                self.assertEqual((calls, tracker.provider_calls), (3, 3))
                self.assertEqual(
                    tracker.charged_input_bytes,
                    3 * len(provider.encode_request(request).body),
                )
                self.assertEqual(
                    (tracker.response_bytes, tracker.response_bytes_reserved), (2, 0)
                )
                with self.assertRaisesRegex(RequestHeld, "output_budget"):
                    dispatch()
                self.assertEqual((calls, tracker.provider_calls), (3, 3))

    def test_unknown_transport_or_partially_read_response_keeps_reservation(self):
        maximum = 256

        class PartialHTTPResponse(_Response):
            def read(self, size):
                if self._offset:
                    raise HTTPError(
                        "http://127.0.0.1:11434/api/generate", 503, "fixture", {}, None
                    )
                return super().read(size)

        for response_opened in (True, False):
            with self.subTest(partial=response_opened):
                calls = 0

                def opener(request, timeout, context):
                    nonlocal calls
                    calls += 1
                    if response_opened:
                        return PartialHTTPResponse(b"some response bytes")
                    raise TimeoutError("fixture")

                provider = _ollama(opener)
                request = ProviderRequest("review", max_response_bytes=maximum)
                tracker = ResourceBudgetTracker(
                    ResourceBudget.create(max_provider_calls=3)
                )

                def dispatch():
                    return dispatch_primary(
                        provider,
                        request,
                        tracker,
                        max_total_output_bytes=maximum,
                        legacy_callback=True,
                    )

                with self.assertRaises(ProviderError) as exc:
                    dispatch()
                self.assertNotIsInstance(exc.exception, ProviderHTTPRejected)
                self.assertEqual(
                    (tracker.response_bytes, tracker.response_bytes_reserved),
                    (0, maximum),
                )
                with self.assertRaisesRegex(RequestHeld, "output_budget"):
                    dispatch()
                self.assertEqual((calls, tracker.provider_calls), (1, 1))

    def test_openai_server_failure_after_rate_limit_keeps_the_second_charge(
        self,
    ) -> None:
        attempts = []

        def opener(request, timeout, context):
            status = 429 if not attempts else 503
            attempts.append(status)
            raise HTTPError(
                request.full_url, status, "fixture", {"Retry-After": "0"}, None
            )

        adapter = _openai(opener)
        request = ProviderRequest("review", max_response_bytes=256)
        tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=4))

        def submit():
            return dispatch_primary(
                adapter, request, tracker, max_total_output_bytes=256
            )

        with self.assertRaises(ProviderHTTPRejected):
            submit()
        self.assertEqual(tracker.response_bytes_reserved, 0)
        with self.assertRaisesRegex(ProviderError, "503") as failure:
            submit()
        self.assertNotIsInstance(failure.exception, ProviderHTTPRejected)
        self.assertFalse(failure.exception.transient)
        self.assertIsNone(failure.exception.retry_after_seconds)
        self.assertEqual(tracker.response_bytes_reserved, 256)
        self.assertEqual(
            tracker.charged_input_bytes, 2 * len(adapter.encode_request(request).body)
        )
        with self.assertRaisesRegex(RequestHeld, "output_budget"):
            submit()
        self.assertEqual(attempts, [429, 503])

    def test_openai_http_error_subclass_cannot_authorize_a_503_retry(self) -> None:
        error = HTTPError("https://example.test", 503, "err", {}, None)
        provider = _openai(
            lambda request, timeout, context: (_ for _ in ()).throw(error)
        )
        with self.assertRaises(ProviderError) as raised:
            provider.complete(ProviderRequest(prompt="private"))
        self.assertFalse(raised.exception.transient)
        self.assertNotIsInstance(raised.exception, ProviderHTTPRejected)
        self.assertIn("503", str(raised.exception))

    def test_network_failure_does_not_echo_secret(self) -> None:
        secret = "credential-value"
        for factory, label in (
            (_ollama, "Ollama"),
            (_openai, "OpenAI-compatible"),
            (_openrouter, "OpenRouter"),
        ):
            with self.subTest(adapter=label):
                provider = factory(
                    lambda request, timeout, context: (_ for _ in ()).throw(
                        URLError(socket.gaierror(socket.EAI_AGAIN, f"dns {secret}"))
                    ),
                    api_key=secret if label == "Ollama" else "secret",
                )
                with self.assertRaisesRegex(ProviderError, "request failed") as raised:
                    provider.complete(ProviderRequest(prompt="private"))
                self.assertTrue(raised.exception.transient)
                self.assertNotIn(secret, str(raised.exception))

    def test_permanent_url_error_is_not_transient(self) -> None:
        for factory, label in (
            (_ollama, "Ollama"),
            (_openai, "OpenAI-compatible"),
            (_openrouter, "OpenRouter"),
        ):
            with self.subTest(adapter=label):
                provider = factory(
                    lambda request, timeout, context: (_ for _ in ()).throw(
                        URLError("unknown url type")
                    ),
                    api_key="secret" if label == "Ollama" else "secret",
                )
                with self.assertRaisesRegex(ProviderError, "request failed") as raised:
                    provider.complete(ProviderRequest(prompt="private"))
                self.assertFalse(raised.exception.transient)

    def test_missing_credentials_fail_before_request(self) -> None:
        with self.assertRaisesRegex(ValueError, "API key"):
            OpenAICompatibleProvider(model="gpt-4o-mini", api_key=None)
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ok.json"
            path.write_text("{}", encoding="utf-8")
            FixtureProvider(path).complete(ProviderRequest(prompt="review"))

    def test_json_mode_is_requested_when_supported(self) -> None:
        captured = {}

        def opener(request, timeout, context):
            captured["payload"] = json.loads(request.data)
            return _Response(b'{"response":"{\\"summary\\":\\"ok\\"}"}')

        _ollama(opener).complete(ProviderRequest(prompt="review", json_mode=True))
        self.assertEqual(captured["payload"]["format"], "json")

        def openai_opener(request, timeout, context):
            captured["openai"] = json.loads(request.data)
            return _Response(b'{"choices":[{"message":{"content":"ok"}}]}')

        _openai(openai_opener).complete(
            ProviderRequest(prompt="review", json_mode=True)
        )
        self.assertEqual(captured["openai"]["response_format"], {"type": "json_object"})

        def openrouter_opener(request, timeout, context):
            captured["openrouter"] = json.loads(request.data)
            return _Response(b'{"choices":[{"message":{"content":"ok"}}]}')

        _openrouter(openrouter_opener).complete(
            ProviderRequest(prompt="review", json_mode=True)
        )
        self.assertEqual(
            captured["openrouter"]["response_format"], {"type": "json_object"}
        )
        self.assertEqual(captured["openrouter"]["provider"]["zdr"], True)


if __name__ == "__main__":
    unittest.main()
