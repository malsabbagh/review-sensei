import io
import json
import os
import ssl
import tempfile
import unittest
from http.client import HTTPResponse, RemoteDisconnected
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

import certifi

from review_sensei.errors import ProviderError, ProviderHTTPRejected
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.provider_usage import capture_provider_usage
from review_sensei.providers.openai_compatible import (
    OpenAICompatibleProvider,
    is_allowlisted_openai_compatible_endpoint,
)
from review_sensei.request_packing import dispatch_primary
from tests.support.framed_response import framed_response


class _Response:
    def __init__(self, body: bytes):
        self.body = body
        self.done = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self, size: int):
        if self.done:
            return b""
        self.done = True
        return self.body[:size]


class _IgnoringSizeResponse(_Response):
    def read(self, size: int):
        if self.done:
            return b""
        self.done = True
        return self.body


class _ReadTypeErrorResponse(_Response):
    def read(self, size: int):
        raise TypeError("bad response reader")


class _EnterTypeErrorResponse:
    def __enter__(self):
        raise TypeError("credential=secret-token")

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self, size: int):
        return b"{}"


class ChatCompletionEvidenceTest(unittest.TestCase):
    clean = '{"summary":"No actionable findings.","comments":[]}'

    def dispatch(self, reply, *, cap=None, status=200, first_party_only=True):
        self.sent = []

        def opener(request, timeout, context):
            self.sent.append(request.full_url)
            if isinstance(reply, Exception):
                raise reply
            if isinstance(reply, (HTTPResponse, _Response)):
                return reply
            body = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
            if status is None:
                return _Response(body)
            return framed_response(body, status)

        self.tracker = ResourceBudgetTracker(
            ResourceBudget.create(max_provider_calls=2)
        )
        self.request = ProviderRequest(prompt="private-prompt", max_output_tokens=cap)
        adapter = OpenAICompatibleProvider(
            model="gpt-5.1",
            api_key="private-key",
            opener=opener,
            first_party_only=first_party_only,
        )
        return dispatch_primary(adapter, self.request, self.tracker, require_wire=True)

    def failure(self, reply, *, rejected=False, status=200, first_party_only=True):
        with self.assertLogs("review_sensei.providers", level="WARNING") as logs:
            with self.assertRaises(ProviderError) as held:
                self.dispatch(reply, status=status, first_party_only=first_party_only)
        self.assertEqual(isinstance(held.exception, ProviderHTTPRejected), rejected)
        if isinstance(reply, HTTPError) and (
            300 <= reply.code < 400 or 500 <= reply.code < 600
        ):
            self.assertFalse(held.exception.transient)
            self.assertIsNone(held.exception.retry_after_seconds)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(
            self.tracker.response_bytes_reserved,
            0 if rejected else self.request.max_response_bytes,
        )
        self.assertEqual(self.tracker.transport_retries, 0)
        self.assertNotIn("private-", str(held.exception) + str(logs.output))
        self.assertNotIn("No actionable findings", str(logs.output))
        [record] = logs.records
        return json.loads(record.getMessage().split("provider_diagnostic ", 1)[1])

    def test_local_declared_framing_must_cover_the_entire_review(self):
        body = json.dumps({"choices": [{"message": {"content": self.clean}}]}).encode()
        exact = f"Content-Length: {len(body)}\r\n".encode()
        chunked = b"Transfer-Encoding: chunked\r\n"
        chunks = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
        for headers, wire, complete in (
            (b"", body, True),
            (exact, body, True),
            (exact + b"Content-Type: application/json; charset=utf-8\r\n", body, True),
            (exact + b"Content-Encoding: identity\r\n", body, True),
            (exact + b"Content-Encoding: gzip\r\n", body, False),
            (exact + b"Content-Encoding:\r\n", body, False),
            (exact + b"Content-Range: bytes 0-9/100\r\n", body, False),
            (chunked + b"cOntent-Range:\r\n", chunks, False),
            (chunked + b"Content-Encoding: br\r\n", chunks, False),
            (exact + b"Content-Type: text/event-stream\r\n", body, False),
            (chunked, chunks, True),
            (
                chunked + b"Content-Type: Text/Event-Stream; charset=UTF-8\r\n",
                chunks,
                False,
            ),
            (f"Content-Length: {len(body) + 1}\r\n".encode(), body, False),
            (b"Content-Length: -1\r\n", body, False),
            (exact + exact, body, False),
            (exact + chunked, chunks, False),
            (chunked, chunks[:-2], False),
        ):
            for selector in (True, False):
                with self.subTest(
                    headers=headers, selector=selector, complete=complete
                ):
                    sock = Mock()
                    sock.makefile.return_value = io.BytesIO(
                        b"HTTP/1.1 200 OK\r\n" + headers + b"\r\n" + wire
                    )
                    response = HTTPResponse(sock, method="POST")
                    response.begin()
                    if complete:
                        self.assertEqual(
                            self.dispatch(response, first_party_only=selector).text,
                            self.clean,
                        )
                    else:
                        self.assertEqual(
                            self.failure(response, first_party_only=selector)[
                                "category"
                            ],
                            "response_read",
                        )
                    self.assertTrue(response.isclosed())

    def test_injected_local_readers_cannot_hide_a_declared_short_body(self):
        body = json.dumps({"choices": [{"message": {"content": self.clean}}]}).encode()
        size = str(len(body))

        class WithHeaders(_Response):
            def __init__(self, headers):
                super().__init__(body)
                self.headers = headers

        class WithGetHeader(_Response):
            def __init__(self, length):
                super().__init__(body)
                self.length = length

            def getheader(self, name):
                return self.length if name == "Content-Length" else None

        for reply in (WithHeaders({"CONTENT-LENGTH": size}), WithGetHeader(size)):
            self.assertEqual(self.dispatch(reply).text, self.clean)
        for reply in (
            WithHeaders({"content-length": str(len(body) + 1)}),
            WithHeaders({"Content-Length": size, "content-length": size}),
            WithGetHeader(len(body)),
            WithGetHeader(str(len(body) + 1)),
        ):
            self.assertEqual(self.failure(reply)["category"], "response_read")

    def test_local_getcode_cannot_hide_an_incomplete_response(self):
        body = json.dumps({"choices": [{"message": {"content": self.clean}}]}).encode()
        for code in (None, 200, 206, 202, "200"):
            with self.subTest(code=code):
                reply = _Response(body)
                reply.getcode = Mock(return_value=code)
                if code in (None, 200):
                    self.assertEqual(self.dispatch(reply).text, self.clean)
                else:
                    self.assertEqual(self.failure(reply)["category"], "response_read")
                    self.assertFalse(reply.done)
                reply.getcode.assert_called_once_with()
        reply = _Response(body)
        reply.status = 200
        reply.getcode = Mock(return_value=206)
        self.assertEqual(self.failure(reply)["category"], "response_read")
        self.assertFalse(reply.done)

    def test_declared_length_over_the_limit_stops_before_reading(self):
        body = json.dumps({"choices": [{"message": {"content": self.clean}}]}).encode()
        maximum = ProviderRequest(prompt="synthetic").max_response_bytes
        for length in (str(maximum + 1), "0" * 5000 + str(maximum + 1), "9" * 5000):
            with self.subTest(digits=len(length)):
                reply = _Response(body)
                reply.headers = {"Content-Length": length}
                self.assertEqual(self.failure(reply)["category"], "response_read")
                self.assertFalse(reply.done)
        reply = _Response(body)
        reply.headers = {"Content-Length": "0" * 5000 + str(len(body))}
        self.assertEqual(self.dispatch(reply).text, self.clean)

    def test_local_complete_text_cannot_turn_partial_http_into_a_review(self):
        reply = {"choices": [{"index": 0, "message": {"content": self.clean}}]}
        for status in (None, 200):
            with self.subTest(status=status):
                self.assertEqual(self.dispatch(reply, status=status).text, self.clean)
        for status in (202, 206, 207):
            with self.subTest(status=status):
                diagnostic = self.failure(reply, status=status)
                self.assertEqual(diagnostic["http_status"], status)
        for index in (1, -1, False, 0.0, None, "0"):
            with self.subTest(index=index):
                with patch.dict(reply["choices"][0], index=index):
                    self.assertEqual(
                        self.failure(reply)["category"], "invalid_envelope"
                    )

    def test_local_review_accepts_a_missing_role_but_not_a_contradictory_one(self):
        for role in ({}, {"role": "assistant"}):
            with self.subTest(role=role):
                message = dict(role, content=self.clean)
                result = self.dispatch({"choices": [{"message": message}]})
                self.assertEqual(result.text, self.clean)
                self.assertEqual(self.tracker.response_bytes_reserved, 0)
        for role in ("user", "tool", "system", "", None, [], {"private-role": 1}):
            with self.subTest(role=role):
                message = {"role": role, "content": self.clean}
                result = self.failure({"choices": [{"message": message}]})
                self.assertEqual(result["category"], "invalid_envelope")

    def test_local_text_requires_unambiguous_tool_and_refusal_fields(self):
        for metadata in (
            {},
            {"tool_calls": [], "function_call": None, "refusal": None},
            {"tool_calls": None},
        ):
            with self.subTest(metadata=metadata):
                message = dict(metadata, content=self.clean)
                self.assertEqual(
                    self.dispatch({"choices": [{"message": message}]}).text, self.clean
                )
        for field in ("tool_calls", "function_call", "refusal"):
            for value in ({}, False, 0, "", []):
                if field == "tool_calls" and value == []:
                    continue
                with self.subTest(field=field, value=value):
                    message = {"content": self.clean, field: value}
                    result = self.failure({"choices": [{"message": message}]})
                    self.assertEqual(
                        result["category"],
                        "refusal" if field == "refusal" else "incomplete_generation",
                    )

    def test_complete_empty_findings_and_explicit_truncation_have_opposite_results(
        self,
    ):
        usage = {
            "prompt_tokens": 18,
            "completion_tokens": 7,
            "total_tokens": 25,
            "completion_tokens_details": {
                "reasoning_tokens": 4,
                "private-detail": "private-value",
            },
        }
        choice = {"finish_reason": "stop", "message": {"content": self.clean}}
        reply = {"choices": [choice], "usage": usage}
        result = self.dispatch(reply)
        self.assertEqual(result.text, self.clean)
        self.assertEqual(result.token_usage.total_tokens, 25)
        self.assertEqual(self.tracker.response_bytes_reserved, 0)
        self.assertEqual(len(self.sent), 1)
        choice["finish_reason"] = "length"
        self.assertEqual(
            self.failure(reply),
            {
                "category": "incomplete_generation",
                "finish_reason": "length",
                "http_status": 200,
                "prompt_tokens": 18,
                "completion_tokens": 7,
                "total_tokens": 25,
                "reasoning_tokens": 4,
            },
        )
        choice["finish_reason"] = "stop"
        self.assertEqual(
            self.failure(dict(reply, status="incomplete"))["category"],
            "incomplete_generation",
        )

    def test_local_usage_is_optional_and_cannot_publish_contradictory_counts(self):
        reply = {"choices": [{"message": {"content": self.clean}}]}
        self.assertIsNone(self.dispatch(reply).token_usage)
        for usage in (
            {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 1},
            {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 151},
            {"prompt_tokens": 100, "total_tokens": 100},
            {"completion_tokens": 50, "total_tokens": 49},
            {"prompt_tokens": 0, "completion_tokens": 50, "total_tokens": 50},
            {"prompt_tokens": 100, "completion_tokens": 0},
            {"prompt_tokens": True, "completion_tokens": 50},
            {"prompt_tokens": 4, "prompt_tokens_details": {"cached_tokens": 5}},
            {
                "completion_tokens": 4,
                "completion_tokens_details": {"reasoning_tokens": 4},
            },
        ):
            with self.subTest(usage=usage):
                result = self.dispatch(dict(reply, usage=usage))
                self.assertEqual(result.text, self.clean)
                self.assertIsNone(result.token_usage)
                self.assertEqual(len(self.sent), 1)
        partial = self.dispatch(
            dict(reply, usage={"prompt_tokens": 100, "total_tokens": 150})
        ).token_usage
        self.assertEqual(partial.prompt_tokens, 100)
        self.assertEqual(partial.total_tokens, 150)
        self.assertIsNone(partial.completion_tokens)

    def test_local_partial_usage_must_fit_the_transmitted_cap(self):
        for total in (119, 120, 121, 150):
            with self.subTest(total=total):
                reply = {
                    "choices": [{"message": {"content": self.clean}}],
                    "usage": {"prompt_tokens": 100, "total_tokens": total},
                }
                result = self.dispatch(reply, cap=20)
                self.assertEqual(result.text, self.clean)
                self.assertEqual(len(self.sent), 1)
                if total <= 120:
                    self.assertEqual(result.token_usage.total_tokens, total)
                    self.assertIsNone(result.token_usage.completion_tokens)
                else:
                    self.assertIsNone(result.token_usage)

    def test_untrusted_metadata_and_ambiguous_replies_never_escape(self):
        choice = {"message": {"content": self.clean}}
        usage = {
            "total_tokens": -1,
            "prompt_tokens": True,
            "completion_tokens": "private-count",
            "completion_tokens_details": {"reasoning_tokens": 2**80},
        }
        for finish in (
            None,
            "private-unrecognized",
            {"private-field": 1},
            "content_filter",
            "tool_calls",
        ):
            with self.subTest(finish=finish):
                diagnostic = self.failure(
                    {"choices": [dict(choice, finish_reason=finish)], "usage": usage}
                )
                self.assertEqual(
                    set(diagnostic), {"category", "finish_reason", "http_status"}
                )
                self.assertEqual(diagnostic["category"], "incomplete_generation")
        for reply, category in (
            ({"choices": [choice, choice]}, "invalid_envelope"),
            ({"status": "incomplete"}, "incomplete_generation"),
            (
                {"choices": [dict(choice, error={"message": "private-reason"})]},
                "incomplete_generation",
            ),
            (
                {
                    "choices": [choice],
                    "incomplete_details": {"reason": "private-detail"},
                },
                "incomplete_generation",
            ),
            (
                b'{"choices":[{"finish_reason":"length","finish_reason":"stop","message":{"content":"private-result"}}]}',
                "invalid_json",
            ),
            (
                {
                    "choices": [
                        {
                            "message": {
                                "content": self.clean,
                                "refusal": "private-refusal",
                            }
                        }
                    ]
                },
                "refusal",
            ),
            ({"choices": [{"message": {"content": ""}}]}, "empty_content"),
            (
                {"choices": [choice], "error": {"code": "private-code"}},
                "provider_error",
            ),
            (b"private-body", "invalid_json"),
            (bytes([255]), "invalid_json"),
        ):
            with self.subTest(category=category):
                self.assertEqual(self.failure(reply)["category"], category)

    def test_local_gateway_error_cannot_release_output_or_authorize_retry(self):
        def gateway(request, timeout, context):
            sent.append(request.full_url)
            raise HTTPError(request.full_url, status, "private-reason", {}, None)

        adapter = OpenAICompatibleProvider(
            model="gateway-model",
            api_key="synthetic-gateway",
            base_url="https://gateway.example.invalid/v1",
            allow_custom_endpoint=True,
            opener=gateway,
        )
        request = ProviderRequest(prompt="synthetic")
        for status in (303, 400, 408, 429, 500):
            sent = []
            tracker = ResourceBudgetTracker(ResourceBudget.create(max_provider_calls=2))
            with (
                self.subTest(status=status),
                self.assertLogs("review_sensei.providers", level="WARNING"),
            ):
                with self.assertRaises(ProviderError) as held:
                    dispatch_primary(adapter, request, tracker, require_wire=True)
                self.assertEqual(len(sent), 1)
                self.assertNotIsInstance(held.exception, ProviderHTTPRejected)
                self.assertFalse(held.exception.transient)
                self.assertEqual(
                    tracker.response_bytes_reserved, request.max_response_bytes
                )
                self.assertEqual(tracker.transport_retries, 0)

    def test_first_party_redirects_and_server_errors_keep_the_full_output_reservation(
        self,
    ):
        for selector in ("openai", "openai-compatible"):
            for code in (
                300,
                301,
                302,
                303,
                307,
                308,
                399,
                500,
                501,
                502,
                503,
                504,
                599,
            ):
                with self.subTest(code=code, selector=selector):
                    body = Mock()
                    body.read.side_effect = AssertionError("unexpected error body read")
                    error = HTTPError(
                        "https://example.invalid/private",
                        code,
                        "private-error",
                        {},
                        body,
                    )
                    self.assertEqual(
                        self.failure(error, first_party_only=selector == "openai"),
                        {"category": "http_outcome_uncertain", "http_status": code},
                    )
                    body.read.assert_not_called()
                    body.close.assert_called_once()

    def test_http_rejection_never_reads_a_body_or_implies_a_quota_diagnosis(self):
        body = Mock()
        body.read.side_effect = AssertionError("unexpected error body read")
        error = HTTPError(
            "https://example.invalid/private-url", 429, "private-error", {}, body
        )
        with capture_provider_usage() as rejection_scope:
            self.assertEqual(
                self.failure(error, rejected=True),
                {"category": "http_rejected", "http_status": 429},
            )
        (rejected_attempt,) = rejection_scope.snapshot()
        self.assertEqual(rejected_attempt.state, "response_received")
        self.assertIsNone(rejected_attempt.tokens)
        self.assertIsNone(rejected_attempt.charge)
        body.read.assert_not_called()
        body.close.assert_called_once()
        with capture_provider_usage() as scope:
            self.assertEqual(
                self.failure(
                    {
                        "error": {
                            "code": "model_not_found",
                            "message": "private-details",
                        },
                        "usage": {
                            "prompt_tokens": 10,
                            "prompt_tokens_details": {"cached_tokens": 4},
                            "completion_tokens": 6,
                            "completion_tokens_details": {"reasoning_tokens": 2},
                            "total_tokens": 16,
                        },
                    }
                ),
                {
                    "category": "provider_error",
                    "completion_tokens": 6,
                    "error_code": "model_not_found",
                    "http_status": 200,
                    "prompt_tokens": 10,
                    "reasoning_tokens": 2,
                    "total_tokens": 16,
                },
            )
        (attempt,) = scope.snapshot()
        self.assertEqual(attempt.state, "response_received")
        self.assertEqual(
            attempt.token_counts(),
            {
                "prompt_tokens": 10,
                "completion_tokens": 6,
                "total_tokens": 16,
                "cached_prompt_tokens": 4,
                "reasoning_tokens": 2,
            },
        )
        self.assertEqual(
            self.failure(TimeoutError("private-message")), {"category": "timeout"}
        )


class OpenAICompatibleProviderTests(unittest.TestCase):
    def test_requires_explicit_api_key(self):
        with self.assertRaisesRegex(ValueError, "requires an API key"):
            OpenAICompatibleProvider(model="gpt-4o-mini", api_key=None)

    def test_api_key_rejects_control_characters_without_echoing_credential(self):
        for api_key in (
            "secret\r\nX-Injected: yes",
            "secret\x00suffix",
            "secret\u202esuffix",
        ):
            with self.subTest(api_key=repr(api_key)):
                with self.assertRaisesRegex(
                    ValueError, "contains a forbidden control character"
                ) as raised:
                    OpenAICompatibleProvider(model="gpt-4o-mini", api_key=api_key)
                self.assertNotIn(api_key, str(raised.exception))

    def test_api_key_is_bounded_without_echoing_credential(self):
        api_key = "x" * 4_097
        with self.assertRaisesRegex(
            ValueError, "exceeds the configured size limit"
        ) as raised:
            OpenAICompatibleProvider(model="gpt-4o-mini", api_key=api_key)
        self.assertNotIn(api_key, str(raised.exception))

    def test_api_key_rejects_non_ascii_values(self):
        with self.assertRaisesRegex(ValueError, "only ASCII"):
            OpenAICompatibleProvider(model="gpt-4o-mini", api_key="secret-é")

    def test_sends_bounded_chat_completion_request(self):
        captured = {}

        def opener(request, timeout, context):
            captured["request"] = request
            captured["timeout"] = timeout
            captured["context"] = context
            return _Response(
                b'{"choices":[{"message":{"content":"{\\"summary\\":\\"ok\\"}"}}]}'
            )

        provider = OpenAICompatibleProvider(
            base_url="https://example.test/v1",
            model="triage",
            api_key="secret",
            timeout_seconds=7,
            max_output_tokens=123,
            allow_custom_endpoint=True,
            opener=opener,
        )
        with patch("review_sensei.request_packing.monotonic", return_value=100.0):
            result = provider.complete(ProviderRequest(prompt="review", model=None))
        payload = json.loads(captured["request"].data)
        self.assertEqual(result.text, '{"summary":"ok"}')
        self.assertEqual(result.provider, "openai-compatible")
        self.assertEqual(
            captured["request"].full_url, "https://example.test/v1/chat/completions"
        )
        self.assertEqual(captured["timeout"], 7)
        self.assertEqual(payload["model"], "triage")
        self.assertEqual(payload["messages"], [{"role": "user", "content": "review"}])
        self.assertEqual(payload["max_tokens"], 123)
        self.assertNotIn("max_completion_tokens", payload)
        self.assertNotIn("temperature", payload)
        self.assertEqual(captured["request"].headers["Authorization"], "Bearer secret")

    def test_first_party_chat_completion_uses_supported_token_cap(self):
        received = []

        def opener(request, timeout, context):
            received.append(json.loads(request.data))
            return _Response(b'{"choices":[{"message":{"content":"ok"}}]}')

        for model in ("o3", "gpt-5", "gpt-4o-mini"):
            with self.subTest(model=model):
                adapter = OpenAICompatibleProvider(
                    model=model,
                    api_key="synthetic-key",
                    max_output_tokens=123,
                    opener=opener,
                )
                request = ProviderRequest(
                    prompt="Review", max_output_tokens=87, json_mode=False
                )
                adapter.complete(request)
                payload = received[-1]
                self.assertEqual(
                    payload,
                    {
                        "model": model,
                        "messages": [{"role": "user", "content": "Review"}],
                        "stream": False,
                        "max_completion_tokens": 87,
                    },
                )
                self.assertEqual(
                    json.loads(adapter.encode_request(request).body), payload
                )
        self.assertEqual(len(received), 3)

    def test_malformed_envelope_is_sanitized(self):
        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            api_key="secret",
            opener=lambda request, timeout, context: _Response(b"{}"),
        )
        with self.assertRaisesRegex(ProviderError, "did not contain review text"):
            provider.complete(ProviderRequest(prompt="private"))

    def test_custom_endpoint_requires_explicit_egress_opt_in(self):
        with self.assertRaisesRegex(ValueError, "not allowlisted"):
            OpenAICompatibleProvider(
                model="gpt-4o-mini",
                base_url="https://example.test/v1",
                api_key="secret",
                opener=lambda request, timeout, context: _Response(b"{}"),
            )

        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            base_url="https://example.test/v1",
            api_key="secret",
            allow_custom_endpoint=True,
            opener=lambda request, timeout, context: _Response(
                b'{"choices":[{"message":{"content":"ok"}}]}'
            ),
        )
        self.assertEqual(
            provider.complete(ProviderRequest(prompt="private")).text, "ok"
        )

    def test_endpoint_rejects_credentials_and_query(self):
        for endpoint in (
            "https://user:secret@api.openai.com/v1",
            "https://api.openai.com/v1?redirect=https://attacker.test",
            "https://api.openai.com/v1#fragment",
        ):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(ValueError):
                    OpenAICompatibleProvider(
                        model="gpt-4o-mini", api_key="secret", base_url=endpoint
                    )

    def test_response_that_ignores_read_size_is_rejected_before_buffer_growth(self):
        response = _IgnoringSizeResponse(
            b'{"choices":[{"message":{"content":"' + (b"x" * 40) + b'"}}]}'
        )
        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            api_key="secret",
            opener=lambda request, timeout, context: response,
        )
        limits = ProviderRequest(prompt="private", max_response_bytes=16)
        with self.assertRaisesRegex(ProviderError, "exceeded the configured size"):
            provider.complete(limits)

    def test_context_is_reused_for_injected_opener(self):
        contexts = []

        def opener(request, timeout, context):
            contexts.append(context)
            return _Response(b'{"choices":[{"message":{"content":"ok"}}]}')

        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini", api_key="secret", opener=opener
        )
        provider.complete(ProviderRequest(prompt="one"))
        provider.complete(ProviderRequest(prompt="two"))
        self.assertEqual(len(contexts), 2)
        self.assertIs(contexts[0], contexts[1])

    def test_custom_opener_without_context_kwarg_raises(self):
        def opener(request):
            return _Response(b'{"choices":[{"message":{"content":"ok"}}]}')

        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini", api_key="secret", opener=opener
        )
        with self.assertRaisesRegex(
            ProviderError, "must accept timeout and context kwargs"
        ):
            provider.complete(ProviderRequest(prompt="private"))

    def test_response_reader_type_error_is_not_reported_as_opener_error(self):
        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            api_key="secret",
            opener=lambda request, timeout, context: _ReadTypeErrorResponse(b"{}"),
        )
        with self.assertRaisesRegex(ProviderError, "response body could not be read"):
            provider.complete(ProviderRequest(prompt="private"))

    def test_context_manager_type_error_is_sanitized(self):
        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            api_key="secret",
            opener=lambda request, timeout, context: _EnterTypeErrorResponse(),
        )
        with self.assertRaisesRegex(
            ProviderError, "response could not be opened"
        ) as raised:
            provider.complete(ProviderRequest(prompt="private"))
        self.assertNotIn("secret-token", str(raised.exception))
        self.assertNotIn("credential=", str(raised.exception))

    def test_custom_opener_without_context_manager_is_sanitized(self):
        class ResponseWithoutContextManager:
            def read(self, size: int):
                return b"{}"

        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            api_key="secret",
            opener=lambda request, timeout, context: ResponseWithoutContextManager(),
        )
        with self.assertRaisesRegex(ProviderError, "response could not be opened"):
            provider.complete(ProviderRequest(prompt="private"))

    def test_http_protocol_failure_is_sanitized(self):
        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            api_key="secret",
            opener=lambda request, timeout, context: (_ for _ in ()).throw(
                RemoteDisconnected("private prompt")
            ),
        )
        with self.assertRaisesRegex(ProviderError, "request failed") as raised:
            provider.complete(ProviderRequest(prompt="private prompt"))
        self.assertNotIn("private prompt", str(raised.exception))

    def test_network_urlerror_is_transient_and_sanitized(self):
        import socket

        secret_reason = "dns failure with credential=private-secret"
        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            api_key="secret",
            opener=lambda request, timeout, context: (_ for _ in ()).throw(
                URLError(socket.gaierror(socket.EAI_AGAIN, secret_reason))
            ),
        )
        with self.assertRaisesRegex(ProviderError, "request failed") as raised:
            provider.complete(ProviderRequest(prompt="private"))
        self.assertTrue(raised.exception.transient)
        self.assertNotIn(secret_reason, str(raised.exception))

    def test_invalid_ssl_cert_file_fails_closed_without_exposing_path(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = os.path.join(directory, "missing.pem")
            with patch.dict(os.environ, {"SSL_CERT_FILE": missing}):
                with self.assertRaisesRegex(
                    ProviderError, "SSL_CERT_FILE is missing"
                ) as raised:
                    OpenAICompatibleProvider(model="gpt-4o-mini", api_key="secret")
            self.assertNotIn(missing, str(raised.exception))

    def test_ssl_context_uses_certifi_when_ssl_cert_file_is_unset(self):
        dummy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with patch.dict(os.environ, {}, clear=True):
            with patch(
                "review_sensei.providers.openai_compatible.ssl.create_default_context",
                return_value=dummy,
            ) as create:
                provider = OpenAICompatibleProvider(
                    model="gpt-4o-mini",
                    api_key="secret",
                    opener=lambda request, timeout, context: _Response(
                        b'{"choices":[{"message":{"content":"ok"}}]}'
                    ),
                )
        create.assert_called_once_with(cafile=certifi.where())
        self.assertIs(provider._ssl_context, dummy)
        self.assertIsNotNone(provider._safe_opener)

    def test_allowlisted_endpoint_helper_rejects_custom_hosts(self):
        self.assertTrue(
            is_allowlisted_openai_compatible_endpoint("https://api.openai.com/v1")
        )
        self.assertFalse(
            is_allowlisted_openai_compatible_endpoint("https://attacker.example/v1")
        )
        self.assertFalse(
            is_allowlisted_openai_compatible_endpoint(
                "https://api.openai.com/v1?redirect=https://attacker.example"
            )
        )
        self.assertTrue(
            is_allowlisted_openai_compatible_endpoint("https://api.openai.com/v1/")
        )
        self.assertTrue(
            is_allowlisted_openai_compatible_endpoint(
                "https://api.openai.com/v1/chat/completions"
            )
        )
        self.assertFalse(
            is_allowlisted_openai_compatible_endpoint("https://api.openai.com/v2")
        )
        self.assertFalse(
            is_allowlisted_openai_compatible_endpoint(
                "https://evil.com@api.openai.com:443/v1"
            )
        )
        self.assertFalse(
            is_allowlisted_openai_compatible_endpoint(
                "https://user:pass@api.openai.com:443/v1"
            )
        )
        self.assertFalse(
            is_allowlisted_openai_compatible_endpoint("https://@api.openai.com/v1")
        )

    def test_builtin_transport_pins_tls_hostname_verification(self):
        provider = OpenAICompatibleProvider(model="gpt-4o-mini", api_key="secret")
        self.assertEqual(provider._expected_hostname, "api.openai.com")
        self.assertTrue(provider._ssl_context.check_hostname)
        self.assertEqual(provider._ssl_context.verify_mode, ssl.CERT_REQUIRED)

    def test_only_rate_limits_authorize_a_first_party_retry(self):

        for code in (429, 500, 503):
            with self.subTest(code=code):
                provider = OpenAICompatibleProvider(
                    model="gpt-4o-mini",
                    api_key="secret",
                    opener=lambda request, timeout, context: (_ for _ in ()).throw(
                        HTTPError("https://api.openai.com/v1", code, "err", {}, None)
                    ),
                )
                with self.assertRaises(ProviderError) as raised:
                    provider.complete(ProviderRequest(prompt="private"))
                self.assertEqual(raised.exception.transient, code == 429)
                self.assertEqual(
                    isinstance(raised.exception, ProviderHTTPRejected), code == 429
                )

    def test_http_429_honors_bounded_retry_after_seconds(self):
        from email.message import Message

        headers = Message()
        headers["Retry-After"] = "8"
        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            api_key="secret",
            opener=lambda request, timeout, context: (_ for _ in ()).throw(
                HTTPError("https://api.openai.com/v1", 429, "err", headers, None)
            ),
        )
        with self.assertRaises(ProviderError) as raised:
            provider.complete(ProviderRequest(prompt="private"))
        self.assertTrue(raised.exception.transient)
        self.assertEqual(raised.exception.retry_after_seconds, 8.0)


if __name__ == "__main__":
    unittest.main()


def test_explicit_first_party_reasoning_is_encoded_exactly_without_fallback():
    for model, effort in (("gpt-6.3-astra", "xhigh"), ("gpt-5.1", "none")):
        seen = []

        def opener(request, timeout, context):
            seen.append(json.loads(request.data))
            return _Response(b'{"choices":[{"message":{"content":"ok"}}]}')

        adapter = OpenAICompatibleProvider(
            model=model,
            api_key="synthetic-key",
            opener=opener,
            reasoning_effort=effort,
        )
        adapter.complete(ProviderRequest(prompt="Review", model="not-the-bound-model"))
        [payload] = seen
        assert payload["model"] == model
        assert payload["reasoning_effort"] == effort
        assert "temperature" not in payload
