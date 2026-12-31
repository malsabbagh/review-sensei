import json
import ssl
import unittest
from unittest.mock import patch
from urllib.request import Request

from review_sensei.errors import ProviderError
from review_sensei.models import ProviderRequest
from review_sensei.providers.ollama import OllamaProvider, _NoRedirect
from review_sensei.validation import ReviewLimits


class FakeResponse:
    def __init__(self, body):
        self.body = body
        self.read_sizes = []
        self.exhausted = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self, size):
        self.read_sizes.append(size)
        if self.exhausted:
            return b""
        self.exhausted = True
        return self.body[:size]


class UnsizedOnlyResponse(FakeResponse):
    def read(self):
        return self.body


class SizedFakeResponse(FakeResponse):
    def __init__(self, body):
        super().__init__(body)
        self.requested = []

    def read(self, size):
        self.requested.append(size)
        if self.exhausted:
            return b""
        self.exhausted = True
        return self.body[:size]


class ShortReadFakeResponse:
    def __init__(self, body, chunk_size):
        self.body = body
        self.chunk_size = chunk_size
        self.offset = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self, size):
        end = min(self.offset + self.chunk_size, len(self.body))
        chunk = self.body[self.offset : end]
        self.offset = end
        return chunk


class OllamaProviderTests(unittest.TestCase):
    def test_builtin_transport_rejects_cross_origin_redirects_before_replay(self):
        request = Request(
            "https://ollama.example/api/generate",
            headers={"Authorization": "Bearer private-secret"},
        )
        handler = _NoRedirect()
        for status in (301, 302, 303):
            with self.subTest(status=status):
                with self.assertRaisesRegex(
                    ProviderError, "Ollama endpoint redirected"
                ) as raised:
                    handler.redirect_request(
                        request,
                        None,
                        status,
                        "redirect",
                        {"Location": "https://attacker.example/collect"},
                        "https://attacker.example/collect",
                    )
                self.assertNotIn("private-secret", str(raised.exception))

    def test_api_key_rejects_control_characters(self):
        for api_key in (
            "secret\nheader",
            "secret\rheader",
            "secret\x00value",
            "secret\x7fvalue",
        ):
            with self.subTest(api_key=repr(api_key)):
                with self.assertRaisesRegex(
                    ValueError, "must not contain control characters"
                ):
                    OllamaProvider(model="qwen3.5:4b", api_key=api_key)

    def test_api_key_rejects_non_ascii_values(self):
        with self.assertRaisesRegex(ValueError, "only ASCII"):
            OllamaProvider(model="qwen3.5:4b", api_key="secret-é")

    def test_transport_errors_do_not_echo_api_key(self):
        secret = "private-secret"

        def opener(request, timeout, context):
            raise ProviderError(f"transport failed for {secret}")

        with self.assertRaisesRegex(ProviderError, "Ollama request failed") as raised:
            OllamaProvider(model="qwen3.5:4b", api_key=secret, opener=opener).complete(
                ProviderRequest(prompt="review")
            )
        self.assertNotIn(secret, str(raised.exception))

    def test_transport_errors_do_not_echo_api_key_casefold(self):
        secret = "Private-Secret"

        def opener(request, timeout, context):
            raise ProviderError(f"transport failed for {secret.lower()}")

        with self.assertRaisesRegex(ProviderError, "Ollama request failed") as raised:
            OllamaProvider(model="qwen3.5:4b", api_key=secret, opener=opener).complete(
                ProviderRequest(prompt="review")
            )
        self.assertNotIn(secret, str(raised.exception))
        self.assertNotIn(secret.lower(), str(raised.exception))

    def test_http_rate_limit_is_transient_and_honors_retry_after(self):
        from email.message import Message
        from urllib.error import HTTPError

        headers = Message()
        headers["Retry-After"] = "4"
        provider = OllamaProvider(
            model="qwen3.5:4b",
            opener=lambda request, timeout, context: (_ for _ in ()).throw(
                HTTPError("http://127.0.0.1/api/generate", 429, "err", headers, None)
            ),
        )
        with self.assertRaises(ProviderError) as raised:
            provider.complete(ProviderRequest(prompt="review"))
        self.assertTrue(raised.exception.transient)
        self.assertEqual(raised.exception.retry_after_seconds, 4.0)

    def test_sends_non_streaming_json_review_request(self):
        captured = {}
        raw_response = FakeResponse(
            b'{"response":"{\\"summary\\":\\"ok\\",\\"comments\\":[]}"}'
        )

        def opener(request, timeout, context):
            captured["request"] = request
            captured["timeout"] = timeout
            captured["context"] = context
            return raw_response

        provider = OllamaProvider(
            base_url="https://ollama.example/api",
            model="review-model",
            api_key="test-secret",
            timeout_seconds=42,
            opener=opener,
        )

        with patch("review_sensei.request_packing.monotonic", return_value=100.0):
            response = provider.complete(
                ProviderRequest(prompt="review this", model=None)
            )
        payload = json.loads(captured["request"].data)

        self.assertEqual(response.text, '{"summary":"ok","comments":[]}')
        self.assertEqual(
            captured["request"].full_url, "https://ollama.example/api/generate"
        )
        self.assertEqual(captured["timeout"], 42)
        self.assertIsInstance(captured["context"], ssl.SSLContext)
        self.assertTrue(captured["context"].check_hostname)
        self.assertEqual(payload["model"], "review-model")
        self.assertEqual(payload["prompt"], "review this")
        self.assertFalse(payload["stream"])
        self.assertFalse(payload["think"])
        self.assertEqual(payload["format"], "json")
        self.assertEqual(
            captured["request"].headers["Authorization"], "Bearer test-secret"
        )
        max_bytes = ProviderRequest(prompt="x").max_response_bytes
        self.assertEqual(
            raw_response.read_sizes,
            [max_bytes + 1, max_bytes + 1 - len(raw_response.body)],
        )

    def test_api_key_none_sends_no_authorization_header(self):
        captured = {}

        def opener(request, timeout, context):
            captured["request"] = request
            return FakeResponse(b'{"response":"ok"}')

        provider = OllamaProvider(
            base_url="http://127.0.0.1:11434/api",
            model="local-model",
            api_key=None,
            opener=opener,
        )
        provider.complete(ProviderRequest(prompt="review this", model=None))
        self.assertNotIn("Authorization", captured["request"].headers)

    def test_unsized_response_read_fails_without_an_unbounded_retry(self):
        provider = OllamaProvider(
            model="qwen3.5:4b",
            opener=lambda request, timeout, context: UnsizedOnlyResponse(b"{}"),
        )
        with self.assertRaisesRegex(ProviderError, "body could not be read"):
            provider.complete(ProviderRequest(prompt="private prompt"))

    def test_effective_constructor_model_respects_request_model_limit_before_open(self):
        opened = []

        def opener(request, timeout, context):
            opened.append(request)
            return SizedFakeResponse(b'{"response":"ok"}')

        limits = ReviewLimits(max_model_bytes=3)
        provider = OllamaProvider(model="model-too-long", opener=opener)
        with self.assertRaises(ProviderError) as raised:
            provider.complete(ProviderRequest(prompt="review", limits=limits))
        self.assertEqual(
            str(raised.exception), "Ollama model exceeds the configured size limit"
        )
        self.assertEqual(opened, [])

    def test_surfaces_provider_transport_errors_without_exposing_prompt(self):
        def opener(request, timeout, context):
            raise TimeoutError("timed out")

        with self.assertRaisesRegex(ProviderError, "Ollama request timed out"):
            OllamaProvider(model="qwen3.5:4b", opener=opener).complete(
                ProviderRequest(prompt="private diff contents", model=None)
            )

    def test_reads_exactly_one_byte_beyond_the_response_ceiling(self):
        response = SizedFakeResponse(b'{"response":"ok"}')

        def opener(request, timeout, context):
            return response

        limits = ReviewLimits(max_provider_response_bytes=64)
        provider = OllamaProvider(model="qwen3.5:4b", opener=opener)
        provider.complete(
            ProviderRequest(
                prompt="review",
                max_response_bytes=limits.max_provider_response_bytes,
                limits=limits,
            )
        )
        self.assertEqual(response.requested, [65, 65 - len(response.body)])

    def test_short_reads_accumulate_to_the_response_ceiling(self):
        body = b'{"response":"ok"}'
        response = ShortReadFakeResponse(body, 4)

        def opener(request, timeout, context):
            return response

        limits = ReviewLimits(max_provider_response_bytes=64)
        provider = OllamaProvider(model="qwen3.5:4b", opener=opener)
        result = provider.complete(
            ProviderRequest(
                prompt="review",
                max_response_bytes=limits.max_provider_response_bytes,
                limits=limits,
            )
        )
        self.assertEqual(result.text, "ok")
        self.assertEqual(response.offset, len(body))

    def test_short_reads_reject_an_oversized_response_after_eof(self):
        body = b'{"response":"ok"}'
        response = ShortReadFakeResponse(body, 4)

        def opener(request, timeout, context):
            return response

        limits = ReviewLimits(max_provider_response_bytes=8)
        provider = OllamaProvider(model="qwen3.5:4b", opener=opener)
        with self.assertRaises(ProviderError) as raised:
            provider.complete(
                ProviderRequest(
                    prompt="review",
                    max_response_bytes=limits.max_provider_response_bytes,
                    limits=limits,
                )
            )
        self.assertIn("exceeded the configured size limit", str(raised.exception))

    def test_oversize_invalid_utf8_and_malformed_envelope_are_sanitized(self):
        marker = "PRIVATE_RESPONSE_MARKER"
        bodies = (
            b'{"response":"' + (b"x" * 20) + b'"}',
            b"\xff\xfe",
            b'{"error":"' + marker.encode() + b'"}',
        )
        limits = ReviewLimits(max_provider_response_bytes=8)
        for body in bodies:
            with self.subTest(body=body):
                provider = OllamaProvider(
                    model="qwen3.5:4b",
                    opener=lambda request, timeout, body=body: SizedFakeResponse(body),
                )
                with self.assertRaises(ProviderError) as raised:
                    provider.complete(
                        ProviderRequest(
                            prompt=marker,
                            max_response_bytes=limits.max_provider_response_bytes,
                            limits=limits,
                        )
                    )
                self.assertNotIn(marker, str(raised.exception))
