"""Exercise hosted HTTP framing, accounting and delivery through the built-in handler."""

import io
import json
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchOutputRecord,
)

from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.transport import _CancellationSafeHTTPSConnection
from tests.github import test_v6_primary_call_budget as pilot


class InformationalResponseTest(unittest.TestCase):
    def _run(
        self,
        interim,
        *,
        limited,
        valid,
        truncated=False,
        head_size=None,
        metadata="complete",
    ):
        harness = pilot.PrimaryCallBudgetTests()
        self.addCleanup(harness.doCleanups)
        config, _, decision = harness._prepare([0], cap=1)
        context = config.fresh_analysis_context_loader()
        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini", api_key="fixture", require_completion_metadata=True
        )
        context.service.provider = provider
        context = replace(
            context,
            provider_name=provider.name,
            model_name=provider.model,
            provider_call_reserve=1,
            review_deadline_seconds=20,
        )
        response = {
            "model": provider.model,
            "usage": {
                "prompt_tokens": 20,
                "completion_tokens": 8,
                "total_tokens": 28,
            },
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {
                        "role": "assistant",
                        "content": '{"summary":"Reviewed","comments":[]}',
                    },
                }
            ],
        }
        if metadata == "model mismatch":
            response["model"] = "another-model"
        elif metadata == "missing model":
            del response["model"]
        elif metadata == "missing usage":
            del response["usage"]
        elif metadata == "inconsistent usage":
            response["usage"]["total_tokens"] += 1
        body = json.dumps(response).encode()
        ok = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
        rate_limit = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n"
        # A retry, if permitted, would receive a complete and usable response.
        final = rate_limit if limited else ok
        if head_size is not None:
            # Keep each interim block small enough for the standard reader.
            # The last CRLF on the final response is the boundary byte.
            first = b"HTTP/1.1 100 Continue\r\nX-Info: "
            end = b"\r\n\r\n"
            final_size = final.index(end) + len(end)
            padding = head_size - final_size - 2 * (len(first) + len(end))
            interim = b"".join(
                first + b"a" * n + end for n in (padding // 2, padding - padding // 2)
            )
            self.assertEqual(len(interim) + final_size, head_size)
        if truncated:
            # Withhold the header terminator for a 429 or promise one
            # additional byte after the very same valid review JSON.
            final = (
                rate_limit[:-2]
                if limited
                else ok.replace(
                    f"Content-Length: {len(body)}".encode(),
                    f"Content-Length: {len(body) + 1}".encode(),
                )
            )
        wires = [interim + final, ok]
        sockets = []

        def connect(connection):
            self.assertEqual(connection.host, "api.openai.com")
            connection.sock = Mock()
            connection.sock.makefile.return_value = io.BytesIO(wires[len(sockets)])
            sockets.append(connection.sock)

        with (
            patch("urllib.request.getproxies", return_value={}),
            patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")),
            patch.object(_CancellationSafeHTTPSConnection, "connect", connect),
        ):
            result = harness.fixture.run_pilot(
                replace(
                    config,
                    capabilities=(*config.capabilities, "check_publish"),
                    fresh_analysis_context_loader=lambda: context,
                )
            )
        self.assertEqual(len(sockets), 1 + int(valid and limited))
        self.assertTrue(all(sock.sendall.called for sock in sockets))
        self.assertTrue(all(sock.makefile.return_value.closed for sock in sockets))
        self.assertEqual(result.operation_model_calls_total, len(sockets))
        self.assertFalse(decision.requests)
        self.assertEqual(result.status, "completed" if valid else "hold")
        kind = BatchOutputRecord if valid else BatchAttemptRecord
        ((saved, _),) = harness.fixture.checkpoints(kind)
        usage = saved.accounting.usage
        self.assertEqual(usage.transport_retries, len(sockets) - 1)
        self.assertEqual(usage.metered_calls, len(sockets))
        if valid:
            self.assertEqual(usage.output_reserved, 0)
            self.assertEqual(result.check_conclusion, "success")
            self.assertTrue(harness.fixture.pr.reviews)
        else:
            self.assertEqual(result.check_conclusion, "action_required")
            (check,) = harness.fixture.pr.check_runs
            self.assertEqual(
                (check["head_sha"], check["conclusion"]),
                (config.head_sha, "action_required"),
            )
            self.assertGreater(usage.output_reserved, 0)
            self.assertFalse(harness.fixture.pr.reviews)

    def test_hosted_final_framing_controls_empty_review_and_retry(self):
        for limited in (False, True):
            for truncated in (False, True):
                with self.subTest(limited=limited, truncated=truncated):
                    self._run(
                        b"", limited=limited, valid=not truncated, truncated=truncated
                    )

    def test_interim_and_final_headers_share_one_limit_per_response(self):
        for limited in (False, True):
            for extra in (0, 1):
                with self.subTest(limited=limited, extra=extra):
                    self._run(
                        b"", limited=limited, valid=extra == 0, head_size=65536 + extra
                    )

    def test_hosted_empty_review_needs_the_requested_model_and_complete_usage(self):
        self._run(b"", limited=False, valid=True)
        for metadata in (
            "missing model",
            "model mismatch",
            "missing usage",
            "inconsistent usage",
        ):
            with self.subTest(metadata=metadata):
                self._run(b"", limited=False, valid=False, metadata=metadata)

    def test_local_server_error_keeps_one_charge_across_restart(self):
        # This is the non-hosted, injected-opener contract. A server error
        # is still uncertain even when it carries a zero retry delay.
        def unavailable(request, *, timeout, context):
            raise HTTPError(
                request.full_url, 503, "unavailable", {"Retry-After": "0"}, io.BytesIO()
            )

        def attempt(number, opener, remote=None):
            harness = pilot.PrimaryCallBudgetTests()
            self.addCleanup(harness.doCleanups)
            config, _, decision = harness._prepare([0], cap=2)
            if remote is not None:
                harness.fixture.pr, harness.fixture.store = remote
            context = config.fresh_analysis_context_loader()
            adapter = OpenAICompatibleProvider(
                model="gpt-4o-mini", api_key="fixture", opener=opener
            )
            context.service.provider = adapter
            context = replace(
                context,
                provider_name=adapter.name,
                model_name=adapter.model,
                provider_call_reserve=1,
                review_deadline_seconds=20,
            )
            config = replace(
                config,
                run_attempt=number,
                capabilities=(*config.capabilities, "check_publish"),
                fresh_analysis_context_loader=lambda: context,
            )
            with (
                patch(
                    "socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")
                ),
                patch.object(adapter, "_send", wraps=adapter._send) as send,
            ):
                out = harness.fixture.run_pilot(config)
            if remote is not None:
                send.assert_not_called()
                self.assertEqual(out.diagnostic, "unresolved_durable_hold")
            else:
                send.assert_called_once()
            self.assertEqual(out.status, "hold")
            self.assertEqual(out.model_calls_started, 1 if number == 1 else 0)
            self.assertEqual(out.operation_model_calls_total, 1)
            self.assertFalse(harness.fixture.pr.reviews)
            self.assertFalse(decision.requests)
            ((record, _),) = harness.fixture.checkpoints(BatchAttemptRecord)
            return (harness.fixture.pr, harness.fixture.store), record

        first = Mock(spec=unavailable, side_effect=unavailable)
        remote, record = attempt(1, first)
        first.assert_called_once()
        self.assertEqual(
            first.call_args.args[0].full_url,
            "https://api.openai.com/v1/chat/completions",
        )
        usage = record.accounting.usage
        self.assertEqual((usage.metered_calls, usage.transport_retries), (1, 0))
        self.assertGreater(usage.output_reserved, 0)
        (original_check,) = remote[0].check_runs
        self.assertEqual(original_check["conclusion"], "action_required")
        before = dict(original_check)
        retry = Mock(
            spec=unavailable, side_effect=AssertionError("duplicate submission")
        )
        _, retained = attempt(2, retry, remote)
        retry.assert_not_called()
        self.assertEqual(retained, record)
        self.assertEqual(remote[0].check_runs, [before])

    def test_continue_does_not_admit_body_framing(self):
        valid = b"HTTP/1.1 100 Continue\r\nX-Info: accepted\r\n\r\n"
        for limited in (False, True):
            with self.subTest(limited=limited, valid=True):
                self._run(valid, limited=limited, valid=True)
            for field in (b"cOntent-LENGTH: 0", b"Transfer-encoding: chunked"):
                bad = b"HTTP/1.1 100 Continue\r\n" + field + b"\r\n\r\n"
                for interim in (bad, valid + bad):
                    with self.subTest(
                        limited=limited, field=field, repeated=interim != bad
                    ):
                        self._run(interim, limited=limited, valid=False)
