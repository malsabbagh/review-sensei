"""Keep interim response framing in the same transaction as the final response."""

import io
import json
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchOutputRecord,
)

from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.transport import _CancellationSafeHTTPSConnection
from tests.github import test_v6_primary_call_budget as pilot


class InformationalResponseTest(unittest.TestCase):
    def _run(self, interim, *, limited, valid):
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
        body = json.dumps(
            {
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
        ).encode()
        ok = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
        rate_limit = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n"
        # A retry, if permitted, would receive a complete and usable response.
        wires = [interim + (rate_limit if limited else ok), ok]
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
        else:
            self.assertEqual(result.check_conclusion, "action_required")
            (check,) = harness.fixture.pr.check_runs
            self.assertEqual(
                (check["head_sha"], check["conclusion"]),
                (config.head_sha, "action_required"),
            )
            self.assertGreater(usage.output_reserved, 0)
            self.assertFalse(harness.fixture.pr.reviews)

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
