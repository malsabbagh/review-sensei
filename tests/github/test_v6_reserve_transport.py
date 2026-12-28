"""Exercise hosted call accounting through an offline, HTTP-shaped transport."""

import io
import json
import unittest
from dataclasses import replace
from http.client import HTTPResponse
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchOutputRecord,
)

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.execution import execute_call
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.openai_compatible import OpenAICompatibleProvider
from review_sensei.providers.transport import _CancellationSafeHTTPSConnection
from tests.github import test_v6_primary_call_budget as pilot
from tests.support.provider_common_flow_contract import assert_transport_admission


class ReserveTransportTests(unittest.TestCase):
    def _run(
        self,
        statuses,
        *,
        reserve,
        retry_after=0,
        gateway=False,
        framing="exact",
        version="1.1",
        restart=False,
    ):
        harness = pilot.PrimaryCallBudgetTests()
        self.addCleanup(harness.doCleanups)
        config, _, decision = harness._prepare([0], cap=1)
        context = config.fresh_analysis_context_loader()
        requests, messages = [], []
        wire_reads, unread = [], []
        error_body = b"do not read"
        if framing == "chunked_ows":
            error_body = (
                f"{len(error_body):x}\r\n".encode() + error_body + b"\r\n0\r\n\r\n"
            )
        elapsed, timeouts = [0.0], []
        slow = framing in {"slow_fixed", "slow_chunked", "slow_headers"}

        class TrackedWire(io.BytesIO):
            def readinto1(self, buf):
                # Deliver the headers separately, then dribble out a byte per
                # receive. Every individual read is within the initial timeout.
                end = self.getvalue().find(b"\r\n\r\n")
                header_end = len(self.getvalue()) if end < 0 else end + 4
                if self.tell() < header_end and framing != "slow_headers":
                    return super().readinto(memoryview(buf)[: header_end - self.tell()])
                if framing in {"neg", "too_large"}:
                    if self.tell() == header_end:
                        size_line = (
                            self.getvalue().index(b"\r\n", header_end) + 2 - header_end
                        )
                        return super().readinto(memoryview(buf)[:size_line])
                wire_reads.append(len(buf))
                if not slow:
                    return super().readinto(memoryview(buf)[:128])
                elapsed[0] += 0.4
                return super().readinto(memoryview(buf)[:1])

            def read(self, size=-1):
                if slow:
                    elapsed[0] += 0.4 * min(size, len(self.getvalue()) - self.tell())
                wire_reads.append(size)
                return super().read(size)

            def readline(self, size=-1):
                line = super().readline(size)
                if framing == "slow_headers" or (
                    slow and self.tell() > self.getvalue().index(b"\r\n\r\n") + 4
                ):
                    elapsed[0] += 0.4 * len(line)
                return line

            def close(self):
                if not self.closed:
                    unread.append(len(self.getvalue()) - self.tell())
                super().close()

        def open_fixture(request, **_):
            assert_transport_admission(request)
            requests.append(request.data)
            status = statuses[len(requests) - 1]
            if status is None:
                raise TimeoutError("lost response")
            if status != 200:
                if framing == "no_error_wire":
                    raise HTTPError(request.full_url, status, "no wire", {}, None)
                prefix = f"HTTP/{version} {status} Error\r\nRetry-After: {retry_after}\r\n".encode()
                fixed = f"Content-Length: {len(error_body)}\r\n".encode()
                if framing == "chunked_ows":
                    fixed = b"Transfer-Encoding: \tChUnKeD \t\r\n"
                tail = {
                    "error_eof": b"",
                    "error_partial": b"X-Pending: v",
                    "error_defect": b"broken header\r\n",
                    "error_mixed": b"Transfer-Encoding: chunked\r\n",
                    "error_duplicate": fixed,
                    "error_folded": b" another line\r\n",
                    "error_control": b"X-Type: test\x00text\r\n",
                    "error_retry": b"Retry-After: 1\r\n",
                }.get(framing, b"")
                data = prefix + fixed + tail
                if framing not in {"error_eof", "error_partial"}:
                    data += b"\r\n" + error_body
                if framing == "error_status":
                    data = data.replace(b" 429 ", b" +429 ")
                sock = Mock()
                sock.makefile.return_value = TrackedWire(data)
                response = _CancellationSafeHTTPSConnection.response_class(
                    sock, method="POST"
                )
                try:
                    response.begin()
                except BaseException:
                    response.close()
                    raise
                raise HTTPError(
                    request.full_url, status, "error", response.headers, response
                )
            body = json.dumps(
                {
                    "model": "gpt-4o-mini",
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
            if framing == "unframed":
                wrapper = io.BytesIO(body)
                wrapper.status = 200
                return wrapper
            # Exercise the actual sized reader. A short body can itself be a
            # complete, valid empty review even when the server promised more.
            endings = {
                "chunked_ows": b"0\r\n\r\n",
                "slow_chunked": b"0\r\n\r\n",
                "chunked": b"0\r\n\r\n",
                "trailers": b"0\r\nX-Receipt: complete\r\n\r\n",
                "short_chunk": b"",
                "missing_blank": b"0\r\n",
                "missing_trailer_end": b"0\r\nX-Receipt: incomplete\r\n",
                "bare_lf": b"0\r\n\n",
                "oversize_trailers": b"0\r\n" + b"X-Receipt: 123\r\n" * 1500 + b"\r\n",
                "exact_trailers": b"0\r\nX:" + b"x" * (16 * 1024 - 6) + b"\r\n\r\n",
                "bad_trailer": b"0\r\nno colon\r\n\r\n",
                "length_trailer": b"0\r\nX-Receipt: yes\r\ncOnTeNt-LeNgTh: 0\r\n\r\n",
                "transfer_trailer": b"0\r\nTRANSFER-encoding: chunked\r\n\r\n",
                "stream_trailer": b"0\r\nContent-Type: text/event-stream\r\n\r\n",
                "encoding_trailer": b"0\r\nContent-Encoding: gzip\r\n\r\n",
                "range_trailer": b"0\r\ncOnTeNt-RaNgE: bytes 0-9/20\r\n\r\n",
                "range_chunk": b"0\r\n\r\n",
                "encoded_chunk": b"0\r\n\r\n",
                "chunked_stream": b"0\r\n\r\n",
                "signed_zero": b"-0\r\n\r\n",
                "mixed": b"0\r\n\r\n",
                "duplicate": b"0\r\n\r\n",
            }
            headers = {
                "json": f"Content-Length: {len(body)}\r\nContent-Type: application/json",
                "identity": f"Content-Length: {len(body)}\r\nContent-Encoding: \tIdEnTiTy ",
                "gzip": f"Content-Length: {len(body)}\r\nContent-Encoding: gzip",
                "range": f"Content-Length: {len(body)}\r\nContent-Range: bytes 0-{len(body) - 1}/{len(body) + 50}",
                "range_chunk": f"Transfer-Encoding: chunked\r\nContent-Range: bytes 0-{len(body) - 1}/*",
                "encoded_chunk": "Transfer-Encoding: chunked\r\nContent-Encoding: br",
                "duplicate_encoding": f"Content-Length: {len(body)}\r\nContent-Encoding: identity\r\ncontent-encoding: identity",
                "combined_encoding": f"Content-Length: {len(body)}\r\nContent-Encoding: gzip, identity",
                "json_utf8": f'Content-Length: {len(body)}\r\nCONTENT-type: Application/JSON; Charset="UTF-8"',
                "stream": f"Content-Length: {len(body)}\r\nContent-Type: text/event-stream",
                "chunked_stream": "Transfer-Encoding: chunked\r\ncOntent-Type: Text/Event-Stream; charset=utf-8",
                "conflicting_types": f"Content-Length: {len(body)}\r\nContent-Type: application/json\r\ncontent-type: text/event-stream",
                "combined_types": f"Content-Length: {len(body)}\r\nContent-Type: application/json; charset=utf-8, text/event-stream",
                "chunked_ows": "Transfer-Encoding: \tChUnKeD \t",
                "exact": f"Content-Length: {len(body)}",
                "untimed": f"Content-Length: {len(body)}",
                "slow_fixed": f"Content-Length: {len(body)}",
                "slow_headers": f"Content-Length: {len(body)}",
                "header_defect": f"Content-Length: {len(body)}\r\nbroken header",
                "close": "Connection: close",
                "short": f"Content-Length: {len(body) + 1}",
                "conflict": f"Content-Length: {len(body)}\r\nContent-Length: {len(body) + 1}",
                "invalid": "Content-Length: invalid",
                "mixed": f"Transfer-Encoding: chunked\r\nContent-Length: {len(body)}",
                "duplicate": "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            }.get(framing, "Transfer-Encoding: chunked")
            if framing in endings:
                body = f"{len(body):x}\r\n".encode() + body + b"\r\n" + endings[framing]
            elif framing == "oversize_framing":
                extension = b";x=" + b"a" * 32768 + b"\r\n"
                body = (
                    b"2"
                    + extension
                    + body[:2]
                    + b"\r\n"
                    + f"{len(body) - 2:x}".encode()
                    + extension
                    + body[2:]
                    + b"\r\n0\r\n\r\n"
                )
            elif framing == "split":
                body = (
                    b'2;id="a;b"\r\n'
                    + body[:2]
                    + b"\r\n"
                    + f"{len(body) - 2:X};foo=bar\r\n".encode()
                    + body[2:]
                    + b"\r\n00;last\r\n\r\n"
                )
            elif headers == "Transfer-Encoding: chunked":
                size = f"{len(body):x}".encode()
                header = {
                    "signed": b"+" + size,
                    "neg": b"-1",
                    "bad_extension": size + b";x=",
                    "bad_delimiter": size,
                    "too_large": b"F" * 128,
                }[framing]
                delimiter = b"!!" if framing == "bad_delimiter" else b"\r\n"
                body = header + b"\r\n" + body + delimiter + b"0\r\n\r\n"
            sock = Mock()
            sock.settimeout.side_effect = timeouts.append
            sock.makefile.return_value = TrackedWire(
                f"HTTP/{version} 200 OK\r\n{headers}\r\n\r\n".encode() + body
            )
            response_type = (
                HTTPResponse
                if framing == "untimed"
                else _CancellationSafeHTTPSConnection.response_class
            )
            response = response_type(sock, method="POST")
            try:
                response.begin()
            except BaseException:
                response.close()
                raise
            if framing == "header_defect":
                self.assertTrue(response.headers.defects)
            return response

        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini",
            api_key="fixture",
            timeout_seconds=1 if slow else 120,
            require_completion_metadata=True,
            base_url="https://gateway.example.invalid/v1"
            if gateway
            else "https://api.openai.com/v1",
            allow_custom_endpoint=gateway,
        )
        context.service.provider = provider
        context = replace(
            context,
            provider_name=provider.name,
            model_name=provider.model,
            provider_call_reserve=reserve,
            review_deadline_seconds=20,
        )
        config = replace(
            config,
            # Exercise the same post-delivery check against the simulated
            # PR as the hosted CLI. The accounting fixture omits it by default.
            capabilities=(*config.capabilities, "check_publish"),
            fresh_analysis_context_loader=lambda: context,
            step_summary_sink=messages.append,
        )
        with (
            patch.object(provider._safe_opener, "open", side_effect=open_fixture),
            patch.object(provider, "_send", wraps=provider._send) as sent,
            patch("review_sensei.providers.transport.monotonic", lambda: elapsed[0]),
        ):
            result = harness.fixture.run_pilot(config)
        if slow:
            self.assertGreaterEqual(elapsed[0], 1)
            self.assertEqual(result.status, "hold")
            self.assertEqual(len(unread), 1)
            self.assertGreater(unread[0], 0)
            self.assertGreaterEqual(len(timeouts), 3)
            self.assertGreater(timeouts[0], timeouts[-1])
            self.assertTrue(0 < timeouts[-1] <= 0.21)
        if framing in {"oversize_trailers", "oversize_framing"}:
            self.assertGreater(unread[0], 0, "stop when the metadata budget runs out")
        if framing in {
            "range",
            "range_chunk",
            "gzip",
            "encoded_chunk",
            "duplicate_encoding",
            "combined_encoding",
            "stream",
            "chunked_stream",
            "conflicting_types",
            "combined_types",
        }:
            self.assertFalse(
                wire_reads,
                "reject an unsupported representation before reading review data",
            )
        if framing in {"neg", "too_large"}:
            self.assertFalse(
                wire_reads, "reject an invalid size before reading chunk data"
            )
        self.assertEqual(len(requests), len(statuses))
        if statuses[0] == 429 and framing not in {
            "no_error_wire",
            "error_eof",
            "error_partial",
        }:
            self.assertGreaterEqual(unread[0], len(error_body))
        self.assertFalse(decision.requests)
        self.assertEqual(result.operation_model_calls_total, len(requests))
        (check,) = harness.fixture.pr.check_runs
        self.assertEqual(check["name"], "ReviewSensei")
        self.assertEqual(check["head_sha"], config.head_sha)
        self.assertEqual(check["id"], result.check_run_id)
        self.assertEqual(check["status"], "completed")
        self.assertEqual(check["conclusion"], result.check_conclusion)
        self.assertEqual(
            check["conclusion"],
            "success" if result.status == "completed" else "action_required",
        )
        record = (
            BatchOutputRecord if result.status == "completed" else BatchAttemptRecord
        )
        ((output, _),) = harness.fixture.checkpoints(record)
        usage = output.accounting.usage
        if len(statuses) == 1 and result.status == "hold":
            # Compare the durable charge with the actual admitted request.
            sent.assert_called_once()
            admitted = sent.call_args.args[1].max_response_bytes
            self.assertGreater(admitted, 0)
            self.assertEqual(usage.metered_calls, 1)
            # Only the fully framed first-party rejection fixture proves
            # no output was generated. All uncertain calls retain it all.
            released = statuses == [429] and framing == "exact" and not gateway
            self.assertEqual(usage.output_reserved, 0 if released else admitted)
        self.assertEqual(usage.metered_calls, len(requests))
        self.assertEqual(usage.input_bytes, sum(map(len, requests)))
        warnings = [m for m in messages if "Provider call reserve" in m]
        if len(requests) > 1:
            self.assertEqual(len(warnings), 1)
            self.assertIn(
                f"used {len(requests) - 1} of {reserve} extra primary calls",
                warnings[0],
            )
        else:
            self.assertFalse(warnings)
        if result.status != "completed":
            self.assertFalse(harness.fixture.pr.reviews)
        if restart:
            # Only the simulated remote PR and coordinator survive. Rebuild
            # the runner, provider, service and budget from the initial inputs.
            cold = pilot.PrimaryCallBudgetTests()
            self.addCleanup(cold.doCleanups)
            again, _, cold_decision = cold._prepare([0], cap=1)
            cold.fixture.pr, cold.fixture.store = (
                harness.fixture.pr,
                harness.fixture.store,
            )
            fresh = again.fresh_analysis_context_loader()
            adapter = OpenAICompatibleProvider(
                model=provider.model,
                api_key="fixture",
                require_completion_metadata=True,
                base_url=provider.base_url,
                allow_custom_endpoint=gateway,
            )
            fresh.service.provider = adapter
            fresh = replace(
                fresh,
                provider_name=adapter.name,
                model_name=adapter.model,
                provider_call_reserve=reserve,
                review_deadline_seconds=20,
            )
            again = replace(
                again,
                run_attempt=2,
                capabilities=config.capabilities,
                fresh_analysis_context_loader=lambda: fresh,
            )
            original_check = dict(check)
            self.assertEqual(original_check["conclusion"], "action_required")
            with patch.object(
                adapter, "_send", side_effect=AssertionError("duplicate submission")
            ) as resend:
                resumed = cold.fixture.run_pilot(again)
            resend.assert_not_called()
            self.assertFalse(cold_decision.requests)
            self.assertEqual(resumed.status, "hold")
            self.assertEqual(resumed.diagnostic, "unresolved_durable_hold")
            self.assertEqual(resumed.model_calls_started, 0)
            self.assertEqual(resumed.operation_model_calls_total, len(statuses))
            ((retained, _),) = cold.fixture.checkpoints(BatchAttemptRecord)
            self.assertEqual(retained, output)
            self.assertEqual(retained.accounting.usage.metered_calls, len(statuses))
            self.assertGreater(usage.output_reserved, 0)
            self.assertEqual(
                retained.accounting.usage.output_reserved, usage.output_reserved
            )
            self.assertFalse(cold.fixture.pr.reviews)
            self.assertEqual(cold.fixture.pr.check_runs, [original_check])
        return result, usage

    def test_hosted_chat_rejects_custom_opener_before_calling_it(self):
        injected = Mock()
        with self.assertRaisesRegex(ValueError, "built-in HTTPS"):
            OpenAICompatibleProvider(
                model="gpt-4o-mini",
                api_key="fixture",
                require_completion_metadata=True,
                opener=injected,
            )
        self.assertFalse(injected.mock_calls)

    def test_incomplete_http_response_retains_output_even_with_valid_review_json(self):
        for framing in (
            "range",
            "range_chunk",
            "range_trailer",
            "json",
            "identity",
            "gzip",
            "encoded_chunk",
            "encoding_trailer",
            "duplicate_encoding",
            "combined_encoding",
            "json_utf8",
            "stream",
            "chunked_stream",
            "conflicting_types",
            "combined_types",
            "stream_trailer",
            "exact",
            "unframed",
            "untimed",
            "header_defect",
            "slow_fixed",
            "slow_chunked",
            "slow_headers",
            "chunked",
            "chunked_ows",
            "trailers",
            "split",
            "signed",
            "neg",
            "signed_zero",
            "too_large",
            "oversize_trailers",
            "exact_trailers",
            "oversize_framing",
            "bad_delimiter",
            "bad_extension",
            "bad_trailer",
            "length_trailer",
            "transfer_trailer",
            "close",
            "missing_blank",
            "missing_trailer_end",
            "bare_lf",
            "short",
            "conflict",
            "invalid",
            "short_chunk",
            "mixed",
            "duplicate",
        ):
            with self.subTest(framing=framing):
                result, usage = self._run(
                    [200], reserve=1, framing=framing, restart=framing == "short"
                )
                self.assertEqual(usage.transport_retries, 0)
                if framing in {
                    "json",
                    "identity",
                    "json_utf8",
                    "exact",
                    "chunked",
                    "chunked_ows",
                    "trailers",
                    "split",
                    "exact_trailers",
                }:
                    self.assertEqual(result.status, "completed", result.diagnostic)
                    self.assertEqual(usage.output_reserved, 0)
                else:
                    self.assertEqual(result.status, "hold")
                    self.assertGreater(usage.output_reserved, 0)

    def test_transient_rejection_costs_one_call_and_retry_uses_reserve(self):
        for framing in ("exact", "chunked_ows"):
            with self.subTest(framing=framing):
                result, usage = self._run([429, 200], reserve=1, framing=framing)
                self.assertEqual(result.status, "completed", result.diagnostic)
                self.assertEqual(usage.transport_retries, 1)
                self.assertEqual(usage.output_reserved, 0)

    def test_cold_restart_after_framed_rate_limit_and_lost_retry_keeps_both_calls(self):
        # A verified first-party rejection releases only its own reservation.
        # The second send loses its response and must never be replayed.
        result, usage = self._run([429, None], reserve=1, restart=True)
        self.assertEqual(result.status, "hold")
        self.assertEqual(result.model_calls_started, 2)
        self.assertEqual(usage.metered_calls, 2)
        self.assertEqual(usage.transport_retries, 1)
        self.assertGreater(usage.output_reserved, 0)

    def test_actual_opener_retries_a_framed_rate_limit_using_the_reserve(self):
        harness = pilot.PrimaryCallBudgetTests()
        self.addCleanup(harness.doCleanups)
        config, _, decision = harness._prepare([0], cap=1)
        context = config.fresh_analysis_context_loader()
        body = json.dumps(
            {
                "model": "gpt-4o-mini",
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
        wires = (
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 4\r\n\r\nbusy",
            b"HTTP/1.1 200 OK\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body,
        )
        sockets = []

        def connect(connection):
            self.assertEqual(connection.host, "api.openai.com")
            self.assertLess(len(sockets), len(wires))
            connection.sock = Mock()
            connection.sock.makefile.return_value = io.BytesIO(wires[len(sockets)])
            sockets.append(connection.sock)

        # Exercise urllib's real HTTPError handler and the request deadline.
        # Only replace the connection, before DNS or network activity.
        with (
            patch("urllib.request.getproxies", return_value={}),
            patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")),
            patch.object(_CancellationSafeHTTPSConnection, "connect", connect),
        ):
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
            result = harness.fixture.run_pilot(
                replace(config, fresh_analysis_context_loader=lambda: context)
            )
        self.assertEqual(result.status, "completed", result.diagnostic)
        self.assertEqual(len(sockets), 2)
        self.assertTrue(all(sock.sendall.called for sock in sockets))
        self.assertTrue(all(sock.makefile.return_value.closed for sock in sockets))
        self.assertEqual(result.operation_model_calls_total, 2)
        self.assertFalse(decision.requests)
        ((output, _),) = harness.fixture.checkpoints(BatchOutputRecord)
        usage = output.accounting.usage
        self.assertEqual(usage.metered_calls, 2)
        self.assertEqual(usage.transport_retries, 1)
        self.assertEqual(usage.output_reserved, 0)

    def test_http_10_never_qualifies_chunked_success_or_retry(self):
        for status in (200, 429):
            with self.subTest(status=status):
                result, usage = self._run(
                    [status], reserve=1, framing="chunked_ows", version="1.0"
                )
                self.assertEqual(result.status, "hold")
                self.assertEqual(usage.metered_calls, 1)
                self.assertEqual(usage.transport_retries, 0)
                self.assertGreater(usage.output_reserved, 0)
        # A complete response with a fixed length remains well framed.
        result, usage = self._run([429, 200], reserve=1, version="1.0")
        self.assertEqual(result.status, "completed", result.diagnostic)
        self.assertEqual(usage.transport_retries, 1)
        self.assertEqual(usage.output_reserved, 0)

    def test_first_party_rate_limit_requires_a_complete_http_head(self):
        for framing in (
            "no_error_wire",
            "error_eof",
            "error_partial",
            "error_defect",
            "error_mixed",
            "error_duplicate",
            "error_folded",
            "error_control",
            "error_status",
            "error_retry",
        ):
            with self.subTest(framing=framing):
                result, usage = self._run([429], reserve=1, framing=framing)
                self.assertEqual(result.status, "hold")
                self.assertGreater(usage.output_reserved, 0)
                self.assertEqual(usage.transport_retries, 0)
                self.assertEqual(usage.metered_calls, 1)

    def test_only_verified_first_party_rate_limits_can_release_hosted_output(self):
        for status in (301, 303, 307, 308, 400, 408, 409, 499):
            with self.subTest(status=status):
                result, usage = self._run([status], reserve=1)
                self.assertEqual(result.status, "hold")
                self.assertEqual(usage.metered_calls, 1)
                self.assertGreater(usage.output_reserved, 0)
                self.assertEqual(usage.transport_retries, 0)

    def test_custom_gateway_cannot_prove_pre_execution_rejection_by_status(self):
        for status in (400, 408, 429):
            with self.subTest(status=status):
                result, usage = self._run([status], reserve=1, gateway=True)
                self.assertEqual(result.status, "hold")
                self.assertEqual(usage.metered_calls, 1)
                self.assertGreater(usage.output_reserved, 0)
                self.assertEqual(usage.transport_retries, 0)

    def test_hosted_5xx_never_retries_an_uncertain_generation(self):
        for gateway in (False, True):
            for status in (500, 501, 502, 503, 504, 599):
                # A full reservation can stop an attempted retry. Check
                # admission itself so that cannot mask a transient 5xx.
                with (
                    self.subTest(status=status, gateway=gateway),
                    patch.object(
                        ResourceBudgetTracker,
                        "admit_transport_retry",
                        side_effect=AssertionError("5xx requested retry admission"),
                    ) as retry,
                ):
                    result, usage = self._run(
                        [status], reserve=1, gateway=gateway, restart=status == 503
                    )
                    retry.assert_not_called()
                    self.assertEqual(result.status, "hold")
                    self.assertEqual(
                        result.diagnostic, "v6_batch_unverified:provider_failed"
                    )
                    self.assertEqual(usage.metered_calls, 1)
                    self.assertGreater(usage.output_reserved, 0)
                    self.assertEqual(usage.transport_retries, 0)

    def test_call_limit_retry_limit_and_deadline_are_independent(self):
        for statuses, reserve, delay, reason, retries in (
            ([429], 0, 0, "provider_call_limit", 0),
            ([429, 429], 1, 0, "provider_call_limit", 1),
            ([429, 429, 429], 32, 0, "transport_retry_exhausted", 2),
            ([429], 32, 300, "deadline_exceeded", 0),
            ([400], 32, 0, "provider_failed", 0),
        ):
            with self.subTest(statuses=statuses, reason=reason):
                result, usage = self._run(statuses, reserve=reserve, retry_after=delay)
                self.assertEqual(result.diagnostic, f"v6_batch_unverified:{reason}")
                self.assertEqual(usage.transport_retries, retries)

    def test_retry_must_fit_remaining_serialized_input_before_backoff(self):
        request = ProviderRequest(prompt="Synthetic review", max_response_bytes=256)
        resource = ResourceBudget.create(max_provider_calls=2)

        def reject(req, **_):
            assert_transport_admission(req)
            bodies.append(req.data)
            raise HTTPError(req.full_url, 429, "busy", {"Retry-After": "5"}, None)

        provider = OpenAICompatibleProvider(
            model="gpt-4o-mini", api_key="fixture", opener=reject
        )
        body = provider.encode_request(request).body
        for shortfall in (1, 0):
            with self.subTest(shortfall=shortfall):
                bodies, waits = [], []
                tracker = ResourceBudgetTracker(
                    resource, monotonic=lambda: 0.0, sleeper=waits.append
                )
                budgets = ReviewWorkBudgets(
                    mode="unified",
                    batch_prompt_bytes=len(body) - shortfall,
                ).effective(limits=request.limits, resource=resource, mode="discovery")
                result = execute_call(
                    request,
                    provider=provider,
                    validate=lambda response: response.text,
                    tracker=tracker,
                    budgets=budgets,
                )
                self.assertEqual(
                    result.diagnostic,
                    "prompt_budget" if shortfall else "provider_call_limit",
                )
                self.assertEqual(bodies, [] if shortfall else [body, body])
                self.assertEqual(tracker.charged_input_bytes, sum(map(len, bodies)))
                self.assertEqual(waits, [] if shortfall else [5.0])
                self.assertEqual(tracker.transport_retries, 0 if shortfall else 1)

    def test_backoff_cannot_consume_the_entire_remaining_deadline(self):
        tracker = ResourceBudgetTracker(
            ResourceBudget.create(timeout_ms=5000), monotonic=lambda: 0.0
        )
        self.assertIsNone(tracker.admit_transport_retry(4.999))
        self.assertEqual(tracker.admit_transport_retry(5.0), "deadline_exceeded")

    def test_lost_response_retains_unknown_output_even_with_full_reserve(self):
        with self.assertLogs("review_sensei", level="WARNING") as captured:
            result, usage = self._run([None], reserve=32, restart=True)
        self.assertEqual(result.diagnostic, "v6_batch_unverified:provider_failed")
        self.assertEqual(usage.output_reserved, 1024 * 1024)
        self.assertEqual(usage.output_bytes, 0)
        self.assertEqual(usage.transport_retries, 0)
        self.assertEqual(usage.metered_calls, 1)
        messages = [record.getMessage() for record in captured.records]

        def diagnostic(name):
            prefix = f"review-sensei: {name} "
            (value,) = [
                m.removeprefix(prefix) for m in messages if m.startswith(prefix)
            ]
            return json.loads(value)

        self.assertEqual(diagnostic("provider_diagnostic"), {"category": "timeout"})
        self.assertEqual(
            diagnostic("transport_retry_stopped"),
            {
                "stopped_by": "output_budget",
                "call": 1,
                "output_bytes": 0,
                "output_reserved": usage.output_reserved,
            },
        )
