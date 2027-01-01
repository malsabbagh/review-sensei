"""Provider-free coverage for the shared verification request boundary."""

from __future__ import annotations

import hashlib
import json
import unittest
from io import BytesIO

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_diagnostics import DecisionReason
from review_sensei.decision_execution import DecisionExecution
from review_sensei.decision_provider import canonical, digest
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.review_verification import (
    VerificationHold,
    VerificationOutputError,
    VerificationRequest,
    apply_verification_hold,
    build_verification_prompt_context,
    execute_verification,
    parse_and_apply_verification_response,
    plan_verification_batches,
)
from review_sensei.validation import DEFAULT_REVIEW_LIMITS


def _hunk(text: str) -> dict[str, str]:
    return {"kind": "reviewed_diff_hunk", "text": text, "sha256": digest(text)}


def _packets():
    path = "src/quoted.py"
    sample = "x" * 635 + "é值"
    shared = [
        _hunk(f'@@ -{i} +{i} @@\n-old()\n+print("{i}:{sample}\\n")\n')
        for i in range(1, 21)
    ]
    return tuple(
        {
            "candidate_id": f"c{index:04d}",
            "original": {"path": path, "body": f"Keep all of this candidate {index}."},
            "fingerprint": digest({"path": path, "index": index}),
            "evidence": [*shared, _hunk(f"+distinct{index}\n")],
            "missing": ["independent_behavioral_verification"],
        }
        for index in range(3)
    )


def _work(*, cap=65_536, spent=26_795, expired=False):
    tracker = ResourceBudgetTracker(
        ResourceBudget.create(max_provider_calls=59, timeout_ms=30_000),
        provider_calls=1,
        prompt_bytes=spent,
        response_bytes=2_146,
    )
    return DecisionExecution(
        tracker,
        DecisionConfiguration(
            max_calls=8, max_input_bytes=cap, max_output_bytes=32_768
        ),
        total_call_limit=59,
        calls=1,
        input_bytes=spent,
        output_bytes=2_146,
        output_reserved=2_146,
        wall_deadline_ms=1 if expired else 30_000,
        wall_clock_ms=lambda: 1,
    )


def _answers(packets, *, outcome="supported"):
    return {
        p["candidate_id"]: {
            "outcome": outcome,
            "evidence_sha256": [p["evidence"][0]["sha256"]],
        }
        for p in packets
    }


class _OfflineHTTP:
    def __init__(self, answers) -> None:
        self.requests: list[bytes] = []
        self.answers = answers
        self.model = "verify-model"
        self.provider = OllamaProvider(
            model=self.model,
            allow_model_override=False,
            require_completion_metadata=True,
            max_output_tokens=1024,
            opener=self.open,
        )

    def open(self, request, timeout, context):
        self.requests.append(request.data)
        return BytesIO(
            canonical(
                {
                    "response": self.answers,
                    "done": True,
                    "done_reason": "stop",
                    "model": self.model,
                    "eval_count": 10,
                }
            ).encode("utf-8")
        )


class SharedVerificationTests(unittest.TestCase):
    context = build_verification_prompt_context(
        {
            "repository": "o/r",
            "base_sha": "a" * 40,
            "head_sha": "b" * 40,
            "diff_sha256": "c" * 64,
        }
    )

    def _plan(self, packets, work, provider, cap=1_048_576):
        return plan_verification_batches(
            packets,
            self.context,
            cap,
            work,
            provider=provider,
            model=provider.model,
            limits=DEFAULT_REVIEW_LIMITS,
        )

    def test_verification_and_followup_do_not_invent_an_output_allowance(self):
        from review_sensei.review_decision import verification_request

        for allowance in (None, 2048, 32768):
            provider = OllamaProvider(model="verify-model", max_output_tokens=allowance)
            [batch] = self._plan(_packets(), _work(), provider)
            followup = verification_request(
                "synthetic",
                model=provider.model,
                provider=provider,
                prompt_cap=262144,
                max_response_bytes=8192,
            )
            explicitly_bounded = verification_request(
                "synthetic",
                model=provider.model,
                provider=provider,
                prompt_cap=262144,
                max_response_bytes=8192,
                output_tokens=4096,
            )
            self.assertEqual(
                explicitly_bounded.max_output_tokens, min(allowance or 4096, 4096)
            )
            for request in (batch.request, followup):
                self.assertEqual(request.max_output_tokens, allowance)
                payload = json.loads(provider.encode_request(request).body)
                options = payload.get("options", {})
                self.assertEqual("num_predict" in options, allowance is not None)
                self.assertEqual(options.get("num_predict"), allowance)

    def test_serialize_admit_dispatch_and_charge_one_lossless_exact_body(self):
        packets = _packets()
        mock = _OfflineHTTP(canonical(_answers(packets)))
        work = _work()
        [item] = self._plan(packets, work, mock.provider)
        assert isinstance(item, VerificationRequest) and item.wire is not None
        unpacked = json.loads(item.request.prompt)
        self.assertIn("Use at most 8 evidence hashes", unpacked["instructions"])
        shared = unpacked.pop("shared_reviewed_diff_hunks")
        unpacked.pop("shared_evidence_rule")
        for row in unpacked["candidates"]:
            table = shared[row["original"]["path"]]
            row["evidence"] = [
                table[ref] if isinstance(ref, str) else ref for ref in row["evidence"]
            ]
        self.assertEqual(unpacked, {**self.context, "candidates": list(packets)})
        self.assertEqual(len(shared["src/quoted.py"]), 20)
        inline = mock.provider.encode_request(
            ProviderRequest(
                prompt=canonical(unpacked), model=mock.model, max_output_tokens=1024
            )
        )
        self.assertGreater(len(inline.body), 38_741)
        self.assertLess(item.wire_bytes, 38_741)
        self.assertNotEqual(item.wire_bytes, len(item.request.prompt.encode("utf-8")))
        self.assertEqual(mock.requests, [])
        records = {p["candidate_id"]: {} for p in packets}
        self.assertIsNone(execute_verification(item, mock.provider, work, records))
        self.assertEqual(mock.requests, [item.wire.body])
        self.assertEqual(item.wire_sha256, hashlib.sha256(mock.requests[0]).hexdigest())
        self.assertEqual(work.input_bytes, 26_795 + len(mock.requests[0]))
        self.assertEqual(work.tracker.prompt_bytes, work.input_bytes)
        self.assertEqual(work.calls, 2)
        self.assertTrue(
            all(
                r == {"action": "continue", "verification": "supported"}
                for r in records.values()
            )
        )

    def test_stays_inline_for_other_paths_or_fetched_evidence(self):
        first, second, _ = _packets()
        second = {
            **second,
            "original": {**second["original"], "path": "src/elsewhere.py"},
        }
        fresh = {
            "kind": "authorized_head_excerpt",
            "path": "src/parent.py",
            "first_line": 2,
            "last_line": 2,
            "head_sha": "b" * 40,
            "text": "same excerpt",
            "sha256": digest("same excerpt"),
        }
        first, second = (
            {**x, "evidence": [x["evidence"][0], fresh]} for x in (first, second)
        )
        mock = _OfflineHTTP("{}")
        [item] = self._plan((first, second), _work(), mock.provider)
        assert isinstance(item, VerificationRequest)
        self.assertEqual(
            json.loads(item.request.prompt),
            {**self.context, "candidates": [first, second]},
        )

    def test_exact_wire_boundary_distinguishes_route_budget_and_deadline(self):
        pkt = _packets()[:1]
        mock = _OfflineHTTP(canonical(_answers(pkt)))
        [item] = self._plan(pkt, _work(), mock.provider)
        assert isinstance(item, VerificationRequest)
        [fits] = self._plan(
            pkt, _work(cap=26_795 + item.wire_bytes), mock.provider, item.wire_bytes
        )
        assert isinstance(fits, VerificationRequest)
        self.assertEqual(item.wire_sha256, fits.wire_sha256)
        for wanted, work, route in (
            (DecisionReason.BUDGET, _work(cap=26_795 + item.wire_bytes - 1), 1_048_576),
            (DecisionReason.PACKET, _work(), item.wire_bytes - 1),
            (DecisionReason.DEADLINE, _work(expired=True), 1_048_576),
        ):
            with self.subTest(wanted=wanted):
                [hold] = self._plan(pkt, work, mock.provider, route)
                assert isinstance(hold, VerificationHold)
                self.assertEqual(hold.reason, wanted)
                records = {"c0000": {}}
                with self.assertLogs(
                    "review_sensei.review_verification", "WARNING"
                ) as captured:
                    apply_verification_hold(hold, records)
                self.assertIn(wanted.value, captured.output[0])
                self.assertEqual(
                    records["c0000"],
                    {"verification": "unavailable", "action": "human_review"},
                )
                self.assertEqual(work.calls, 1)
                self.assertEqual(work.input_bytes, 26_795)
        self.assertEqual(mock.requests, [])

    def test_routes_smaller_intact_candidates_and_skips_indivisible_one(self):
        first, large, last = _packets()
        first = {**first, "evidence": [_hunk("+first")]}
        last = {**last, "evidence": [_hunk("+last")]}
        mock = _OfflineHTTP(canonical(_answers((first, last))))
        work = _work()
        held, item = self._plan((first, large, last), work, mock.provider, 2_500)
        assert isinstance(held, VerificationHold) and isinstance(
            item, VerificationRequest
        )
        self.assertEqual(held.candidate, large)
        self.assertEqual(held.reason, DecisionReason.PACKET)
        self.assertEqual(item.candidates, (first, last))
        records = {p["candidate_id"]: {} for p in (first, large, last)}
        with self.assertLogs("review_sensei.review_verification", "WARNING"):
            apply_verification_hold(held, records)
        self.assertIsNone(execute_verification(item, mock.provider, work, records))
        self.assertEqual(len(mock.requests), 1)
        self.assertEqual(records["c0001"]["action"], "human_review")

    def test_rejects_entire_bad_response_and_never_logs_raw_reply(self):
        first, second = _packets()[:2]
        good = _answers((first, second))
        expected = good["c0001"]["evidence_sha256"]
        cases = {
            "invalid_json": (
                "not JSON but PRIVATE_MARKER",
                '{"c0000": {}, "c0000": {}, "c0001": {}}',
            ),
            "invalid_response_shape": (
                "[]",
                canonical(
                    {
                        **good,
                        "c0001": {"outcome": "ignore", "evidence_sha256": expected},
                    }
                ),
            ),
            "candidate_inventory_mismatch": (
                canonical({"c0000": good["c0000"], "c0099": good["c0001"]}),
            ),
            "evidence_hash_limit_exceeded": (
                canonical(
                    {
                        **good,
                        "c0001": {**good["c0001"], "evidence_sha256": expected * 9},
                    }
                ),
            ),
            "evidence_hash_not_supplied": (
                canonical(
                    {
                        **good,
                        "c0001": {
                            **good["c0001"],
                            "evidence_sha256": [first["evidence"][-1]["sha256"]],
                        },
                    }
                ),
            ),
        }
        for kind, replies in cases.items():
            for raw in replies:
                with self.subTest(kind=kind):
                    records = {"c0000": {}, "c0001": {}}
                    with self.assertRaises(VerificationOutputError) as captured:
                        parse_and_apply_verification_response(
                            (first, second), raw, records
                        )
                    self.assertEqual(captured.exception.reason, kind)
                    self.assertEqual(records, {"c0000": {}, "c0001": {}})
                    mock = _OfflineHTTP(raw)
                    work = _work()
                    [item] = self._plan((first, second), work, mock.provider)
                    assert isinstance(item, VerificationRequest)
                    with self.assertLogs(
                        "review_sensei.review_verification", "WARNING"
                    ) as logs:
                        failed = execute_verification(
                            item, mock.provider, work, records
                        )
                    self.assertEqual(failed, DecisionReason.INVALID_RESPONSE)
                    self.assertIn(f'"reason":"{kind}"', logs.output[0])
                    self.assertIn('"phase":"output_validation"', logs.output[0])
                    self.assertNotIn("PRIVATE_MARKER", logs.output[0])
                    self.assertNotIn("src/quoted.py", logs.output[0])
                    self.assertEqual(work.calls, 2)
                    self.assertTrue(
                        all(
                            r["verification"] == "unavailable"
                            and r["action"] == "human_review"
                            for r in records.values()
                        )
                    )

    def test_valid_insufficient_remains_distinct_without_a_validation_error(self):
        packets = _packets()
        mock = _OfflineHTTP(
            canonical(_answers(packets, outcome="insufficient_evidence"))
        )
        records = {p["candidate_id"]: {} for p in packets}
        work = _work()
        [item] = self._plan(packets, work, mock.provider)
        assert isinstance(item, VerificationRequest)
        with self.assertNoLogs("review_sensei.review_verification", "WARNING"):
            self.assertIsNone(execute_verification(item, mock.provider, work, records))
        self.assertTrue(
            all(
                r["verification"] == "insufficient_evidence"
                and r["action"] == "human_review"
                for r in records.values()
            )
        )

    def test_verification_batches_follow_explicit_wire_and_real_response_space(
        self,
    ):
        many = tuple(
            {
                "candidate_id": f"c{index:04d}",
                "original": {
                    "path": "src/quoted.py",
                    "body": f"Candidate {index}.",
                },
                "fingerprint": digest({"path": "src/quoted.py", "index": index}),
                "evidence": [_hunk(f"+line{index}\n")],
                "missing": ["independent_behavioral_verification"],
            }
            for index in range(14)
        )
        sent_tokens: list[int] = []

        def open_large(request, timeout, context):
            body = json.loads(request.data.decode("utf-8"))
            sent_tokens.append(body["options"]["num_predict"])
            prompt_obj = json.loads(body["prompt"])
            return BytesIO(
                canonical(
                    {
                        "response": canonical(_answers(prompt_obj["candidates"])),
                        "done": True,
                        "done_reason": "stop",
                        "model": "verify-model",
                        "eval_count": 10,
                    }
                ).encode("utf-8")
            )

        provider_8k = OllamaProvider(
            model="verify-model",
            max_output_tokens=8192,
            allow_model_override=False,
            require_completion_metadata=True,
            opener=open_large,
        )
        items_8k = list(self._plan(many, _work(cap=262_144), provider_8k))
        self.assertEqual([len(i.candidates) for i in items_8k], [14])
        self.assertEqual([i.request.max_output_tokens for i in items_8k], [8192])
        records = {p["candidate_id"]: {} for p in many}
        work = _work(cap=262_144)
        for item in items_8k:
            assert isinstance(item, VerificationRequest)
            self.assertIsNone(execute_verification(item, provider_8k, work, records))
        self.assertEqual(sent_tokens, [8192])

        provider_1k = OllamaProvider(
            model="verify-model",
            max_output_tokens=1024,
            allow_model_override=False,
            require_completion_metadata=True,
            opener=open_large,
        )
        items_1k = list(self._plan(many[:5], _work(cap=262_144), provider_1k))
        self.assertEqual([len(i.candidates) for i in items_1k], [5])
        self.assertEqual([i.request.max_output_tokens for i in items_1k], [1024])

        cramped = _work(cap=262_144)
        cramped.output_reserved = cramped.settings.max_output_bytes - 400
        split = list(self._plan(many, cramped, provider_8k))
        self.assertGreater(len(split), 1)
        self.assertEqual(tuple(p for item in split for p in item.candidates), many)
        self.assertTrue(all(item.request.max_response_bytes == 400 for item in split))
        cramped.output_reserved = cramped.settings.max_output_bytes - 20
        held = list(self._plan(many, cramped, provider_8k))
        self.assertTrue(all(isinstance(item, VerificationHold) for item in held))
        self.assertEqual(tuple(item.candidate for item in held), many)
        self.assertEqual(sent_tokens, [8192])

    def test_chat_verification_requests_json_without_relying_on_evidence(self):
        from unittest.mock import patch
        from urllib.error import HTTPError

        from review_sensei.providers.openai_compatible import OpenAICompatibleProvider

        provider = OpenAICompatibleProvider(
            model="gpt-6.2-sol",
            api_key="fixture-only-key",
            reasoning_effort="medium",
            allow_model_override=False,
            require_completion_metadata=True,
            max_output_tokens=32768,
        )
        work = _work()
        [item] = self._plan(_packets()[:1], work, provider)
        self.assertIsInstance(item, VerificationRequest)
        records = {"c0000": {}}
        error = HTTPError(
            "https://api.openai.com/v1/chat/completions",
            400,
            "private-reason",
            {"X-Detail": "private-header"},
            BytesIO(b"private-body"),
        )
        with (
            patch.object(provider._safe_opener, "open", side_effect=error) as post,
            self.assertLogs("review_sensei", "WARNING") as logs,
        ):
            result = execute_verification(item, provider, work, records)
        post.assert_called_once()
        request = post.call_args.args[0]
        self.assertEqual(request.data, item.wire.body)
        body = json.loads(request.data)
        self.assertEqual(body["response_format"], {"type": "json_object"})
        [message] = body["messages"]
        self.assertIn("JSON", json.loads(message["content"])["instructions"])
        self.assertEqual(result, DecisionReason.TRANSPORT_ERROR)
        self.assertEqual(records["c0000"]["verification"], "unavailable")
        self.assertEqual(records["c0000"]["action"], "human_review")
        diagnostics = "\n".join(logs.output)
        self.assertIn('"http_status":400', diagnostics)
        self.assertIn('"category":"http_outcome_uncertain"', diagnostics)
        self.assertNotIn("private-", diagnostics)
        self.assertNotIn("fixture-only-key", diagnostics)
        self.assertNotIn("src/quoted.py", diagnostics)

    def test_provider_error_logs_closed_diagnostic_without_raw_message(self):
        from review_sensei.errors import ProviderHTTPRejected

        pkt = _packets()[:1]

        def open_truncated(request, timeout, context):
            return BytesIO(
                canonical(
                    {
                        "response": '{"c0000":',
                        "done": True,
                        "done_reason": "length",
                        "model": "verify-model",
                        "eval_count": 1024,
                    }
                ).encode("utf-8")
            )

        prov_trunc = OllamaProvider(
            model="verify-model",
            allow_model_override=False,
            require_completion_metadata=True,
            max_output_tokens=1024,
            opener=open_truncated,
        )
        [item] = self._plan(pkt, _work(), prov_trunc)
        assert isinstance(item, VerificationRequest)
        records = {"c0000": {}}
        with self.assertLogs("review_sensei.review_verification", "WARNING") as logs:
            failed = execute_verification(item, prov_trunc, _work(), records)
        self.assertEqual(failed, DecisionReason.TRANSPORT_ERROR)
        self.assertIn('"reason":"provider_output_truncated"', logs.output[0])
        self.assertNotIn("did not stop normally", logs.output[0])

        def open_rejected(request, timeout, context):
            raise ProviderHTTPRejected("secret upstream payload body")

        prov_rej = OllamaProvider(
            model="verify-model",
            allow_model_override=False,
            require_completion_metadata=True,
            max_output_tokens=1024,
            opener=open_rejected,
        )
        [item_rej] = self._plan(pkt, _work(), prov_rej)
        assert isinstance(item_rej, VerificationRequest)
        records_rej = {"c0000": {}}
        with self.assertLogs("review_sensei.review_verification", "WARNING") as logs:
            failed_rej = execute_verification(item_rej, prov_rej, _work(), records_rej)
        self.assertEqual(failed_rej, DecisionReason.TRANSPORT_ERROR)
        self.assertIn('"reason":"provider_http_rejected"', logs.output[0])
        self.assertNotIn("secret upstream payload body", logs.output[0])
