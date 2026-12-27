"""Exercise the core CLI and real urllib handlers, with only the socket I/O replaced."""

from __future__ import annotations

import io
import json
import os
import runpy
import ssl
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.response import addinfourl

from isolated_working_directory import IsolatedWorkingDirectoryMixin

from review_sensei.providers.gemini import GEMINI_BASE_URL

REVIEW_MODEL = "gemini-3.6-flash"
REVIEW_URL = f"{GEMINI_BASE_URL}/models/{REVIEW_MODEL}:generateContent"
DECISION_URL = f"{GEMINI_BASE_URL}/decisions"
DIFF = """diff --git a/counter.py b/counter.py
--- a/counter.py
+++ b/counter.py
@@ -1 +1 @@
-count += step
+count = step
"""
FINDING = {
    "summary": "The counter loses its prior value.",
    "comments": [
        {
            "path": "counter.py",
            "line": 1,
            "body": "Assignment discards the running total.",
            "category": "correctness",
            "blocking": True,
            "severity": "high",
        }
    ],
    "learning_proposals": [],
}
REVIEW_CONFIG = f"schema: 1\ninference:\n  backend: gemini\n  model: {REVIEW_MODEL}\n"
DECISION_CONFIG = """decision:
  enabled: true
  provider: gemini
  model: gemini-decision-1
  allow_remote: true
  api_key_env: DECISION_GEMINI_KEY
  timeout_ms: 2000
"""
KEYS = {
    "GEMINI_API_KEY": "synthetic-review",
    "DECISION_GEMINI_KEY": "synthetic-decision",
}


def generation(result):
    return {
        "modelVersion": REVIEW_MODEL + "-001",
        "candidates": [
            {
                "finishReason": "STOP",
                "content": {
                    "role": "model",
                    "parts": [
                        {"thought": True, "text": "private-thought-marker"},
                        {"text": json.dumps(result)},
                    ],
                },
            }
        ],
        "usageMetadata": {
            "promptTokenCount": 40,
            "candidatesTokenCount": 20,
            "totalTokenCount": 70,
        },
    }


def decisions(payload, **choices):
    by_suffix = {
        "kind": "behavioral_defect",
        "evidence": "supported",
        "next": "continue",
        "duplicate": "different_concern",
        **choices,
    }
    answers = {}
    for name, question in payload["questions"].items():
        choice = by_suffix[name.rsplit("_", 1)[1]]
        answers[name] = {
            "type": "choice",
            "choice": choice,
            "confidence": 1.0,
            "probabilities": {
                key: float(key == choice) for key in question["criteria"]
            },
        }
    return {
        "answers": answers,
        "usage": {"total_input_tokens": 30, "total_output_tokens": 0},
    }


def witnessed_review(payload, *, valid=True):
    [candidate] = json.loads(payload["contents"][0]["parts"][0]["text"])["candidates"]
    witness = candidate["evidence"][0]["sha256"] if valid else "0" * 64
    return generation(
        {
            candidate["candidate_id"]: {
                "outcome": "supported",
                "evidence_sha256": [witness],
            }
        }
    )


class GeminiCliTests(IsolatedWorkingDirectoryMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        Path("change.diff").write_text(DIFF, encoding="utf-8", newline="\n")
        self.calls = []
        self.review = lambda payload: generation(FINDING)
        self.decide = decisions

    def run_cli(
        self,
        *,
        config=REVIEW_CONFIG + DECISION_CONFIG,
        keys=None,
        args=None,
        decision_url=DECISION_URL,
    ):
        Path(".reviewsensei.yml").write_text(config, encoding="utf-8")
        self.calls.clear()
        environment = KEYS if keys is None else keys

        def intercept(handler, connection, request, *, context):
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual(request.get_method(), "POST")
            url, payload = request.full_url, json.loads(request.data)
            self.calls.append((url, payload, request.timeout))
            if url == REVIEW_URL:
                auth = ("x-goog-api-key", environment["GEMINI_API_KEY"])
                reply = self.review(payload)
            elif url == decision_url:
                auth = (
                    ("x-goog-api-key", environment["DECISION_GEMINI_KEY"])
                    if url == DECISION_URL
                    else ("authorization", "Bearer " + environment["SECONDARY_KEY"])
                )
                reply = self.decide(payload)
            else:
                self.fail(f"unexpected destination: {url}")
            sent = {k.lower(): v for k, v in request.header_items()}
            self.assertEqual(sent.pop(auth[0], None), auth[1])
            self.assertTrue({"authorization", "x-goog-api-key"}.isdisjoint(sent))
            for sentinel in environment.values():
                self.assertNotIn(sentinel, json.dumps([url, sent, payload]))
            headers = Message()
            status = 200
            if isinstance(reply, tuple):
                status, location = reply
                headers["Location"] = location
                reply = {}
            body = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
            response = addinfourl(io.BytesIO(body), headers, url, status)
            response.msg = "synthetic"
            return response

        stdout, stderr = io.StringIO(), io.StringIO()
        if args is None:
            args = [
                "--diff",
                "change.diff",
                "--no-learning-proposals",
                "--format",
                "json",
                "--timeout-seconds",
                "4",
            ]
        with (
            patch.dict(os.environ, environment, clear=True),
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network"),
            ),
            patch("urllib.request.AbstractHTTPHandler.do_open", new=intercept),
            patch.object(sys, "argv", ["review-sensei", *args]),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
            self.assertRaises(SystemExit) as exit_status,
        ):
            runpy.run_module("review_sensei", run_name="__main__")
        out, err = stdout.getvalue(), stderr.getvalue()
        for private in (
            *environment.values(),
            "private-thought-marker",
            "private-refusal-marker",
        ):
            self.assertNotIn(private, out + err)
        return exit_status.exception.code, json.loads(out) if out.strip() else {}, err

    def test_review_then_native_decisions_use_independent_models_and_keys(self):
        code, result, err = self.run_cli()
        self.assertEqual(code, 1, err)
        self.assertEqual([c[0] for c in self.calls], [REVIEW_URL, DECISION_URL])
        _, review, timeout = self.calls[0]
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 4)
        self.assertEqual(set(review), {"generationConfig", "contents"})
        self.assertEqual(
            review["generationConfig"]["responseMimeType"], "application/json"
        )
        self.assertLessEqual(review["generationConfig"]["maxOutputTokens"], 2048)
        self.assertIn("+count = step", review["contents"][0]["parts"][0]["text"])
        _, decision, timeout = self.calls[1]
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 2)
        self.assertEqual(set(decision), {"model", "input", "questions"})
        self.assertEqual(decision["model"], "gemini-decision-1")
        packet = json.loads(decision["input"])["candidates"][0]
        self.assertEqual(packet["original"]["path"], "counter.py")
        self.assertIn("+count = step", packet["evidence"][0]["text"])
        for q in decision["questions"].values():
            self.assertEqual(set(q), {"type", "instructions", "criteria"})
            self.assertEqual(q["type"], "choice")
        self.assertEqual(
            set(decision["questions"]["c0000_evidence"]["criteria"]),
            {"supported", "contradicted", "insufficient_evidence"},
        )
        self.assertTrue(result["comments"][0]["blocking"])
        receipt = result["decision_pass"]
        self.assertEqual(receipt["status"], "complete")
        self.assertEqual(receipt["calls"], 1)
        self.assertEqual(
            receipt["models"],
            [
                {
                    "provider": "gemini",
                    "requested_model": "gemini-decision-1",
                    "actual_model": "unreported",
                    "actual_provider": None,
                    "input_tokens": 30,
                    "output_tokens": 0,
                }
            ],
        )
        self.assertNotIn("+count = step", json.dumps(receipt))

    def test_cross_provider_verification_returns_to_review_key_and_model(self):
        # A hosted GitHub credential binding is *not* assumed in the core CLI.
        url = "https://openrouter.ai/api/v1/systemone"
        config = REVIEW_CONFIG + (
            "decision:\n  enabled: true\n  provider: openrouter\n"
            "  model: typesafe/jev-1.13\n  upstream_provider: typesafe\n"
            "  allow_remote: true\n  api_key_env: SECONDARY_KEY\n"
        )

        def decide(payload):
            self.assertEqual(payload["model"], "typesafe/jev-1.13")
            self.assertFalse(payload["provider"]["allow_fallbacks"])
            self.assertEqual(payload["provider"]["order"], ["typesafe"])
            self.assertTrue(payload["provider"]["require_parameters"])
            self.assertTrue(payload["provider"]["zdr"])
            self.assertEqual(payload["provider"]["data_collection"], "deny")
            answers = decisions(payload, next="verify_further")["answers"]
            return {
                "model": "typesafe/jev-1.13",
                "provider": "TypeSafe",
                "answers": answers,
                "usage": {"input_tokens": 30, "output_tokens": 0},
            }

        def review(payload):
            if len(self.calls) == 1:
                return generation(FINDING)
            return witnessed_review(payload)

        self.review, self.decide = review, decide
        keys = {
            **KEYS,
            "SECONDARY_KEY": "synthetic-external",
            "OPENROUTER_API_KEY": "synthetic-unused",
        }
        code, result, err = self.run_cli(config=config, keys=keys, decision_url=url)
        self.assertEqual(code, 1, err)
        self.assertEqual([c[0] for c in self.calls], [REVIEW_URL, url, REVIEW_URL])
        self.assertTrue(result["comments"][0]["blocking"])
        receipt = result["decision_pass"]
        self.assertEqual((receipt["status"], receipt["calls"]), ("complete", 2))
        self.assertEqual(receipt["models"][0]["provider"], "openrouter")

    def test_cross_provider_redirect_and_missing_key_never_use_a_second_route(self):
        keys = {
            **KEYS,
            "SECONDARY_KEY": "synthetic-external",
            "OPENROUTER_API_KEY": "synthetic-unused-router",
            "OLLAMA_API_KEY": "synthetic-unused-ollama",
            "OPENAI_API_KEY": "synthetic-unused-openai",
        }
        routes = (
            ("cloud-ollama", "clef", "https://ollama.com/v1/systemone", ""),
            ("openai", "gpt-6-luna", "https://api.openai.com/v1/decisions", ""),
            (
                "openrouter",
                "typesafe/jev-1.13",
                "https://openrouter.ai/api/v1/systemone",
                "  upstream_provider: typesafe\n",
            ),
        )
        for provider, model, url, extra in routes:
            with self.subTest(provider=provider):
                config = REVIEW_CONFIG + (
                    "decision:\n  enabled: true\n"
                    f"  provider: {provider}\n  model: {model}\n"
                    "  allow_remote: true\n  api_key_env: SECONDARY_KEY\n" + extra
                )
                without_key = {k: v for k, v in keys.items() if k != "SECONDARY_KEY"}
                code, _, err = self.run_cli(
                    config=config, keys=without_key, decision_url=url
                )
                self.assertEqual(code, 2, err)
                self.assertEqual(self.calls, [])
                # Redirect to the *configured* primary. Even a valid review host
                # must not receive the secondary credential or the decision packet.
                self.decide = lambda _: (302, REVIEW_URL)
                code, result, err = self.run_cli(
                    config=config, keys=keys, decision_url=url
                )
                self.assertEqual(code, 2, err)
                self.assertEqual([c[0] for c in self.calls], [REVIEW_URL, url])
                self.assertEqual(
                    result["comments"][0]["body"], FINDING["comments"][0]["body"]
                )
                self.assertTrue(result["comments"][0]["blocking"])
                receipt = result["decision_pass"]
                self.assertEqual(
                    (receipt["status"], receipt["calls"]), ("incomplete", 1)
                )
                self.assertEqual(receipt["candidates"][0]["action"], "human_review")

    def test_bad_or_refused_decisions_keep_blocker_and_make_no_fallback_call(self):
        def wrong_choice(payload):
            value = decisions(payload)
            value["answers"]["c0000_evidence"]["choice"] = "not_supplied"
            return value

        for reply in (
            lambda _: b'{"answers":',
            lambda _: {"answers": {}},
            lambda p: {
                **decisions(p),
                "prompt_feedback": {
                    "block_reason": "safety",
                    "block_reason_message": "private-refusal-marker",
                },
            },
            wrong_choice,
            lambda _: (302, "https://example.invalid/redirect"),
        ):
            with self.subTest(reply=reply):
                self.decide = reply
                code, result, err = self.run_cli()
                self.assertEqual(code, 2, err)
                self.assertEqual([c[0] for c in self.calls], [REVIEW_URL, DECISION_URL])
                self.assertTrue(result["comments"][0]["blocking"])
                receipt = result["decision_pass"]
                self.assertEqual(receipt["calls"], 1)
                self.assertEqual(receipt["status"], "incomplete")
                self.assertEqual(receipt["candidates"][0]["action"], "human_review")

    def test_published_choice_precision_leaves_the_blocker_for_human_review(self):
        probabilities = {
            "behavioral_defect": 0.99,
            "optional_improvement": 0.004,
            "clarification": 0.003,
            "uncertain": 0.002,
        }

        def reply(payload):
            value = decisions(payload)
            value["answers"]["c0000_kind"].update(
                confidence=0.99, probabilities=probabilities
            )
            return value

        self.decide = reply
        code, result, err = self.run_cli()
        self.assertEqual(code, 2, err)
        self.assertEqual([c[0] for c in self.calls], [REVIEW_URL, DECISION_URL])
        self.assertTrue(result["comments"][0]["blocking"])
        receipt = result["decision_pass"]
        self.assertEqual(receipt["calls"], 1)
        self.assertEqual(receipt["status"], "incomplete")
        candidate = receipt["candidates"][0]
        self.assertEqual(candidate["action"], "human_review")
        self.assertEqual(candidate["assessments"], {})

        # Normalized control with the same labels, choice and confidence.
        probabilities["uncertain"] = 0.003
        code, control, err = self.run_cli()
        self.assertEqual(code, 1, err)
        self.assertEqual(control["comments"], result["comments"])
        self.assertEqual(control["decision_pass"]["status"], "complete")
        self.assertEqual(
            control["decision_pass"]["candidates"][0]["action"], "continue"
        )

    def test_questions_name_their_own_candidate_in_a_shared_batch(self):
        Path("change.diff").write_text(
            DIFF + DIFF.replace("counter.py", "total.py"),
            encoding="utf-8",
            newline="\n",
        )
        self.review = lambda _: generation(
            {
                **FINDING,
                "comments": [
                    FINDING["comments"][0],
                    {**FINDING["comments"][0], "path": "total.py"},
                ],
            }
        )

        def decide(payload):
            packet = json.loads(payload["input"])
            subjects = {c["candidate_id"] for c in packet["candidates"]}
            self.assertEqual(subjects, {"c0000", "c0001"})
            for name, question in payload["questions"].items():
                subject = name.rsplit("_", 1)[0]
                self.assertIn(f"subject {subject} ", question["instructions"])
                for choice in question["criteria"]:
                    self.assertIn(choice, question["instructions"])
            reply = decisions(payload)
            reply["answers"]["c0001_next"] = decisions(payload, next="human_review")[
                "answers"
            ]["c0001_next"]
            return reply

        self.decide = decide
        code, result, err = self.run_cli()
        self.assertEqual(code, 2, err)
        self.assertEqual([c[0] for c in self.calls], [REVIEW_URL, DECISION_URL])
        self.assertEqual(
            {c["path"] for c in result["comments"]}, {"counter.py", "total.py"}
        )
        self.assertEqual(
            [c["action"] for c in result["decision_pass"]["candidates"]],
            ["continue", "human_review"],
        )

    def test_review_refusal_or_incomplete_json_cannot_start_decisions(self):
        for reply in (
            b'{"candidates":',
            {
                "promptFeedback": {
                    "blockReason": "SAFETY",
                    "blockReasonMessage": "private-refusal-marker",
                }
            },
            {
                "candidates": [
                    {
                        **generation(FINDING)["candidates"][0],
                        "finishReason": "MAX_TOKENS",
                    }
                ]
            },
            {
                "candidates": [
                    {**generation(FINDING)["candidates"][0], "finishReason": "SAFETY"}
                ]
            },
            {
                "candidates": [
                    {
                        **generation(FINDING)["candidates"][0],
                        "safetyRatings": [{"blocked": True}],
                    }
                ]
            },
            {**generation(FINDING), "modelVersion": "a-different-review-model"},
            (307, "https://example.invalid/redirect"),
        ):
            with self.subTest(reply=reply):
                self.review = lambda _, reply=reply: reply
                code, _, err = self.run_cli()
                self.assertEqual(code, 2, err)
                self.assertEqual([c[0] for c in self.calls], [REVIEW_URL])

    def test_malformed_review_stops_after_three_same_model_corrections(self):
        self.review = lambda _: {
            "candidates": [
                {
                    "finishReason": "STOP",
                    "content": {"parts": [{"text": "incomplete review JSON"}]},
                }
            ]
        }
        code, _, err = self.run_cli()
        self.assertEqual(code, 2, err)
        self.assertEqual([c[0] for c in self.calls], [REVIEW_URL] * 4)
        for _, payload, _ in self.calls[1:]:
            self.assertNotIn("incomplete review JSON", json.dumps(payload))

    def test_verification_uses_original_review_identity_and_requires_a_supplied_witness(
        self,
    ):
        self.decide = lambda p: decisions(p, next="verify_further")
        for valid in (True, False):
            with self.subTest(valid=valid):

                def review(payload):
                    if len(self.calls) == 1:
                        return generation(FINDING)
                    self.assertLessEqual(
                        payload["generationConfig"]["maxOutputTokens"], 1024
                    )
                    return witnessed_review(payload, valid=valid)

                self.review = review
                code, result, err = self.run_cli()
                self.assertEqual(code, 1 if valid else 2, err)
                self.assertEqual(
                    [c[0] for c in self.calls], [REVIEW_URL, DECISION_URL, REVIEW_URL]
                )
                self.assertEqual(
                    result["decision_pass"]["status"],
                    "complete" if valid else "incomplete",
                )
                self.assertTrue(result["comments"][0]["blocking"])

    def test_decision_budget_and_uncertainty_leave_finding_unresolved(self):
        for choice, extra in (
            ("human_review", ""),
            ("verify_further", "  max_calls: 1\n"),
        ):
            with self.subTest(choice=choice):
                self.decide = lambda p: decisions(p, next=choice)
                code, result, err = self.run_cli(
                    config=REVIEW_CONFIG + DECISION_CONFIG + extra
                )
                self.assertEqual(code, 2, err)
                self.assertEqual([c[0] for c in self.calls], [REVIEW_URL, DECISION_URL])
                self.assertTrue(result["comments"][0]["blocking"])
                self.assertEqual(result["decision_pass"]["status"], "incomplete")

    def test_each_pass_requires_its_selected_credential_before_review(self):
        for key in KEYS:
            with self.subTest(missing=key):
                keys = KEYS.copy()
                del keys[key]
                keys["OLLAMA_API_KEY"] = "unused-synthetic"
                keys["OPENAI_API_KEY"] = "unused-synthetic"
                code, _, err = self.run_cli(keys=keys)
                self.assertEqual(code, 2, err)
                self.assertEqual(self.calls, [])

    def test_plan_is_offline_and_local_profile_cannot_enable_remote_decisions(self):
        code, result, err = self.run_cli(
            args=["plan", "--diff", "change.diff", "--json"]
        )
        self.assertEqual(code, 0, err)
        config = result["provider_configuration"]
        self.assertEqual((config["backend"], config["model"]), ("gemini", REVIEW_MODEL))
        self.assertEqual(config["credential_env"], "GEMINI_API_KEY")
        self.assertEqual(config["decision"]["api_key_env"], "DECISION_GEMINI_KEY")
        self.assertEqual(result["operations"]["provider_calls"], 0)
        self.assertEqual(self.calls, [])
        code, _, err = self.run_cli(
            config="schema: 1\n" + DECISION_CONFIG,
            args=[
                "--profile",
                "local-private",
                "--model",
                "qwen3.5:4b",
                "--diff",
                "change.diff",
                "--format",
                "json",
            ],
        )
        self.assertEqual(code, 2, err)
        self.assertIn("local-only review profile", err)
        self.assertEqual(self.calls, [])

    def test_review_only_and_decision_only_can_be_selected_independently(self):
        code, result, err = self.run_cli(
            config=REVIEW_CONFIG, keys={"GEMINI_API_KEY": KEYS["GEMINI_API_KEY"]}
        )
        self.assertEqual(code, 1, err)
        self.assertEqual([c[0] for c in self.calls], [REVIEW_URL])
        self.assertNotIn("decision_pass", result)
        Path("review.json").write_text(json.dumps(FINDING), encoding="utf-8")
        code, result, err = self.run_cli(
            config="schema: 1\n" + DECISION_CONFIG,
            keys={"DECISION_GEMINI_KEY": KEYS["DECISION_GEMINI_KEY"]},
            args=[
                "--provider",
                "fixture",
                "--fixture-response",
                "review.json",
                "--diff",
                "change.diff",
                "--format",
                "json",
            ],
        )
        self.assertEqual(code, 1, err)
        self.assertEqual([c[0] for c in self.calls], [DECISION_URL])
        self.assertTrue(result["comments"][0]["blocking"])
