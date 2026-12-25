"""Synthetic privacy corpus, quoted-key redaction, and CLI task-scope tests."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from review_sensei_github import cli as github_cli

from review_sensei.cli import review_command
from review_sensei.models import ProviderRequest, ProviderResponse
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.request_packing import (
    PRIMARY_WIRE_ADMISSION_POLICY,
    EncodedRequest,
    consume_transport,
    dispatch_primary,
    pack_primary,
    primary_wire_adapter,
)
from review_sensei.sanitization import (
    SanitizationSession,
    SanitizedTextResult,
    sanitization_scope,
    sanitize_text,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_PATH = REPO_ROOT / "evaluation" / "privacy" / "corpus.json"
BENCH_RESULT_PATH = REPO_ROOT / "evaluation" / "privacy" / "bench-result.json"
EXPECTED_CORPUS_SHA256 = (
    "97eb508f3e8583f185bda1fccab9ddcbc16b911999a57b36052e1c1c5e994dc2"
)


class _WireCaptureProvider:
    name = "wire-capture"
    model = "synthetic-model"

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    def encode_request(self, request: ProviderRequest) -> EncodedRequest:
        body = json.dumps(
            {
                "model": self.model,
                "messages": [{"role": "user", "content": request.prompt}],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return EncodedRequest(
            self.name, self.model, "https://example.invalid/model", body
        )

    @primary_wire_adapter
    def complete(self, request: ProviderRequest) -> ProviderResponse:
        actual = self.encode_request(request)
        body, _ = consume_transport(actual, 5.0)
        self.sent.append(body)
        return ProviderResponse(text="ok", provider=self.name, model=self.model)


class _ExternalPIISanitizer:
    version = "external-pii-test/1"
    policy_id = "external-pii-policy/1"

    def __init__(self) -> None:
        self.calls = 0

    def sanitize(
        self, text: str, *, session: SanitizationSession, surface: str
    ) -> SanitizedTextResult:
        del surface
        self.calls += 1
        updated = text
        count = 0
        for value in (
            "Avery Example",
            "742 Evergreen Terrace, Springfield",
            "203.0.113.42",
        ):
            if value in updated:
                updated = updated.replace(
                    value, session.placeholder_for("sensitive_field", value)
                )
                count += 1
        return SanitizedTextResult(
            text=updated,
            categories=("sensitive_field",) if count else (),
            replacement_count=count,
            outcome="sanitized" if count else "clean",
        )


class LocalPrivacyEvaluationTests(unittest.TestCase):
    def _load_corpus(self) -> dict[str, object]:
        # Normalize Windows CRLF checkouts before checking the frozen LF digest.
        raw = CORPUS_PATH.read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(raw).hexdigest(), EXPECTED_CORPUS_SHA256)
        data = json.loads(raw.decode("utf-8"))
        assert isinstance(data, dict)
        return data

    def test_frozen_corpus_and_benchmark_result_integrity(self) -> None:
        corpus = self._load_corpus()
        self.assertEqual(corpus["version"], "sensei-synthetic-privacy-corpus/1")
        cases = corpus["cases"]
        assert isinstance(cases, list)
        self.assertEqual(len(cases), 15)
        corpus_ids = [case["id"] for case in cases]
        all_sensitive = [
            secret for case in cases for secret in case["sensitive"] if secret
        ]

        bench_raw = BENCH_RESULT_PATH.read_text(encoding="utf-8")
        bench = json.loads(bench_raw)
        detectors = bench["detectors"]
        self.assertEqual(
            set(detectors.keys()),
            {"presidio", "detect_secrets", "gitleaks", "local_sanitizer"},
        )
        for name, entry in detectors.items():
            with self.subTest(detector=name):
                row_ids = [row["id"] for row in entry["rows"]]
                self.assertEqual(row_ids, corpus_ids)
        for secret in all_sensitive:
            self.assertNotIn(secret, bench_raw)

    def test_production_sanitizer_redacts_supported_corpus_cases_and_quoted_keys(
        self,
    ) -> None:
        corpus = self._load_corpus()
        by_id = {case["id"]: case for case in corpus["cases"]}  # type: ignore[index]
        must_redact = (
            "email",
            "phone",
            "card",
            "password",
            "aws_example",
            "jwt",
            "private_key",
            "mixed",
            "repeated",
        )
        with sanitization_scope(task_id="corpus-builtin", surface="primary_review"):
            for case_id in must_redact:
                case = by_id[case_id]
                sanitized, prov = sanitize_text(case["text"], surface="primary_review")
                with self.subTest(case_id=case_id):
                    self.assertIn(prov.outcome, {"sanitized", "field_replaced"})
                    for secret in case["sensitive"]:
                        self.assertNotIn(secret, sanitized)
            # Quoted JSON keys are also redacted.
            json_secret = '{"password": "Tr0ub4dor&3"}'
            sanitized_json, json_prov = sanitize_text(
                json_secret, surface="primary_review"
            )
            self.assertNotIn("Tr0ub4dor&3", sanitized_json)
            self.assertEqual(json_prov.outcome, "field_replaced")
            # Repeated value receives one stable placeholder within the task.
            rep_out, _ = sanitize_text(
                by_id["repeated"]["text"], surface="primary_review"
            )
            tokens = [
                part.rstrip(".")
                for part in rep_out.split()
                if part.startswith("<RS_EMAIL_")
            ]
            self.assertEqual(len(tokens), 2)
            self.assertEqual(tokens[0], tokens[1])
            # Clean code and build output stay untouched.
            for clean_id in ("clean_build", "clean_source"):
                clean_text = by_id[clean_id]["text"]
                clean_out, clean_prov = sanitize_text(
                    clean_text, surface="primary_review"
                )
                with self.subTest(case_id=clean_id):
                    self.assertEqual(clean_out, clean_text)
                    self.assertEqual(clean_prov.outcome, "clean")

    def test_external_sanitizer_handles_person_address_ip_without_bypass(self) -> None:
        corpus = self._load_corpus()
        by_id = {case["id"]: case for case in corpus["cases"]}  # type: ignore[index]
        external = _ExternalPIISanitizer()
        with sanitization_scope(
            task_id="corpus-external",
            surface="primary_review",
            sanitizer=external,
        ):
            for case_id in ("person", "address", "ip", "password"):
                case = by_id[case_id]
                out, prov = sanitize_text(case["text"], surface="primary_review")
                with self.subTest(case_id=case_id):
                    self.assertIn(prov.outcome, {"sanitized", "field_replaced"})
                    for secret in case["sensitive"]:
                        self.assertNotIn(secret, out)
        self.assertEqual(external.calls, 4)

    def test_pack_and_dispatch_primary_transmit_admitted_sanitized_bytes(self) -> None:
        self.assertEqual(PRIMARY_WIRE_ADMISSION_POLICY, "primary-wire-admission-v1")
        provider = _WireCaptureProvider()
        raw_prompt = (
            "Review diff:\n"
            "Contact avery.person@example.invalid\n"
            "config = {'password': 'Tr0ub4dor&3'}\n"
            "Clean: def cache_key(name: str) -> str: return name.lower()"
        )
        req = ProviderRequest(prompt=raw_prompt)
        with sanitization_scope(task_id="wire-task", surface="primary_review"):
            planned = pack_primary(provider, req, require_wire=True)
            dispatch_primary(
                provider, req, ResourceBudgetTracker(ResourceBudget.create())
            )
        self.assertEqual(len(provider.sent), 1)
        assert planned.wire is not None
        self.assertEqual(planned.wire.body, provider.sent[0])
        self.assertNotIn(b"avery.person@example.invalid", provider.sent[0])
        self.assertNotIn(b"Tr0ub4dor&3", provider.sent[0])
        self.assertIn(b"def cache_key", provider.sent[0])

    def test_cli_entrypoints_isolate_task_scopes_preserve_surfaces_and_compose(
        self,
    ) -> None:
        for label, invoke, target in (
            (
                "core",
                lambda: review_command.main(["--help"]),
                "review_sensei.cli.review_command._facade",
            ),
            (
                "github",
                lambda: github_cli.main(["--help"]),
                "review_sensei_github.cli._main",
            ),
        ):
            with self.subTest(cli=label):
                seen_task_ids: list[str | None] = []
                seen_surfaces: list[str] = []
                seen_tokens: list[str] = []
                outer = _ExternalPIISanitizer()

                def _capture(*_args: object, **_kwargs: object) -> int:
                    from review_sensei.sanitization import _CURRENT_SESSION

                    session = _CURRENT_SESSION.get()
                    assert session is not None
                    seen_task_ids.append(session.task_id)
                    out, prov = sanitize_text(
                        "Contact avery.person@example.invalid from 203.0.113.42",
                        surface="decision",
                    )
                    seen_surfaces.append(prov.surface)
                    seen_tokens.append(out)
                    self.assertNotIn("avery.person@example.invalid", out)
                    self.assertNotIn("203.0.113.42", out)
                    return 0

                if label == "core":

                    class _FakeFacade:
                        @staticmethod
                        def _main(*_args: object, **_kwargs: object) -> int:
                            return _capture()

                    with (
                        sanitization_scope(sanitizer=outer),
                        patch(target, return_value=_FakeFacade()),
                    ):
                        self.assertEqual(invoke(), 0)
                        self.assertEqual(invoke(), 0)
                else:
                    with (
                        sanitization_scope(sanitizer=outer),
                        patch(target, side_effect=_capture),
                    ):
                        self.assertEqual(invoke(), 0)
                        self.assertEqual(invoke(), 0)

                self.assertEqual(len(seen_task_ids), 2)
                self.assertTrue(all(tid for tid in seen_task_ids))
                self.assertNotEqual(seen_task_ids[0], seen_task_ids[1])
                self.assertEqual(seen_surfaces, ["decision", "decision"])
                self.assertEqual(outer.calls, 2)
                self.assertEqual(len(seen_tokens), 2)


if __name__ == "__main__":
    unittest.main()
