"""One installed-compatible, network-free ReviewSensei evidence operation."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from review_sensei.cli import main
from review_sensei.errors import ReviewInputError
from review_sensei.providers.fixture import FixtureProvider
from review_sensei.service import ReviewService
from review_sensei.typed_review import TypedReview

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
NATIVE = FIXTURES / "review-correspondence/v1"
PROTOCOL = FIXTURES / "review-protocol/v1"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class EvidenceCLI(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        connect = self.enterContext(
            patch("socket.socket.connect", side_effect=AssertionError)
        )
        self.addCleanup(connect.assert_not_called)
        resolve = self.enterContext(
            patch("socket.getaddrinfo", side_effect=AssertionError)
        )
        self.addCleanup(resolve.assert_not_called)
        self.finding = json.loads((PROTOCOL / "finding/finding-1.json").read_bytes())
        self.diff = (NATIVE / "candidate.patch").read_bytes()
        self.source = json.loads((NATIVE / "candidate.json").read_bytes())
        self.snapshot = (PROTOCOL / "snapshot.json").read_bytes()
        self.calls = 0

    def invoke(
        self,
        stage,
        *,
        extra=(),
        change=None,
        legacy=False,
        local_model=None,
        stale=False,
        omit_key=None,
    ):
        directory = self.root / str(self.calls)
        self.calls += 1
        directory.mkdir()
        self.result = directory / "result.json"
        self.outcome = directory / "outcome.json"
        self.evidence = directory / "evidence.json"
        raw = stage if isinstance(stage, bytes) else json.dumps(stage).encode()
        config = b"schema: 1\n"
        self.request = {
            "schema": "review-sensei.evidence-request/1",
            "invocation_id": sha(directory.name.encode()),
            "head_sha": self.source["commit"],
            "base_sha": self.source["base_commit"],
            "diff_sha256": sha(self.diff),
            "snapshot_sha256": sha(self.snapshot),
            "snapshot": json.loads(self.snapshot),
            "config_sha256": sha(config),
            "provider": "fixture",
            "model": "fixture-v1",
            "fixture_sha256": sha(raw),
        }
        if local_model:
            self.request.update(
                provider="local-ollama", model=local_model, fixture_sha256=None
            )
        if stale:
            self.evidence.write_bytes(b"existing")
        if change:
            self.request.update(change)
        if omit_key is not None:
            self.request.pop(omit_key)
        (directory / "input.diff").write_bytes(self.diff)
        (directory / "config.yml").write_bytes(config)
        (directory / "fixture.json").write_bytes(raw)
        (directory / "request.json").write_bytes(json.dumps(self.request).encode())
        args = [
            "--diff",
            directory / "input.diff",
            "--base-sha",
            self.source["base_commit"],
            "--head-sha",
            self.source["commit"],
            "--config",
            directory / "config.yml",
            "--provider",
            "fixture",
            "--fixture-response",
            directory / "fixture.json",
            "--model",
            "fixture-v1",
            "--format",
            "json",
            "--exit-semantics",
            "review",
            "--no-learning-proposals",
            "--output",
            self.result,
            "--outcome",
            self.outcome,
        ]
        if local_model:
            i = args.index("--provider")
            args[i : i + 6] = ["--provider", "local-ollama", "--model", local_model]
        if not legacy:
            args += [
                "--review-evidence",
                self.evidence,
                "--evidence-request",
                directory / "request.json",
            ]
        return main(list(map(str, [*args, *extra])))

    def test_separate_explicit_empty_and_verified_nonempty(self):
        for candidates in ([], [self.finding]):
            with self.subTest(count=len(candidates)):
                stage = {"summary": "Synthetic", "candidates": candidates}
                self.assertEqual(self.invoke(stage), 0)
                record = json.loads(self.evidence.read_bytes())
                result = json.loads(self.result.read_bytes())
                outcome = json.loads(self.outcome.read_bytes())
                self.assertEqual(record["schema"], "review-sensei.evidence/1")
                self.assertEqual(
                    record["admission"],
                    {k: v for k, v in self.request.items() if k != "snapshot"},
                )
                self.assertEqual(record["stage_output"], stage)
                self.assertEqual(
                    record["response_sha256"], self.request["fixture_sha256"]
                )
                self.assertEqual(
                    record["stage_output_sha256"],
                    sha(
                        json.dumps(
                            stage, sort_keys=True, separators=(",", ":")
                        ).encode()
                    ),
                )
                self.assertEqual(record["exit_code"], 0)
                self.assertEqual(record["result_sha256"], sha(self.result.read_bytes()))
                self.assertEqual(
                    record["outcome_sha256"], sha(self.outcome.read_bytes())
                )
                self.assertEqual(record["coverage"], result["coverage"])
                self.assertTrue(record["coverage"]["fully_reviewed"])
                self.assertEqual(
                    record["inventory"]["paths"], result["coverage"]["enumerated_paths"]
                )
                self.assertEqual(len(record["inventory"]["hunks"]), 3)
                self.assertEqual(
                    outcome["stage_summary"], {"typed-correctness-v1": "complete"}
                )
                self.assertEqual(outcome["provider_calls"], 1)
                self.assertEqual(outcome["head_sha"], self.source["commit"])
                self.assertEqual(outcome["base_sha"], self.source["base_commit"])
                self.assertEqual(result["evidence_policy"], "legacy")
                derived = record["verification"]
                self.assertEqual(derived["result"]["evidence_policy"], "confirmed")
                self.assertNotIn("coverage", derived["result"])
                self.assertEqual(len(derived["decisions"]), len(candidates))
                if candidates:
                    self.assertEqual(
                        derived["decisions"],
                        [
                            json.loads(
                                (PROTOCOL / "finding/verification-1.json").read_bytes()
                            )
                        ],
                    )
                self.assertNotIn("snapshot", record["admission"])
                self.assertNotIn("middle", self.evidence.read_text())

    def test_omitted_null_invalid_duplicate_or_extra_collection_never_means_empty(self):
        for value in (
            {"summary": "ok"},
            {"summary": "ok", "candidates": None},
            {"summary": "ok", "candidates": [{}]},
            {"summary": "ok", "comments": [], "candidates": []},
            b'{"summary":"ok","candidates":[1],"candidates":[]}',
        ):
            with self.subTest(value=value):
                self.assertEqual(self.invoke(value), 2)
                self.assertFalse(self.evidence.exists())
                outcome = json.loads(self.outcome.read_bytes())
                self.assertEqual(outcome["provider_calls"], 1)
                self.assertEqual(outcome["structural_retries"], 0)
                self.assertNotEqual(outcome["status"], "reviewed")

    def test_legacy_compatibility(self):
        for value in ({"summary": "ok"}, {"summary": "ok", "comments": []}):
            self.assertEqual(self.invoke(value, legacy=True), 0)
            self.assertFalse(self.evidence.exists())
            self.assertEqual(json.loads(self.result.read_bytes())["comments"], [])

    def test_stale_admission_and_unsupported_routes_are_refused_before_inference(self):
        stale = {**json.loads(self.snapshot), "example.py": "wrong\n"}
        with patch.object(
            FixtureProvider, "complete", side_effect=AssertionError
        ) as dispatch:
            for change in (
                {"schema": "review-sensei.evidence-request/other"},
                {"snapshot_sha256": "9" * 64},
                {"invocation_id": ""},
                {"head_sha": "0" * 40},
                {"base_sha": "a" * 40},
                {"diff_sha256": "0" * 64},
                {"config_sha256": "f" * 64},
                {"snapshot": {}},
                {"stray": True},
                {
                    "snapshot": stale,
                    "snapshot_sha256": sha(
                        json.dumps(
                            stale, sort_keys=True, separators=(",", ":")
                        ).encode()
                    ),
                },
            ):
                self.assertEqual(
                    self.invoke({"summary": "ok", "candidates": []}, change=change), 2
                )
                self.assertFalse(self.evidence.exists())
            for key in ("schema", "snapshot", "snapshot_sha256"):
                self.assertEqual(
                    self.invoke({"summary": "ok", "candidates": []}, omit_key=key), 2
                )
                self.assertFalse(self.evidence.exists())
            for extra in (
                ["--enable-symbol-context"],
                ["--base-url", "https://example.invalid"],
                ["--provider", "fixture"],
                ["--format", "markdown"],
            ):
                self.assertEqual(
                    self.invoke({"summary": "ok", "candidates": []}, extra=extra), 2
                )
                self.assertFalse(self.evidence.exists())

            dispatch.assert_not_called()

    def test_partial_native_result_cannot_authenticate_empty_intake(self):
        original = ReviewService.run

        def partial(service, request):
            run = original(service, request)
            return replace(run, outcome=replace(run.outcome, status="partial"))

        with patch.object(ReviewService, "run", partial):
            self.assertEqual(self.invoke({"summary": "OK", "candidates": []}), 2)
            self.assertFalse(self.evidence.exists())

    def test_required_and_rejected_findings_are_retained_not_silently_passed(self):
        high = self.finding | {"severity": "high"}
        self.assertEqual(self.invoke({"summary": "ok", "candidates": [high]}), 1)
        self.assertEqual(json.loads(self.evidence.read_bytes())["exit_code"], 1)
        stale = self.finding | {
            "evidence": [self.finding["evidence"][0] | {"excerpt": "not present"}]
        }
        for candidates in ([stale], [self.finding, self.finding]):
            self.assertEqual(
                self.invoke({"summary": "ok", "candidates": candidates}), 2
            )
            record = json.loads(self.evidence.read_bytes())
            self.assertEqual(record["stage_output"]["candidates"], candidates)
            self.assertEqual(len(record["verification"]["decisions"]), len(candidates))
            self.assertGreater(record["verification"]["unpublished"], 0)

    def test_local_backend_uses_the_same_native_stage_without_new_routes(self):
        stage = {"summary": "ok", "candidates": []}
        seen = []

        def observe(_, request, *, timeout):
            self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/generate")
            self.assertFalse(request.has_header("Authorization"))
            seen.append(json.loads(request.data)["prompt"])
            return io.BytesIO(
                json.dumps(
                    {
                        "response": json.dumps(stage),
                        "model": "qwen3.5:4b",
                        "done": True,
                        "done_reason": "stop",
                        "eval_count": 12,
                    }
                ).encode()
            )

        with patch("urllib.request.OpenerDirector.open", observe):
            self.assertEqual(self.invoke(stage, local_model="qwen3.5:4b"), 0)
            record = json.loads(self.evidence.read_bytes())
            self.assertEqual(record["admission"]["provider"], "local-ollama")
            self.assertEqual(record["stage_output"], stage)
            self.assertEqual(self.invoke(stage, local_model="unapproved:cloud"), 2)
        with patch(
            "urllib.request.OpenerDirector.open",
            return_value=io.BytesIO(
                json.dumps({"response": json.dumps(stage), "done": False}).encode()
            ),
        ):
            self.assertEqual(self.invoke(stage, local_model="qwen3.5:4b"), 2)
            self.assertFalse(self.evidence.exists())
        self.assertEqual(len(seen), 1)
        self.assertIn(sha(self.snapshot), seen[0])
        self.assertIn("candidates", seen[0])
        self.assertTrue(seen[0].endswith(self.diff.decode()))
        self.assertNotIn('{"caf', seen[0])

    def test_invalid_fixture_digest_and_stale_destinations_cannot_pass(self):
        stage = {"summary": "ok", "candidates": []}
        self.assertEqual(self.invoke(stage, change={"fixture_sha256": "f" * 64}), 2)
        self.assertFalse(self.evidence.exists())
        with patch.object(
            FixtureProvider, "complete", side_effect=AssertionError
        ) as dispatch:
            self.assertEqual(self.invoke(stage, stale=True), 2)
            dispatch.assert_not_called()
            self.assertEqual(self.evidence.read_bytes(), b"existing")
            self.assertFalse(self.outcome.exists())

    def test_split_coverage_with_successful_terminal_status_holds(self):
        original = ReviewService.run

        def incomplete(service, request):
            run = original(service, request)
            coverage = run.result.coverage
            altered = replace(coverage, hunks=coverage.hunks[:-1])
            return replace(run, result=replace(run.result, coverage=altered))

        with patch.object(ReviewService, "run", incomplete):
            self.assertEqual(self.invoke({"summary": "OK", "candidates": []}), 2)
            self.assertFalse(self.evidence.exists())

    def test_postimage_uses_git_newlines_not_unicode_or_platform_lines(self):
        # The old-side marker never changes how the new side is framed.
        header = (
            b"diff --git a/a.py b/a.py\nindex 1234567..2345678 100644\n"
            b"--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n"
        )
        marker = b"\\ No newline at end of file\n"
        for old_marker in (b"", marker):
            for new_marker, ending in ((marker, ""), (b"", "\n"), (b"", "\r\n")):
                with self.subTest(old_marker=old_marker, ending=ending):
                    content = "here\u2028too"
                    self.diff = (
                        header
                        + b"-old\n"
                        + old_marker
                        + b"+"
                        + content.encode()
                        + (ending or "\n").encode()
                        + new_marker
                    )
                    for suffix, status in ((ending, 0), ("" if ending else "\n", 2)):
                        self.snapshot = json.dumps(
                            {"a.py": content + suffix}, separators=(",", ":")
                        ).encode()
                        self.assertEqual(
                            self.invoke({"summary": "Checked.", "candidates": []}),
                            status,
                        )
                        self.assertEqual(self.evidence.exists(), status == 0)

    def test_prompt_must_reach_the_native_provider_with_the_whole_posted_diff(self):
        # A successful empty stage cannot establish coverage if its work was narrowed.
        with (
            patch.object(
                ReviewService, "_format_prompt", return_value="only a fragment"
            ),
            patch.object(
                FixtureProvider, "complete", side_effect=AssertionError
            ) as provider,
        ):
            self.assertEqual(self.invoke({"summary": "Checked.", "candidates": []}), 2)
            self.assertFalse(self.evidence.exists())
            provider.assert_not_called()

    def test_no_successful_outcome_before_verification_and_publication(self):
        stage = {"summary": "Checked.", "candidates": []}
        with patch.object(TypedReview, "verify", side_effect=ReviewInputError("test")):
            self.assertEqual(self.invoke(stage), 2)
            self.assertFalse(self.evidence.exists())
            self.assertFalse(self.result.exists())
            self.assertFalse(self.outcome.exists())

        original = TypedReview.verify

        def claim_path(service, *args):
            # An unexpected output at publication time must not be replaced.
            self.evidence.write_bytes(b"other writer")
            return original(service, *args)

        with patch.object(TypedReview, "verify", claim_path):
            self.assertEqual(self.invoke(stage), 2)
            self.assertEqual(self.evidence.read_bytes(), b"other writer")
            self.assertFalse(self.outcome.exists())

    def test_deletion_is_covered_but_cannot_supply_a_stale_postimage(self):
        stage = {"summary": "Checked all three changes.", "candidates": []}
        files = json.loads(self.snapshot)
        self.assertNotIn("retired.txt", files)
        self.assertEqual(self.invoke(stage), 0)
        proof = json.loads(self.evidence.read_bytes())
        self.assertIn("retired.txt", proof["inventory"]["paths"])
        for field in ("files", "hunks"):
            self.assertEqual(
                [
                    row["outcome"]
                    for row in proof["coverage"][field]
                    if row["path"] == "retired.txt"
                ],
                ["reviewed"],
            )
        with patch.object(FixtureProvider, "complete") as dispatch:
            for path in ("retired.txt", "./retired.txt"):
                self.snapshot = json.dumps(
                    files | {path: "removed\n"}, sort_keys=True, separators=(",", ":")
                ).encode()
                self.assertEqual(self.invoke(stage), 2)
                self.assertFalse(self.outcome.exists())
                self.assertFalse(self.evidence.exists())
            dispatch.assert_not_called()
