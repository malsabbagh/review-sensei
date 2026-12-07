"""Detached replay has neither a real writer nor authority to claim a native approval."""

import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    WriteIntentRecord,
    format_v6_record_marker,
)

from review_sensei.coverage import CoverageManifest, FileCoverage, HunkCoverage
from review_sensei.decision_evidence_sources import PinnedSourceDecisionEvidenceFetcher
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.review_decision_evidence import DecisionEvidenceSession
from scripts import evaluate_clef_shadow as bench
from scripts import replay_clef_shadow as command

ROOT = Path(__file__).resolve().parents[1]


def sha(t):
    return hashlib.sha256(t.encode()).hexdigest()


def write_exact(path, content):
    # Snapshot digests cover bytes, including LF, not universal-newline text.
    path.write_bytes(content.encode("utf-8"))


def source_bundle(directory):
    head = "a" * 40
    diff = (ROOT / "evaluation/v1/diffs/clean-guard.patch").read_bytes().decode("utf-8")
    primary = json.dumps(
        ReviewResult(
            "Private source text", (), "fixture", review_status="complete"
        ).to_dict()
    )
    config = """schema: 1
inference:
  backend: local-ollama
  model: fixture-local
decision:
  enabled: true
  provider: ollama
  model: clef
  verdict_mode: shadow
"""
    intent = WriteIntentRecord(
        "intent", "op", 1, head, "pr_review_publish", "5" * 64, "target"
    )
    receipt = CompletionReceiptRecord(
        "receipt", "op", 1, 505, "5" * 64, "2025-09-11T12:00:00Z"
    )
    snap = {
        "base_sha": "b" * 40,
        "head_sha": head,
        "repository": "example/repo",
        "pull_request": 1,
        "diff_sha256": sha(diff),
        "primary_sha256": sha(primary),
        "config_sha256": sha(config),
        "publication_intent": format_v6_record_marker(intent),
        "publication_receipt": format_v6_record_marker(receipt),
        "finding_classification": None,
        "unresolved_carried_blockers": False,
    }
    for name, content in (
        ("snapshot", json.dumps(snap)),
        ("diff", diff),
        ("primary", primary),
        ("config", config),
    ):
        write_exact(directory / name, content)
    return snap


def execute(root, *extra):
    args = [
        v
        for n in ("snapshot", "diff", "primary", "config")
        for v in ("--" + n, str(root / n))
    ]
    args += [
        "--snapshot-sha256",
        hashlib.sha256((root / "snapshot").read_bytes()).hexdigest(),
        *extra,
    ]
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        return command.main(args), out.getvalue(), err.getvalue()


class DetachedShadowReplayTests(unittest.TestCase):
    def test_inspect_never_resolves_credentials_or_dispatches_and_does_not_log_text(
        self,
    ):
        with (
            tempfile.TemporaryDirectory() as t,
            patch.dict(os.environ, {}, clear=True),
            patch.object(
                command, "replay_finalized_shadow", side_effect=AssertionError
            ) as provider,
        ):
            root = Path(t)
            source_bundle(root)
            with patch("socket.socket.connect", side_effect=AssertionError):
                code, out, err = execute(root)
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(json.loads(out)["status"], "verified_inputs")
            self.assertIsNone(json.loads(out)["projected_pr_verdict"])
            self.assertNotIn("Private source", out)
            provider.assert_not_called()

    def test_actual_separate_replay_of_empty_inventory_no_live_provider_or_writes(self):
        with (
            tempfile.TemporaryDirectory() as t,
            patch.dict(os.environ, {}, clear=True),
            patch("socket.socket.connect", side_effect=AssertionError) as network,
        ):
            root = Path(t)
            source_bundle(root)
            code, out, err = execute(root, "--invoke-configured-providers")
            self.assertEqual((code, err), (0, ""))
            result = json.loads(out)
            self.assertEqual(result["status"], "observation_only")
            self.assertEqual(result["decision_projection"]["rows"], {})
            self.assertEqual(result["decision_projection"]["calls"], 0)
            self.assertIsNone(result["projected_pr_verdict"])
            self.assertEqual(result["github_writes"], 0)
            network.assert_not_called()

    def test_end_to_end_clean_exact_head_pair_native_gates_and_offline_blind_score(
        self,
    ):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
            patch("socket.socket.connect", side_effect=AssertionError),
        ):
            root = Path(tmp)
            snap = source_bundle(root)
            diff = "diff --git a/tests/case.py b/tests/case.py\n--- a/tests/case.py\n+++ b/tests/case.py\n@@ -1 +1 @@\n-threshold = 3\n+threshold = 4\n"
            write_exact(root / "diff", diff)
            primary = json.dumps(
                ReviewResult(
                    "Independent synthetic primary.",
                    (),
                    "fixture",
                    review_status="complete",
                    coverage=CoverageManifest(
                        enumerated_paths=("tests/case.py",),
                        files=(FileCoverage("tests/case.py", "reviewed"),),
                        hunks=(HunkCoverage(1, "tests/case.py", "reviewed"),),
                    ),
                ).to_dict()
            )
            write_exact(root / "primary", primary)
            config = (root / "config").read_bytes().decode(
                "utf-8"
            ) + "github:\n  writes: true\n"
            write_exact(root / "config", config)
            snap.update(
                diff_sha256=sha(diff),
                config_sha256=sha(config),
                primary_sha256=sha(primary),
                finding_classification="validated-inputs-v1",
                native_gates={
                    "pr_sha256": sha("opaque pr"),
                    "runtime_sha": "3" * 40,
                    "base_repository_id": 42,
                    "head_repository_id": 42,
                    "app_authored": False,
                    "open_review_threads": False,
                    "qualification": "not-required",
                    "carried_instances": [],
                },
            )
            write_exact(root / "snapshot", json.dumps(snap))
            code, out, err = execute(root)
            self.assertEqual((code, err), (0, ""))
            reg = json.loads(out)["frozen_case"]
            self.assertTrue(reg["eligible"])
            cohort = {
                "version": 1,
                "kind": "synthetic",
                "sampling_seed": sha("seed"),
                "agreement_sample": 1,
                "cases": [{**reg, "clean_control": True}],
            }
            commitment = bench.freeze(cohort)
            code, out, err = execute(root, "--invoke-configured-providers")
            self.assertEqual((code, err), (0, ""))
            report = json.loads(out)
            self.assertEqual(report["proposed_decision_stage_verdict"], "approve")
            self.assertEqual(report["projected_pr_verdict"], "approve")
            case = bench.digest(reg["binding"])
            cap = {"cohort_sha256": commitment, "pairs": {case: report["pair"]}}
            manifest = bench.prepare(cohort, cap)[0]
            truth = {
                "manifest_sha256": bench.digest(manifest),
                "audits": {
                    case: {
                        "diff_sha256": sha(diff),
                        "status": "full_diff",
                        "blockers": {},
                    }
                },
            }
            metrics = bench.score(
                cohort, cap, truth, {"truth_sha256": bench.digest(truth), "matches": {}}
            )
            self.assertEqual(
                metrics["correct_unattended_per_audited_eligible"]["shadow"]["correct"],
                1,
            )
            # Same completed decision receipt is NOT an approvable PR on a stale/missing native thread scan.
            snap["native_gates"]["open_review_threads"] = None
            write_exact(root / "snapshot", json.dumps(snap))
            code, out, err = execute(root, "--invoke-configured-providers")
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(
                json.loads(out)["proposed_decision_stage_verdict"], "approve"
            )
            self.assertEqual(json.loads(out)["projected_pr_verdict"], "hold")
            self.assertNotEqual(
                json.loads(out)["pair"]["off"]["binding"]["policy_sha256"],
                reg["binding"]["policy_sha256"],
            )

            # A case cannot enter the eligible denominator on a naked "complete" status,
            # a different diff's coverage, or only the first hunk of a multi-hunk diff.
            twice = diff + "@@ -22 +22 @@\n-before = 2\n+after = 2\n"
            snap["diff_sha256"] = sha(twice)
            write_exact(root / "diff", twice)
            write_exact(root / "snapshot", json.dumps(snap))
            with patch.object(command, "replay_finalized_shadow") as no_dispatch:
                code, out, _ = execute(root, "--invoke-configured-providers")
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(out)["status"], "ineligible_no_dispatch")
                self.assertFalse(json.loads(out)["frozen_case"]["eligible"])
                no_dispatch.assert_not_called()

    def test_mismatched_head_intent_and_content_do_not_invoke_or_echo(self):
        with (
            tempfile.TemporaryDirectory() as t,
            patch.dict(os.environ, {}, clear=True),
            patch.object(command, "replay_finalized_shadow") as provider,
        ):
            root = Path(t)
            s = source_bundle(root)
            for k in (
                "head_sha",
                "config_sha256",
                "primary_sha256",
                "diff_sha256",
                "publication_receipt",
            ):
                with self.subTest(k=k):
                    write_exact(root / "snapshot", json.dumps({**s, k: "private-text"}))
                    code, out, err = execute(root, "--invoke-configured-providers")
                    self.assertEqual(code, 2)
                    self.assertFalse(out)
                    self.assertNotIn("private-text", err)
            provider.assert_not_called()

    def test_newline_translation_is_rejected_as_a_change_to_pinned_bytes(self):
        with (
            tempfile.TemporaryDirectory() as t,
            patch.dict(os.environ, {}, clear=True),
            patch.object(command, "replay_finalized_shadow") as provider,
        ):
            root = Path(t)
            source_bundle(root)
            for name in ("config", "diff"):
                with self.subTest(input=name):
                    path = root / name
                    frozen = path.read_bytes()
                    converted = frozen.replace(b"\n", b"\r\n")
                    self.assertNotEqual(frozen, converted)
                    path.write_bytes(converted)
                    code, out, _ = execute(root, "--invoke-configured-providers")
                    self.assertEqual((code, out), (2, ""))
                    path.write_bytes(frozen)
            provider.assert_not_called()

    def test_scope_is_explicit_pinned_and_part_of_both_arm_bindings(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
            patch("socket.socket.connect", side_effect=AssertionError),
            patch.object(
                command, "local_decision_evidence_fetcher", return_value=object()
            ) as factory,
        ):
            root = Path(tmp)
            snap = source_bundle(root)
            config = (root / "config").read_bytes().decode("utf-8") + (
                "advanced:\n  context:\n    symbol_context:\n"
                "      allowed_paths:\n        - tests/**\n        - src/**\n"
            )
            write_exact(root / "config", config)
            snap.update(
                config_sha256=sha(config),
                native_gates={
                    "pr_sha256": sha("opaque pr"),
                    "runtime_sha": "3" * 40,
                    "base_repository_id": 42,
                    "head_repository_id": 42,
                    "app_authored": False,
                    "open_review_threads": False,
                    "qualification": "not-required",
                    "carried_instances": [],
                },
            )
            write_exact(root / "snapshot", json.dumps(snap))
            code, out, err = execute(root)
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(json.loads(out)["evidence_scope"], "none")
            factory.assert_not_called()
            checkout = ("--evidence-checkout", str(root))
            bindings = []
            for scope, flag in (
                ("changed-only", ()),
                ("configured", ("--evidence-scope=configured",)),
            ):
                with self.subTest(scope=scope):
                    code, out, err = execute(root, *checkout, *flag)
                    self.assertEqual((code, err), (0, ""))
                    report = json.loads(out)
                    self.assertEqual(report["evidence_scope"], scope)
                    binding = report["frozen_case"]["binding"]
                    self.assertEqual(binding["evidence_scope"], scope)
                    self.assertEqual(
                        binding["evidence_scope_sha256"],
                        report["evidence_scope_sha256"],
                    )
                    bindings.append(binding)
                    kwargs = factory.call_args.kwargs
                    self.assertEqual(kwargs["allowed_paths"], ("tests/**", "src/**"))
                    self.assertEqual(
                        kwargs["exact_paths"],
                        (
                            frozenset(kwargs["changed_paths"])
                            if scope == "changed-only"
                            else None
                        ),
                    )
                    code, out, err = execute(
                        root, *checkout, *flag, "--invoke-configured-providers"
                    )
                    self.assertEqual((code, err), (0, ""))
                    pair = json.loads(out)["pair"]
                    self.assertEqual(pair["off"]["binding"], binding)
                    self.assertEqual(pair["shadow"]["binding"], binding)
            self.assertNotEqual(
                bindings[0]["policy_sha256"], bindings[1]["policy_sha256"]
            )
            self.assertNotEqual(
                bindings[0]["evidence_scope_sha256"],
                bindings[1]["evidence_scope_sha256"],
            )
            with (
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as refused,
            ):
                execute(root, "--evidence-scope=configured")
            self.assertEqual(refused.exception.code, 2)
            factory.return_value = None
            with patch.object(
                command, "default_decision_registry", side_effect=AssertionError
            ) as registry:
                code, out, _ = execute(
                    root,
                    *checkout,
                    "--evidence-scope=configured",
                    "--invoke-configured-providers",
                )
                self.assertEqual((code, out), (2, ""))
                registry.assert_not_called()

    def test_changed_paths_are_literal_and_intersect_configured_allowlist(self):
        source = PinnedSourceDecisionEvidenceFetcher(
            head_sha="a" * 40,
            read=lambda path: None,
            validate_head=lambda: True,
            paths=("src/a[bc].py", "src/ab.py", "tests/test_a.py"),
            allowed_paths=("src/**",),
            exact_paths=frozenset({"src/a[bc].py", "tests/test_a.py"}),
        )
        self.assertEqual(source.paths, ("src/a[bc].py",))
        self.assertFalse(source._allows("src/ab.py"))
        self.assertFalse(source._allows("tests/test_a.py"))

    def test_configured_scope_can_fetch_eligible_unchanged_source(self):
        origin = "src/engine.py"
        definition = "src/worker.py"
        test = "tests/test_engine.py"
        repo = {
            origin: "from worker import validate\ndef route(v):\n    return validate(v)\n",
            definition: "def validate(v):\n    assert v > 0\n    return v\n",
            test: "def test_trip():\n    assert route(3)\n",
        }
        settings = command.parse_configuration_text(
            "schema: 1\ndecision:\n  enabled: true\n  provider: ollama\n  model: clef\n"
            "  verdict_mode: enforce\n"
        ).decision
        for exact, want in (
            (frozenset({origin}), [origin]),
            (None, [origin, definition]),
        ):
            with self.subTest(exact_paths=exact):
                reads = []

                def read(path):
                    reads.append(path)
                    return repo.get(path)

                head = "a" * 40
                fetcher = PinnedSourceDecisionEvidenceFetcher(
                    head_sha=head,
                    read=read,
                    validate_head=lambda: True,
                    paths=(origin,),
                    allowed_paths=("src/**",),
                    exact_paths=exact,
                )
                session = DecisionEvidenceSession(settings, fetcher, head)
                candidate = ReviewComment(origin, 3, "Check the caller", blocking=True)
                result = []
                for _ in range(3):
                    result.extend(session.fetch_next("k", candidate, []))
                self.assertEqual([e.path for e in result], want)
                self.assertNotIn(test, reads)
                if exact is not None:
                    self.assertNotIn(definition, reads)
