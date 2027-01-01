"""Read-only pre-decision shadow snapshot capture matches replay_clef_shadow contract."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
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
from test_review_decision_engine import DecisionFixture

from review_sensei.coverage import CoverageManifest, FileCoverage, HunkCoverage
from review_sensei.decision_provider import digest
from review_sensei.models import (
    ProviderRequest,
    ProviderResponse,
    ReviewComment,
    ReviewResult,
    ReviewTransaction,
)
from review_sensei.review_decision_receipt import canonical_decision_receipt
from scripts import capture_clef_shadow_snapshot as capture
from scripts import replay_clef_shadow as replay

ROOT = Path(__file__).resolve().parents[2]
BASE_SHA = "b" * 40
HEAD_SHA = "a" * 40
REPO = "example/repo"
PR = 42

SHADOW_CONFIG = """schema: 1
inference:
  backend: local-ollama
  model: fixture-local
decision:
  enabled: true
  provider: ollama
  model: clef
  verdict_mode: shadow
"""


def _write(path: Path, text: str) -> Path:
    path.write_bytes(text.encode("utf-8"))
    return path


def _make_markers(
    *,
    head_sha: str = HEAD_SHA,
    effect_kind: str = "pr_review_publish",
    intent_op: str = "op-1",
    receipt_op: str = "op-1",
    intent_epoch: int = 1,
    receipt_epoch: int = 1,
    intent_payload: str = "5" * 64,
    receipt_payload: str = "5" * 64,
) -> tuple[str, str]:
    intent = WriteIntentRecord(
        "intent-1", intent_op, intent_epoch, head_sha, effect_kind, intent_payload, "t1"
    )
    receipt = CompletionReceiptRecord(
        "receipt-1",
        receipt_op,
        receipt_epoch,
        777,
        receipt_payload,
        "2025-09-11T12:00:00Z",
    )
    return format_v6_record_marker(intent), format_v6_record_marker(receipt)


def _sample_diff() -> str:
    return (
        "diff --git a/tests/case.py b/tests/case.py\n"
        "--- a/tests/case.py\n"
        "+++ b/tests/case.py\n"
        "@@ -1 +1 @@\n"
        "-threshold = 3\n"
        "+threshold = 4\n"
    )


def _pre_decision_primary(*, with_coverage: bool = False) -> ReviewResult:
    coverage = (
        CoverageManifest(
            enumerated_paths=("tests/case.py",),
            files=(FileCoverage("tests/case.py", "reviewed"),),
            hunks=(HunkCoverage(1, "tests/case.py", "reviewed"),),
        )
        if with_coverage
        else None
    )
    return ReviewResult(
        "Private discovery summary.",
        (),
        "fixture",
        model="fixture-local",
        review_status="complete",
        coverage=coverage,
    )


def _run_cli(module, argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = module.main(argv)
    return code, out.getvalue(), err.getvalue()


class _FakePrimaryProvider:
    name = "ollama"
    model = "fixture-local"

    def __init__(self) -> None:
        self.calls = 0

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls += 1
        return ProviderResponse(
            text=json.dumps(
                {
                    "summary": "Isolated primary summary.",
                    "comments": [],
                    "learning_proposals": [],
                }
            ),
            provider=self.name,
            model=self.model,
        )


def _sample_decision_pass() -> dict:
    return canonical_decision_receipt(
        {
            "schema_version": "2.0",
            "policy_digest": "1" * 64,
            "input_sha256": "2" * 64,
            "inventory_sha256": "3" * 64,
            "status": "complete",
            "provider": "ollama",
            "model": "clef",
            "models": [
                {
                    "provider": "ollama",
                    "requested_model": "clef",
                    "actual_model": "clef",
                    "actual_provider": None,
                    "input_tokens": None,
                    "output_tokens": None,
                }
            ],
            "candidates": [],
            "calls": 0,
            "input_bytes": 0,
            "output_bytes": 0,
            "output_reserved": 0,
            "elapsed_ms": 1,
            "verification_called": False,
            "unprocessed_reasons": {},
            "head_sha": HEAD_SHA,
            "primary_complete": True,
            "evidence_fetch_calls": 0,
            "evidence_fetch_bytes": 0,
        }
    )


class CaptureClefShadowSnapshotTests(unittest.TestCase):
    def _stage_inputs(self, workdir: Path) -> dict[str, Path]:
        intent_marker, receipt_marker = _make_markers()
        return {
            "config": _write(workdir / "trusted.yml", SHADOW_CONFIG),
            "diff": _write(workdir / "pr.diff", _sample_diff().replace("\n", "\r\n")),
            "intent": _write(
                workdir / "intent.txt", f"Published header\n{intent_marker}\n"
            ),
            "receipt": _write(
                workdir / "receipt.txt", f"Receipt footer\n{receipt_marker}\n"
            ),
            "primary": _write(
                workdir / "primary.json",
                json.dumps(_pre_decision_primary(with_coverage=True).to_dict()),
            ),
        }

    def test_round_trip_capture_then_replay_succeeds_with_private_permissions(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
            patch("socket.socket.connect", side_effect=AssertionError),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            out_dir = base / "bundle"
            gates_path = _write(
                base / "native_gates.json",
                json.dumps(
                    {
                        "pr_sha256": digest("opaque-pr"),
                        "runtime_sha": "3" * 40,
                        "base_repository_id": 42,
                        "head_repository_id": 42,
                        "app_authored": False,
                        "open_review_threads": False,
                        "qualification": "not-required",
                        "carried_instances": [],
                    }
                ),
            )

            code, out, err = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--base-sha",
                    BASE_SHA,
                    "--config",
                    str(inputs["config"]),
                    "--diff",
                    str(inputs["diff"]),
                    "--intent-comment",
                    str(inputs["intent"]),
                    "--receipt-comment",
                    str(inputs["receipt"]),
                    "--primary-result",
                    str(inputs["primary"]),
                    "--attest-offline-coordinates",
                    "--native-gates",
                    str(gates_path),
                    "--output-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual((code, err), (0, ""))
            manifest = json.loads(out)
            self.assertEqual(manifest["github_writes"], 0)
            self.assertIsNone(manifest["finding_classification"])
            self.assertIsNone(manifest["unresolved_carried_blockers"])
            self.assertTrue(manifest["has_native_gates"])
            self.assertNotIn("Private discovery", out)
            self.assertNotIn("threshold", out)

            # Directory is 0700 and emitted files are 0600 on POSIX; diff is LF normalized.
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            for name in (
                "diff.patch",
                "config.yml",
                "primary.json",
                "snapshot.json",
                "bundle-manifest.json",
            ):
                file_path = out_dir / name
                self.assertTrue(file_path.exists())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(file_path.stat().st_mode), 0o600)

            diff_bytes = (out_dir / "diff.patch").read_bytes()
            self.assertNotIn(b"\r", diff_bytes)
            self.assertEqual(
                hashlib.sha256(diff_bytes).hexdigest(), manifest["diff_sha256"]
            )
            snap_bytes = (out_dir / "snapshot.json").read_bytes()
            self.assertEqual(
                hashlib.sha256(snap_bytes).hexdigest(), manifest["snapshot_sha256"]
            )
            primary_raw = json.loads((out_dir / "primary.json").read_text("utf-8"))
            self.assertIsNone(primary_raw.get("decision_pass"))
            self.assertNotIn("decision_pass", primary_raw)

            # Replay succeeds end-to-end (empty inventory makes zero live network calls).
            replay_code, replay_out, replay_err = _run_cli(
                replay,
                [
                    "--snapshot",
                    str(out_dir / "snapshot.json"),
                    "--snapshot-sha256",
                    manifest["snapshot_sha256"],
                    "--diff",
                    str(out_dir / "diff.patch"),
                    "--primary",
                    str(out_dir / "primary.json"),
                    "--config",
                    str(out_dir / "config.yml"),
                    "--invoke-configured-providers",
                ],
            )
            self.assertEqual((replay_code, replay_err), (0, ""))
            report = json.loads(replay_out)
            self.assertEqual(report["status"], "observation_only")
            self.assertEqual(report["github_writes"], 0)
            self.assertEqual(report["decision_projection"]["calls"], 0)
            self.assertTrue(report["frozen_case"]["eligible"])

    def test_rejects_post_decision_primary_without_stripping(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            post = _pre_decision_primary().to_dict()
            post["decision_pass"] = _sample_decision_pass()
            post_path = _write(base / "post-decision.json", json.dumps(post))
            out_dir = base / "bundle"

            code, out, err = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--base-sha",
                    BASE_SHA,
                    "--config",
                    str(inputs["config"]),
                    "--diff",
                    str(inputs["diff"]),
                    "--intent-comment",
                    str(inputs["intent"]),
                    "--receipt-comment",
                    str(inputs["receipt"]),
                    "--primary-result",
                    str(post_path),
                    "--output-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("decision_pass", err)
            self.assertFalse((out_dir / "snapshot.json").exists())

    def test_rejects_non_shadow_and_unsupported_hosted_config(self):
        bad_configs = {
            "enforce": SHADOW_CONFIG.replace(
                "verdict_mode: shadow", "verdict_mode: enforce"
            ),
            "disabled": "schema: 1\ninference:\n  backend: local-ollama\n  model: fixture-local\n",
            "unsupported_route": (
                "schema: 1\ninference:\n  backend: fixture\n  model: fixture-local\n"
                "decision:\n  enabled: true\n  provider: ollama\n  model: clef\n  verdict_mode: shadow\n"
            ),
        }
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            for label, cfg_text in bad_configs.items():
                with self.subTest(config=label):
                    cfg_path = _write(base / f"{label}.yml", cfg_text)
                    code, out, _ = _run_cli(
                        capture,
                        [
                            "--repo",
                            REPO,
                            "--pr",
                            str(PR),
                            "--head-sha",
                            HEAD_SHA,
                            "--base-sha",
                            BASE_SHA,
                            "--config",
                            str(cfg_path),
                            "--diff",
                            str(inputs["diff"]),
                            "--intent-comment",
                            str(inputs["intent"]),
                            "--receipt-comment",
                            str(inputs["receipt"]),
                            "--primary-result",
                            str(inputs["primary"]),
                            "--output-dir",
                            str(base / f"out-{label}"),
                        ],
                    )
                    self.assertEqual((code, out), (2, ""))

    def test_rejects_mismatched_intent_receipt_or_head_sha(self):
        cases = {
            "wrong_head": {"head_sha": "c" * 40},
            "wrong_effect": {"effect_kind": "pr_comment_post"},
            "op_mismatch": {"receipt_op": "op-other"},
            "epoch_mismatch": {"receipt_epoch": 2},
            "payload_mismatch": {"receipt_payload": "9" * 64},
        }
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            for label, kwargs in cases.items():
                with self.subTest(case=label):
                    intent_marker, receipt_marker = _make_markers(**kwargs)
                    intent_path = _write(base / f"{label}-i.txt", intent_marker)
                    receipt_path = _write(base / f"{label}-r.txt", receipt_marker)
                    code, out, _ = _run_cli(
                        capture,
                        [
                            "--repo",
                            REPO,
                            "--pr",
                            str(PR),
                            "--head-sha",
                            HEAD_SHA,
                            "--base-sha",
                            BASE_SHA,
                            "--config",
                            str(inputs["config"]),
                            "--diff",
                            str(inputs["diff"]),
                            "--intent-comment",
                            str(intent_path),
                            "--receipt-comment",
                            str(receipt_path),
                            "--primary-result",
                            str(inputs["primary"]),
                            "--output-dir",
                            str(base / f"out-{label}"),
                        ],
                    )
                    self.assertEqual((code, out), (2, ""))

    def test_rejects_mismatched_primary_transaction_binding(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            tx_kwargs = {
                "repository": "other/repo",
                "pull_request": PR,
                "base_sha": BASE_SHA,
                "head_sha": HEAD_SHA,
                "policy_digest": "2" * 64,
                "configuration_digest": "4" * 64,
                "evidence_digest": "5" * 64,
                "reservation_id": "6" * 64,
            }
            tx = ReviewTransaction(
                transaction_id=ReviewTransaction.derive_id(**tx_kwargs),
                generation=1,
                phase="analysis",
                **tx_kwargs,
            )
            primary = ReviewResult(
                "Summary",
                (),
                "fixture",
                review_status="complete",
                transaction=tx,
            )
            primary_path = _write(
                base / "tx-primary.json", json.dumps(primary.to_dict())
            )
            code, out, _ = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--base-sha",
                    BASE_SHA,
                    "--config",
                    str(inputs["config"]),
                    "--diff",
                    str(inputs["diff"]),
                    "--intent-comment",
                    str(inputs["intent"]),
                    "--receipt-comment",
                    str(inputs["receipt"]),
                    "--primary-result",
                    str(primary_path),
                    "--output-dir",
                    str(base / "bundle"),
                ],
            )
            self.assertEqual((code, out), (2, ""))

    def test_run_primary_disables_decisions_and_emits_pre_decision_bundle(self):
        fake_primary = _FakePrimaryProvider()

        class _FakeRegistry:
            def create(self, settings):
                return fake_primary

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
            patch("socket.socket.connect", side_effect=AssertionError),
            patch.object(capture, "default_registry", return_value=_FakeRegistry()),
            patch(
                "review_sensei.review_decision.run_decisions",
                side_effect=AssertionError("decision stage must not run"),
            ),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            out_dir = base / "bundle"
            code, out, err = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--base-sha",
                    BASE_SHA,
                    "--config",
                    str(inputs["config"]),
                    "--diff",
                    str(inputs["diff"]),
                    "--intent-comment",
                    str(inputs["intent"]),
                    "--receipt-comment",
                    str(inputs["receipt"]),
                    "--run-primary",
                    "--output-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(fake_primary.calls, 1)
            manifest = json.loads(out)
            raw_primary = json.loads((out_dir / "primary.json").read_text("utf-8"))
            self.assertIsNone(raw_primary.get("decision_pass"))
            self.assertEqual(
                replay.ReviewResult.from_dict(raw_primary).decision_pass, None
            )
            replay_code, replay_out, replay_err = _run_cli(
                replay,
                [
                    "--snapshot",
                    str(out_dir / "snapshot.json"),
                    "--snapshot-sha256",
                    manifest["snapshot_sha256"],
                    "--diff",
                    str(out_dir / "diff.patch"),
                    "--primary",
                    str(out_dir / "primary.json"),
                    "--config",
                    str(out_dir / "config.yml"),
                ],
            )
            self.assertEqual((replay_code, replay_err), (0, ""))
            self.assertEqual(json.loads(replay_out)["status"], "verified_inputs")

    def test_refuses_output_inside_repo_and_symlinks(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            real_out = base / "real-out"
            real_out.mkdir()
            sym_out = base / "sym-out"
            sym_out.symlink_to(real_out)

            for bad_out in (
                ROOT / "tmp-shadow-bundle",
                ROOT / "nonexistent" / "nested" / "shadow-bundle",
                sym_out,
            ):
                with self.subTest(output_dir=str(bad_out)):
                    code, out, _ = _run_cli(
                        capture,
                        [
                            "--repo",
                            REPO,
                            "--pr",
                            str(PR),
                            "--head-sha",
                            HEAD_SHA,
                            "--base-sha",
                            BASE_SHA,
                            "--config",
                            str(inputs["config"]),
                            "--diff",
                            str(inputs["diff"]),
                            "--intent-comment",
                            str(inputs["intent"]),
                            "--receipt-comment",
                            str(inputs["receipt"]),
                            "--primary-result",
                            str(inputs["primary"]),
                            "--output-dir",
                            str(bad_out),
                        ],
                    )
                    self.assertEqual((code, out), (2, ""))

    def test_replay_with_fake_clef_provider_on_captured_finding_bundle(self):
        fake_clef = DecisionFixture(model="clef")

        class _FakeDecisionRegistry:
            def create(self, settings, environ):
                return fake_clef

        class _FakePrimaryRegistry:
            def create(self, settings):
                return _FakePrimaryProvider()

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
            patch("socket.socket.connect", side_effect=AssertionError),
            patch.object(
                replay,
                "default_decision_registry",
                return_value=_FakeDecisionRegistry(),
            ),
            patch.object(
                replay, "default_registry", return_value=_FakePrimaryRegistry()
            ),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            comment = ReviewComment(
                "tests/case.py", 1, "Threshold changed without note", blocking=True
            )
            primary = ReviewResult(
                "One finding.",
                (comment,),
                "fixture",
                model="fixture-local",
                review_status="complete",
                coverage=CoverageManifest(
                    enumerated_paths=("tests/case.py",),
                    files=(FileCoverage("tests/case.py", "reviewed"),),
                    hunks=(HunkCoverage(1, "tests/case.py", "reviewed"),),
                ),
            )
            primary_path = _write(
                base / "finding-primary.json", json.dumps(primary.to_dict())
            )
            out_dir = base / "bundle"
            code, out, err = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--base-sha",
                    BASE_SHA,
                    "--config",
                    str(inputs["config"]),
                    "--diff",
                    str(inputs["diff"]),
                    "--intent-comment",
                    str(inputs["intent"]),
                    "--receipt-comment",
                    str(inputs["receipt"]),
                    "--primary-result",
                    str(primary_path),
                    "--attest-offline-coordinates",
                    "--output-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual((code, err), (0, ""))
            manifest = json.loads(out)

            replay_code, replay_out, replay_err = _run_cli(
                replay,
                [
                    "--snapshot",
                    str(out_dir / "snapshot.json"),
                    "--snapshot-sha256",
                    manifest["snapshot_sha256"],
                    "--diff",
                    str(out_dir / "diff.patch"),
                    "--primary",
                    str(out_dir / "primary.json"),
                    "--config",
                    str(out_dir / "config.yml"),
                    "--invoke-configured-providers",
                ],
            )
            self.assertEqual((replay_code, replay_err), (0, ""))
            report = json.loads(replay_out)
            self.assertEqual(report["status"], "observation_only")
            self.assertEqual(report["github_writes"], 0)
            self.assertEqual(report["decision_projection"]["calls"], 1)
            self.assertEqual(len(report["decision_projection"]["rows"]), 1)

    def test_gh_fetch_uses_read_only_get_exclusively(self):
        intent_marker, receipt_marker = _make_markers()
        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            endpoint = cmd[-1]
            if endpoint == f"repos/{REPO}/pulls/{PR}" and "-H" in cmd:
                stdout = _sample_diff().encode("utf-8")
            elif endpoint == f"repos/{REPO}/pulls/{PR}":
                stdout = json.dumps(
                    {"base": {"sha": BASE_SHA}, "head": {"sha": HEAD_SHA}}
                ).encode("utf-8")
            else:
                stdout = json.dumps(
                    [[{"body": f"{intent_marker}\n{receipt_marker}"}]]
                ).encode("utf-8")

            class _Proc:
                returncode = 0

            proc = _Proc()
            proc.stdout = stdout
            return proc

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
            patch.object(capture.subprocess, "run", side_effect=fake_run),
        ):
            base = Path(tmp)
            cfg_path = _write(base / "trusted.yml", SHADOW_CONFIG)
            primary_path = _write(
                base / "primary.json", json.dumps(_pre_decision_primary().to_dict())
            )
            out_dir = base / "bundle"
            code, out, err = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--config",
                    str(cfg_path),
                    "--primary-result",
                    str(primary_path),
                    "--attest-offline-coordinates",
                    "--output-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(json.loads(out)["github_writes"], 0)
            self.assertEqual(len(calls), 3)
            for cmd in calls:
                self.assertEqual(cmd[:4], ["gh", "api", "--method", "GET"])

    def test_rejects_primary_without_transaction_unless_attested(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            out_dir = base / "bundle"
            code, out, err = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--base-sha",
                    BASE_SHA,
                    "--config",
                    str(inputs["config"]),
                    "--diff",
                    str(inputs["diff"]),
                    "--intent-comment",
                    str(inputs["intent"]),
                    "--receipt-comment",
                    str(inputs["receipt"]),
                    "--primary-result",
                    str(inputs["primary"]),
                    "--output-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("attest-offline-coordinates", err)
            self.assertFalse((out_dir / "snapshot.json").exists())

    def test_self_verify_failure_removes_partial_bundle_files(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
            patch.object(
                capture,
                "_self_verify_bundle",
                side_effect=capture.CaptureError("synthetic self-verify failure"),
            ),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            out_dir = base / "bundle"
            code, out, err = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--base-sha",
                    BASE_SHA,
                    "--config",
                    str(inputs["config"]),
                    "--diff",
                    str(inputs["diff"]),
                    "--intent-comment",
                    str(inputs["intent"]),
                    "--receipt-comment",
                    str(inputs["receipt"]),
                    "--primary-result",
                    str(inputs["primary"]),
                    "--attest-offline-coordinates",
                    "--output-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("self-verify failure", err)
            for name in (
                "diff.patch",
                "config.yml",
                "primary.json",
                "snapshot.json",
                "bundle-manifest.json",
            ):
                self.assertFalse((out_dir / name).exists())

    def test_gh_fetch_rejects_mismatched_pinned_base_sha(self):
        intent_marker, receipt_marker = _make_markers()

        def fake_run(cmd, **kwargs):
            endpoint = cmd[-1]
            if endpoint == f"repos/{REPO}/pulls/{PR}" and "-H" in cmd:
                stdout = _sample_diff().encode("utf-8")
            elif endpoint == f"repos/{REPO}/pulls/{PR}":
                stdout = json.dumps(
                    {"base": {"sha": "d" * 40}, "head": {"sha": HEAD_SHA}}
                ).encode("utf-8")
            else:
                stdout = json.dumps(
                    [[{"body": f"{intent_marker}\n{receipt_marker}"}]]
                ).encode("utf-8")

            class _Proc:
                returncode = 0

            proc = _Proc()
            proc.stdout = stdout
            return proc

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=True),
            patch.object(capture.subprocess, "run", side_effect=fake_run),
        ):
            base = Path(tmp)
            cfg_path = _write(base / "trusted.yml", SHADOW_CONFIG)
            primary_path = _write(
                base / "primary.json", json.dumps(_pre_decision_primary().to_dict())
            )
            out_dir = base / "bundle"
            code, out, err = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--base-sha",
                    BASE_SHA,
                    "--config",
                    str(cfg_path),
                    "--primary-result",
                    str(primary_path),
                    "--output-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("base SHA", err)

    def test_run_primary_strips_remote_shadow_decision_block(self):
        remote_shadow_config = """schema: 1
inference:
  backend: cloud-ollama
  model: fixture-cloud
decision:
  enabled: true
  provider: cloud-ollama
  model: clef
  allow_remote: true
  api_key_env: OLLAMA_API_KEY
  verdict_mode: shadow
"""
        fake_primary = _FakePrimaryProvider()
        fake_primary.model = "fixture-cloud"
        seen_configs = []
        real_v6_provider_settings = capture.v6_provider_settings

        def spy_v6_provider_settings(cfg, **kwargs):
            seen_configs.append(cfg)
            return real_v6_provider_settings(cfg, **kwargs)

        class _FakeRegistry:
            def create(self, settings):
                return fake_primary

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"OLLAMA_API_KEY": "fake-primary-only"}, clear=True),
            patch("socket.socket.connect", side_effect=AssertionError),
            patch.object(
                capture, "v6_provider_settings", side_effect=spy_v6_provider_settings
            ),
            patch.object(capture, "default_registry", return_value=_FakeRegistry()),
            patch.object(
                replay,
                "default_decision_registry",
                side_effect=AssertionError("decision registry must not be called"),
            ),
            patch(
                "review_sensei.review_decision.run_decisions",
                side_effect=AssertionError("decision stage must not run"),
            ),
        ):
            base = Path(tmp)
            inputs = self._stage_inputs(base)
            cfg_path = _write(base / "remote-shadow.yml", remote_shadow_config)
            out_dir = base / "bundle"
            code, out, err = _run_cli(
                capture,
                [
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR),
                    "--head-sha",
                    HEAD_SHA,
                    "--base-sha",
                    BASE_SHA,
                    "--config",
                    str(cfg_path),
                    "--diff",
                    str(inputs["diff"]),
                    "--intent-comment",
                    str(inputs["intent"]),
                    "--receipt-comment",
                    str(inputs["receipt"]),
                    "--run-primary",
                    "--output-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(fake_primary.calls, 1)
            self.assertEqual(len(seen_configs), 1)
            self.assertFalse(seen_configs[0].decision.enabled)
            self.assertIsNone(seen_configs[0].decision.verdict_mode)
            self.assertIsNone(seen_configs[0].decision.api_key_env)
            raw_primary = json.loads((out_dir / "primary.json").read_text("utf-8"))
            self.assertNotIn("decision_pass", raw_primary)
            self.assertIsNone(replay.ReviewResult.from_dict(raw_primary).decision_pass)
            manifest = json.loads(out)
            self.assertEqual(manifest["github_writes"], 0)
