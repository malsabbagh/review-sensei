"""Qualification of an isolated typed intake, not a live producer claim."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.qualification.qualify_review_protocol import sha

ROOT = Path(__file__).resolve().parents[2]
PROTOCOL = ROOT / "tests/fixtures/review-protocol/v1"
ORIGINAL = ROOT / "tests/fixtures/review-correspondence/v1"


class TypedStageTests(unittest.TestCase):
    def setUp(self):
        source = {
            ORIGINAL: ("candidate.json", "candidate.patch", "inventory.json"),
            PROTOCOL: ("request.json", "config.yml", "context.json", "snapshot.json"),
        }
        self.bundle = {
            name: (folder / name).read_bytes()
            for folder, names in source.items()
            for name in names
        }
        self.pin = sha(self.bundle["request.json"])
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket.connect", side_effect=AssertionError))
        self.enterContext(patch("socket.getaddrinfo", side_effect=AssertionError))

    def capture(self, stage):
        from tests.qualification.typed_stage_fixture import observe_fixture

        return observe_fixture(self.bundle.__getitem__, self.pin, stage, sha(stage))

    def test_explicit_empty_stays_bound_to_one_native_full_coverage_run(self):
        stage = b'{"summary":"Synthetic review","candidates":[]}\n'
        files = self.capture(stage)
        self.assertEqual(files["typed-stage.json"], stage)
        native = json.loads(files["result.json"])
        outcome = json.loads(files["outcome.json"])
        derived = json.loads(files["verified-result.json"])
        self.assertEqual(native["evidence_policy"], "legacy")
        self.assertEqual(derived["evidence_policy"], "confirmed")
        self.assertTrue(native["coverage"]["fully_reviewed"])
        self.assertNotIn("coverage", derived)
        self.assertEqual(outcome["provider_calls"], 1)  # Offline fixture transport.
        self.assertEqual(outcome["prompt_bytes"], len(files["stage-prompt.utf8"]))
        self.assertIn(self.bundle["candidate.patch"], files["stage-prompt.utf8"])
        self.assertEqual(outcome["status"], "reviewed")
        self.assertEqual(json.loads(files["verification.json"]), [])
        inv = json.loads(self.bundle["inventory.json"])
        self.assertEqual(native["coverage"]["enumerated_paths"], inv["paths"])
        self.assertEqual(
            [(row["index"], row["path"]) for row in native["coverage"]["hunks"]],
            [(row["index"], row["path"]) for row in inv["hunks"]],
        )
        proof = json.loads(files["capture.json"])
        self.assertEqual(proof["schema"], "review-sensei.typed-stage-fixture/1.0")
        self.assertEqual(proof["purpose"], "qualification")
        self.assertEqual(proof["candidate_count"], 0)
        self.assertEqual(proof["invocation_id"], "review.run.7")
        self.assertFalse(proof["acceptance_eligible"])
        self.assertEqual(proof["request_sha256"], self.pin)
        for name, digest in proof["artifacts"].items():
            self.assertEqual(digest, sha(files[name]))

    def example(self):
        return json.loads((PROTOCOL / "finding/finding-1.json").read_bytes())

    def test_typed_finding_keeps_original_candidate_and_native_decision(self):
        candidate = self.example()
        stage = json.dumps(
            {"summary": "One finding", "candidates": [candidate]}
        ).encode()
        files = self.capture(stage)
        self.assertEqual(files["typed-stage.json"], stage)
        self.assertEqual(
            json.loads(files["verification.json"]),
            [json.loads((PROTOCOL / "finding/verification-1.json").read_bytes())],
        )
        original = json.loads(files["result.json"])
        verified = json.loads(files["verified-result.json"])
        self.assertEqual(original["comments"], verified["comments"])
        self.assertEqual(original["review_verdict"], verified["review_verdict"])
        self.assertEqual(len(original["comments"]), 1)
        report = json.loads(files["capture.json"])
        self.assertEqual(report["candidate_count"], 1)
        self.assertEqual(report["state"], "observed")
        self.assertFalse(report["acceptance_eligible"])

    def test_missing_or_typeless_collections_hold_before_any_dispatch(self):
        from tests.qualification import typed_stage_fixture as checker

        for payload in (
            b'{"summary":"No finding"}',
            b'{"summary":"No finding","comments":[]}',
            b'{"summary":"No finding","candidates":null}',
            b'{"summary":"No finding","candidates":[],"candidates":[]}',
            b'{"summary":"No finding","candidates":[42]}',
        ):
            with (
                self.subTest(sha=sha(payload)),
                patch.object(checker, "_one_cli_invocation") as dispatch,
            ):
                with self.assertRaises(ValueError):
                    self.capture(payload)
                dispatch.assert_not_called()

    def test_unverified_candidate_keeps_original_coverage_and_failed_decision(self):
        candidate = self.example()
        candidate["evidence"][0]["excerpt"] = "not present"
        stage = json.dumps(
            {"summary": "One finding", "candidates": [candidate]}
        ).encode()
        files = self.capture(stage)
        self.assertEqual(files["typed-stage.json"], stage)
        self.assertTrue(json.loads(files["result.json"])["coverage"]["fully_reviewed"])
        decision = json.loads(files["verification.json"])
        self.assertEqual(len(decision), 1)
        self.assertEqual(decision[0]["disposition"], "rejected")
        report = json.loads(files["capture.json"])
        self.assertEqual(report["state"], "held")
        self.assertEqual(report["reason"], "unsettled-verification")
        self.assertFalse(report["acceptance_eligible"])

    def test_replay_checks_every_exact_byte_without_starting_a_review(self):
        from tests.qualification.typed_stage_fixture import replay_fixture

        files = self.capture(b'{"summary":"No findings","candidates":[]}')
        capture_pin = sha(files["capture.json"])
        baseline = files.copy()
        with patch("review_sensei.cli.main") as cli:
            for _ in range(2):
                facts = replay_fixture(
                    self.bundle.__getitem__, self.pin, files.__getitem__, capture_pin
                )
                self.assertEqual(facts["state"], "observed")
                self.assertFalse(facts["acceptance_eligible"])
            self.assertEqual(files, baseline)
            for key in baseline:
                for changed in (None, baseline[key] + b" "):
                    with self.subTest(key=key, remove=changed is None):
                        files = baseline.copy()
                        if changed is None:
                            files.pop(key)
                        else:
                            files[key] = changed
                        with self.assertRaises((KeyError, ValueError)):
                            replay_fixture(
                                self.bundle.__getitem__,
                                self.pin,
                                files.__getitem__,
                                capture_pin,
                            )
            cli.assert_not_called()

    def test_replay_rederives_verifier_decisions_and_requires_admitted_invocation(self):
        from tests.qualification.typed_stage_fixture import replay_fixture

        candidate = self.example()
        stage = json.dumps(
            {"summary": "One finding", "candidates": [candidate]}
        ).encode()
        pinned = self.capture(stage)
        for key, change in (
            ("receipt", ("acceptance_eligible", True)),
            ("receipt", ("invocation_id", "review.run.other")),
            ("receipt", ("exit_code", 2)),
            ("receipt", ("schema", "review-sensei.typed-stage-fixture/2.0")),
            ("result.json", ("coverage", None)),
            ("result.json", ("coverage_mode", "incremental")),
            ("verification.json", None),
            ("stage-prompt.utf8", None),
        ):
            with self.subTest(key=key, change=change):
                files = pinned.copy()
                capture = json.loads(files["capture.json"])
                if key == "receipt":
                    capture[change[0]] = change[1]
                elif key == "stage-prompt.utf8":
                    self.assertIn(b"retired.txt", files[key])
                    files[key] = files[key].replace(b"retired.txt", b"renamed.txt")
                    capture["artifacts"][key] = sha(files[key])
                else:
                    wrong = json.loads(files[key])
                    if key == "verification.json":
                        wrong[0]["actionable"] = False
                    else:
                        wrong[change[0]] = change[1]
                    files[key] = json.dumps(wrong).encode()
                    capture["artifacts"][key] = sha(files[key])
                files["capture.json"] = json.dumps(capture).encode()
                with self.assertRaises(ValueError):
                    replay_fixture(
                        self.bundle.__getitem__,
                        self.pin,
                        files.__getitem__,
                        sha(files["capture.json"]),
                    )

    def test_nonfixture_or_wrong_original_snapshot_holds_before_dispatch(self):
        from tests.qualification import typed_stage_fixture as checker

        original = self.bundle.copy()
        endorsed = json.loads(original["request.json"])
        staged = b'{"summary":"No findings","candidates":[]}'
        for mismatch in ("purpose", "snapshot", "policy", "stage-bytes"):
            with (
                self.subTest(mismatch=mismatch),
                patch.object(checker, "_one_cli_invocation") as dispatch,
            ):
                self.bundle = original.copy()
                request = endorsed.copy()
                stage_sha = sha(staged)
                if mismatch == "purpose":
                    request["purpose"] = "independent-cli"
                elif mismatch == "policy":
                    request["policy_sha256"] = "a" * 64
                elif mismatch == "snapshot":
                    snapshot = json.loads(self.bundle["snapshot.json"])
                    snapshot["example.py"] = "not the original postimage"
                    self.bundle["snapshot.json"] = json.dumps(snapshot).encode()
                    request["snapshot_sha256"] = sha(self.bundle["snapshot.json"])
                else:
                    stage_sha = "b" * 64
                self.bundle["request.json"] = json.dumps(request).encode()
                with self.assertRaises(ValueError):
                    checker.observe_fixture(
                        self.bundle.__getitem__,
                        sha(self.bundle["request.json"]),
                        staged,
                        stage_sha,
                    )
                dispatch.assert_not_called()

    def test_interrupted_capture_and_existing_output_do_not_start_another_review(self):
        from contextlib import redirect_stdout
        from io import StringIO

        from tests.qualification import typed_stage_fixture as checker

        bundle = self.root / "bundle"
        bundle.mkdir()
        for name, content in self.bundle.items():
            (bundle / name).write_bytes(content)
        stage = self.root / "stage.json"
        stage.write_bytes(b'{"summary":"No findings","candidates":[]}')
        partial = self.root / "attempt"
        partial.mkdir()
        legacy = partial / "result.json"
        original_result = (ORIGINAL / "result.json").read_bytes()
        legacy.write_bytes(original_result)
        common = [
            "--bundle",
            str(bundle),
            "--wheel",
            "unused-in-this-test",
            "--request-sha256",
            self.pin,
        ]
        with (
            patch.object(checker, "installed"),
            patch("review_sensei.cli.main") as dispatch,
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(
                checker.main(
                    [
                        *common,
                        "replay-fixture",
                        "--capture",
                        str(partial),
                        "--capture-sha256",
                        "a" * 64,
                    ]
                ),
                2,
            )
            self.assertEqual(
                checker.main(
                    [
                        *common,
                        "capture-fixture",
                        "--capture",
                        str(partial),
                        "--stage",
                        str(stage),
                        "--stage-sha256",
                        sha(stage.read_bytes()),
                    ]
                ),
                2,
            )
            self.assertEqual(
                [json.loads(s)["status"] for s in output.getvalue().splitlines()],
                ["held", "held"],
            )
            dispatch.assert_not_called()
        self.assertEqual(legacy.read_bytes(), original_result)
        self.assertEqual(list(partial.iterdir()), [legacy])
