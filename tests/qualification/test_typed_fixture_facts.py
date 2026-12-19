"""Read native fixture evidence locally. Only the subprocess runner observes exit."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.qualification.qualify_review_correspondence import Hold, typed_fixture_facts

FIXTURES = Path(__file__).parents[1] / "fixtures"
VECTOR = FIXTURES / "review-correspondence/v1"
PROTOCOL = FIXTURES / "review-protocol/v1"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class TypedFixtureFactsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        candidate = json.loads((VECTOR / "candidate.json").read_bytes())
        diff = (VECTOR / "candidate.patch").read_bytes()
        snapshot = (PROTOCOL / "snapshot.json").read_bytes()
        config = b"schema: 1\n"
        fixture = b'{"summary":"Checked the fixture.","candidates":[]}'
        cls.admission = {
            "schema": "review-sensei.evidence-request/1",
            "invocation_id": sha(root.name.encode()),
            "provider": "fixture",
            "model": "fixture-v1",
            "base_sha": candidate["base_commit"],
            "head_sha": candidate["commit"],
            "config_sha256": sha(config),
            "diff_sha256": sha(diff),
            "snapshot_sha256": sha(snapshot),
            "fixture_sha256": sha(fixture),
        }
        request = cls.admission | {"snapshot": json.loads(snapshot)}
        (root / "input.diff").write_bytes(diff)
        (root / "fixture.json").write_bytes(fixture)
        (root / "config.yml").write_bytes(config)
        (root / "request.json").write_text(json.dumps(request), encoding="utf-8")
        command = [
            sys.executable,
            "-I",
            "-m",
            "review_sensei",
            "--diff",
            "input.diff",
            "--config",
            "config.yml",
            "--base-sha",
            candidate["base_commit"],
            "--head-sha",
            candidate["commit"],
            "--provider",
            "fixture",
            "--model",
            "fixture-v1",
            "--fixture-response",
            "fixture.json",
            "--format",
            "json",
            "--exit-semantics",
            "review",
            "--no-learning-proposals",
            "--output",
            "result.json",
            "--outcome",
            "outcome.json",
            "--evidence-request",
            "request.json",
            "--review-evidence",
            "typed.json",
        ]
        child = subprocess.run(command, cwd=root, capture_output=True, timeout=30)
        if child.returncode != 0:
            raise AssertionError(f"Typed fixture exited {child.returncode}")
        cls.originals = {p.name: p.read_bytes() for p in root.iterdir()}
        cls.capture = {"exit_code": child.returncode}
        for key in ("result", "outcome", "typed"):
            cls.capture[key] = sha(cls.originals[f"{key}.json"])

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, original in self.originals.items():
            (self.root / name).write_bytes(original)

    def test_read_original_coverage_and_separate_verdict(self):
        original = json.loads(self.originals["result.json"])
        verified = json.loads(self.originals["typed.json"])["verification"]["result"]
        self.assertNotIn("review_verdict", original)
        self.assertNotIn("coverage", verified)
        for _ in range(2):
            facts = typed_fixture_facts(
                self.root, admission=self.admission, capture=self.capture
            )
            self.assertEqual(facts["analysis"]["coverage"], original["coverage"])
            self.assertEqual(facts["analysis"]["evidence_policy"], "legacy")
            self.assertEqual(facts["verification"]["evidence_policy"], "confirmed")
            self.assertEqual(
                facts["verification"]["review_verdict"], verified["review_verdict"]
            )
            self.assertEqual(facts["capture"], self.capture)
            self.assertEqual(
                facts["inventory"], json.loads((VECTOR / "inventory.json").read_bytes())
            )
            self.assertNotIn("hosted", facts)
            self.assertNotIn("status", facts)
        self.assertEqual(
            {p.name: p.read_bytes() for p in self.root.iterdir()}, self.originals
        )

    def test_requires_the_original_admission_and_observed_termination(self):
        for key in self.capture:
            with self.subTest(missing=key), self.assertRaises(Hold):
                typed_fixture_facts(
                    self.root,
                    admission=self.admission,
                    capture={k: v for k, v in self.capture.items() if k != key},
                )
        for code in (None, False, 2):
            with self.subTest(exit=code), self.assertRaises(Hold):
                typed_fixture_facts(
                    self.root,
                    admission=self.admission,
                    capture=self.capture | {"exit_code": code},
                )
        with self.assertRaises(Hold):
            typed_fixture_facts(
                self.root,
                admission=self.admission | {"invocation_id": sha(b"other")},
                capture=self.capture,
            )
        (self.root / "outcome.json").unlink()
        with self.assertRaises(Hold):
            typed_fixture_facts(
                self.root, admission=self.admission, capture=self.capture
            )

    def test_unchanged_json_values_still_need_the_original_terminal_bytes(self):
        # A runner pin and the sidecar must independently name the same bytes.
        for name in ("result", "outcome"):
            path = self.root / (name + ".json")
            raw = path.read_bytes()
            changed = raw + b"\n"
            path.write_bytes(changed)
            for capture in (self.capture, self.capture | {name: sha(changed)}):
                with self.subTest(name=name, pinned=capture == self.capture):
                    with self.assertRaises(Hold):
                        typed_fixture_facts(
                            self.root, admission=self.admission, capture=capture
                        )
            path.write_bytes(raw)

    def test_omitted_attempt_counters_are_not_observed_zeroes(self):
        # The public outcome parser defaults this older optional field to zero.
        # A typed run must retain the counter even when its value is zero.
        outcome = self.root / "outcome.json"
        data = json.loads(outcome.read_bytes())
        self.assertEqual(data.pop("structural_retries"), 0)
        partial = json.dumps(data).encode()
        outcome.write_bytes(partial)
        path = self.root / "typed.json"
        sidecar = json.loads(path.read_bytes())
        sidecar["outcome_sha256"] = sha(partial)
        path.write_bytes(json.dumps(sidecar).encode())
        with self.assertRaises(Hold):
            typed_fixture_facts(
                self.root,
                admission=self.admission,
                capture=self.capture
                | {"outcome": sha(partial), "typed": sha(path.read_bytes())},
            )

    def test_incomplete_or_unlinked_sidecar_stays_held(self):
        path = self.root / "typed.json"
        raw = path.read_bytes()
        for parts in (
            ("verification",),
            ("verification", "result", "review_verdict"),
            ("stage_output", "candidates"),
            ("coverage", "hunks"),
            ("result_sha256",),
            ("outcome_sha256",),
            ("exit_code",),
        ):
            with self.subTest(missing=parts), self.assertRaises(Hold):
                doc = json.loads(raw)
                parent = doc
                for key in parts[:-1]:
                    parent = parent[key]
                del parent[parts[-1]]
                partial = json.dumps(doc).encode()
                path.write_bytes(partial)
                # Even a runner that retained these partial bytes cannot use them.
                typed_fixture_facts(
                    self.root,
                    admission=self.admission,
                    capture=self.capture | {"typed": sha(partial)},
                )
