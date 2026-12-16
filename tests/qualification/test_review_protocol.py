"""Executable producer corpus. No fixture here is live admission."""

import hashlib
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/protocol/review/v1"
CASES = ROOT / "tests/fixtures/review-protocol/v1"
NATIVE = ROOT / "tests/fixtures/review-correspondence/v1"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ProtocolTests(unittest.TestCase):
    def test_closed_public_schemas(self):
        for name in ("request", "review"):
            with self.subTest(name=name):
                schema = json.loads((DOC / (name + ".schema.json")).read_bytes())
                Draft202012Validator.check_schema(schema)
                validator = Draft202012Validator(schema)
                obj = json.loads((CASES / (name + ".json")).read_bytes())
                validator.validate(obj)
                self.assertFalse(validator.is_valid({**obj, "extra": False}))
                for field in obj:
                    self.assertFalse(
                        validator.is_valid(
                            {k: v for k, v in obj.items() if k != field}
                        ),
                        field,
                    )
                self.assertFalse(validator.is_valid({**obj, "schema": "next/2.0"}))

    def setUp(self):
        self.bundle = {
            name: (NATIVE / name).read_bytes()
            for name in (
                "candidate.patch",
                "candidate.json",
                "inventory.json",
                "result.json",
                "outcome.json",
            )
        }
        self.bundle.update(
            {
                name: (CASES / name).read_bytes()
                for name in (
                    "request.json",
                    "review.json",
                    "context.json",
                    "snapshot.json",
                    "config.yml",
                )
            }
        )
        self.request_sha = sha(self.bundle["request.json"])
        self.review_sha = sha(self.bundle["review.json"])

    def test_original_bytes_map_to_native_request(self):
        from review_sensei.models import ReviewRequest
        from tests.qualification.qualify_review_protocol import request

        envelope, native = request(self.bundle.__getitem__, self.request_sha)
        self.assertIsInstance(native, ReviewRequest)
        self.assertEqual(native.diff.encode(), self.bundle["candidate.patch"])
        self.assertEqual(native.head_sha, envelope["candidate"]["commit"])
        self.assertEqual(native.base_sha, envelope["merge_base_sha"])
        self.assertEqual(native.active_category_ids, ("correctness",))
        self.assertFalse(native.propose_learnings)
        self.assertEqual(native.work_budget.max_provider_calls, 1)
        self.assertEqual(native.limits.max_prompt_bytes, 65536)

    def check(self):
        from tests.qualification.qualify_review_protocol import inspect_capture

        return inspect_capture(
            self.bundle.__getitem__, self.request_sha, self.review_sha
        )

    def test_clean_replay_keeps_bytes_and_is_not_live(self):
        original = self.bundle.copy()
        proof = self.check()
        self.assertEqual(proof["status"], "consistent")
        self.assertEqual(proof["purpose"], "qualification")
        self.assertEqual(proof["assessment"], "clean")
        self.assertEqual(proof["provider_calls"], 0)
        self.assertEqual(proof, self.check())
        self.assertEqual(original, self.bundle)
        self.assertNotIn("approved", str(proof).lower())

    def test_entrypoint_holds_same_version_wrong_archive_before_reading_the_bundle(
        self,
    ):
        import subprocess
        import sys
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            wheel = root / "review_sensei-0.9.4-py3-none-any.whl"
            wheel.write_bytes(b"unqualified")
            p = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(Path(__file__).with_name("qualify_review_protocol.py")),
                    "--bundle",
                    str(root),
                    "--wheel",
                    str(wheel),
                    "--request-sha256",
                    self.request_sha,
                    "--review-sha256",
                    self.review_sha,
                ],
                cwd=root,
                capture_output=True,
            )
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout), {"status": "held", "reason": "wheel"})
        self.assertEqual(p.stderr, b"")

    def test_invalid_local_schema_returns_a_bounded_hold(self):
        import contextlib
        import io
        import tempfile
        from unittest.mock import patch

        from tests.qualification import qualify_review_protocol as adapter

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "request.json").write_bytes(self.bundle["request.json"])
            (root / "request.schema.json").write_bytes(b'{"type":"not-a-type"}')
            output = io.StringIO()
            with (
                patch.object(adapter, "SCHEMAS", root),
                patch.object(adapter, "installed"),
                contextlib.redirect_stdout(output),
            ):
                rc = adapter.main(
                    [
                        "--bundle",
                        tmp,
                        "--wheel",
                        "unused",
                        "--request-sha256",
                        self.request_sha,
                        "--review-sha256",
                        self.review_sha,
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertEqual(
                json.loads(output.getvalue()),
                {
                    "status": "held",
                    "reason": "invalid-evidence",
                },
            )

    def test_advisory_preserves_verification_but_does_not_clear_its_obligation(self):
        self.bundle.update(
            {
                p.name: p.read_bytes()
                for p in (CASES / "finding").iterdir()
                if p.is_file()
            }
        )
        self.review_sha = (
            "3cde73b4d2cb9360e011486f933eccb4893e6282353ed895afd4bc26100a93a4"
        )
        fact = self.check()
        self.assertEqual(fact["reason"], "findings")
        self.assertEqual(fact["finding_count"], 1)
        self.assertEqual(fact["obligation_count"], 1)
        self.assertEqual(fact["exit_code"], 0)
        self.assertEqual(fact["status"], "held")

    def test_snapshot_is_part_of_the_original_byte_closure_even_without_findings(self):
        self.bundle["snapshot.json"] += b" "
        with self.assertRaisesRegex(ValueError, "digest"):
            self.check()

    def change(self, *changes):
        """Re-pin only changed inputs so refusals must go beyond a stale digest."""

        def read(k):
            return json.loads(self.bundle[k + ".json"])

        originals = {k: read(k) for k in ("request", "review", "result", "outcome")}
        docs = {k: read(k) for k in originals}
        for key, val in changes:
            name, *path = key.split(".")
            node = docs[name]
            for part in path[:-1]:
                node = node[int(part)] if isinstance(node, list) else node[part]
            node[path[-1]] = val

        def save(k):
            if originals[k] != docs[k]:
                self.bundle[k + ".json"] = (
                    json.dumps(docs[k], ensure_ascii=False, indent=2) + "\n"
                ).encode()
            return sha(self.bundle[k + ".json"])

        review = docs["review"]
        for key in ("outcome", "result", "request"):
            if originals[key] != docs[key]:
                review[key + "_sha256"] = save(key)
        for item, field in (
            ("coverage", "coverage_sha256"),
            ("review_verdict", "verdict_sha256"),
        ):
            value = docs["result"].get(item)
            if originals["result"].get(item) != value:
                review[field] = (
                    sha(
                        json.dumps(
                            value, sort_keys=True, separators=(",", ":")
                        ).encode()
                    )
                    if value
                    else None
                )
        self.request_sha = save("request")
        self.review_sha = save("review")

    def test_replay_and_refusal_matrix(self):
        from tests.qualification.qualify_review_protocol import Hold

        baseline = self.bundle.copy()
        for vector in json.loads((CASES / "cases.json").read_bytes()):
            with self.subTest(case=vector["name"]):
                self.bundle = baseline.copy()
                self.change(*vector["changes"])
                try:
                    proof = self.check()
                except Hold as exc:
                    self.assertEqual(str(exc), vector["expected"])
                else:
                    self.assertEqual(
                        proof.get("reason", proof["status"]), vector["expected"]
                    )
                    self.assertEqual(
                        proof["status"],
                        "consistent" if vector["expected"] == "consistent" else "held",
                    )
                    if vector["name"] == "interrupted":
                        self.assertIsNone(proof["provider_calls"])
                        self.assertEqual(proof["execution_effect"], "unknown")
                    self.assertEqual(proof, self.check())

    def test_evidence_is_original_bytes_not_equivalent_json(self):
        files = self.bundle.copy()
        for key in files:
            for edit in (None, files[key] + b" "):
                with self.subTest(key=key, remove=edit is None):
                    self.bundle = files.copy()
                    if edit is None:
                        self.bundle.pop(key)
                    else:
                        self.bundle[key] = edit
                    with self.assertRaises((ValueError, KeyError)):
                        self.check()

    def test_snapshot_must_match_changed_source_not_just_a_resigned_sidecar(self):
        snapshot = json.loads(self.bundle["snapshot.json"])
        snapshot["example.py"] = "unrelated\n"
        self.bundle["snapshot.json"] = json.dumps(snapshot).encode()
        self.change(("request.snapshot_sha256", sha(self.bundle["snapshot.json"])))
        with self.assertRaisesRegex(ValueError, "snapshot-source"):
            self.check()

    def test_no_fallback_when_capability_is_missing(self):
        from unittest.mock import patch

        with (
            patch("review_sensei.diff_inventory.build_diff_inventory", None),
            patch("review_sensei.cli.default_registry", side_effect=AssertionError),
        ):
            with self.assertRaisesRegex(ValueError, "capability"):
                self.check()

    def test_no_implicit_verdict_from_even_a_fully_reviewed_empty_result(self):
        result = json.loads(self.bundle["result.json"])
        result.pop("review_verdict")
        self.bundle["result.json"] = json.dumps(result).encode()
        self.change(
            ("review.result_sha256", sha(self.bundle["result.json"])),
            ("review.verdict_sha256", None),
        )
        self.assertEqual(self.check()["reason"], "missing-verdict")

    def test_file_summaries_dont_control_enumeration_or_hunk_order(self):
        cov = json.loads(self.bundle["result.json"])["coverage"]
        self.change(("result.coverage.files", list(reversed(cov["files"]))))
        self.assertEqual(self.check()["status"], "consistent")
        for key in ("hunks", "enumerated_paths", "files"):
            with self.subTest(key=key):
                self.change(
                    (
                        "result.coverage." + key,
                        [cov[key][0]] * len(cov[key])
                        if key == "files"
                        else list(reversed(cov[key])),
                    )
                )
                with self.assertRaises(ValueError):
                    self.check()
                self.change(("result.coverage." + key, cov[key]))

    def test_sidecars_must_reproduce_native_decision_not_just_their_hashes(self):
        base = self.bundle.copy()
        base.update(
            {
                p.name: p.read_bytes()
                for p in (CASES / "finding").iterdir()
                if p.is_file()
            }
        )
        for name, key, value, reference in [
            ("finding-1.json", "claim", "Different claim", "candidate_finding_sha256"),
            (
                "verification-1.json",
                "evidence_valid",
                False,
                "verification_result_sha256",
            ),
        ]:
            with self.subTest(name=name):
                self.bundle = base.copy()
                obj = json.loads(self.bundle[name])
                obj[key] = value
                self.bundle[name] = json.dumps(obj).encode()
                self.change(("review.findings.0." + reference, sha(self.bundle[name])))
                with self.assertRaises(ValueError):
                    self.check()
        for key, value in (
            ("instance_sha256", "a" * 64),
            ("fingerprint", "b" * 64),
            ("disposition", "rejected"),
        ):
            with self.subTest(key=key):
                self.bundle = base.copy()
                self.change(("review.findings.0." + key, value))
                with self.assertRaisesRegex(ValueError, "finding-identity"):
                    self.check()

    def test_malformed_wire_data_and_non_integer_counts_are_not_coerced(self):
        original = self.bundle["review.json"]
        for body in (
            original.replace(b"{", b'{"exit_code":0,', 1),
            original.replace(b'"exit_code": 0', b'"exit_code": 0.0'),
            original.replace(b'"exit_code": 0', b'"exit_code": false'),
            original.replace(b'"exit_code": 0', b'"exit_code": NaN'),
            original.replace(b'"exit_code": 0', b'"exit_code": 1e999'),
        ):
            with self.subTest(digest=sha(body)):
                self.bundle["review.json"] = body
                self.review_sha = sha(body)
                with self.assertRaises(ValueError):
                    self.check()

    def test_live_route_cannot_relabel_a_fixture_or_assume_zero_calls(self):
        self.change(
            ("request.purpose", "independent-cli"),
            (
                "request.route",
                dict(
                    provider="local-ollama",
                    resolved_provider="ollama",
                    profile="local-ollama",
                    model="local-model",
                    destination="loopback",
                ),
            ),
        )
        with self.assertRaisesRegex(ValueError, "result"):
            self.check()
        self.change(("result.model", "local-model"), ("result.provider", "ollama"))
        self.assertEqual(self.check()["reason"], "missing-submission")
        self.change(("outcome.provider_calls", 1))
        self.assertEqual(self.check()["reason"], "producer-unqualified")
        for value in ("model:cloud", "model-cloud", "model:cloud:tag", "model CLOUD"):
            with self.subTest(value=value):
                self.change(("request.route.model", value))
                with self.assertRaisesRegex(ValueError, "route"):
                    self.check()

    def capture_legacy_cli(self, response, *, work_mode=None):
        import os
        import tempfile
        from unittest.mock import patch

        from review_sensei.cli import main

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        req = json.loads(self.bundle["request.json"])
        for name in ("candidate.patch", "config.yml"):
            (root / name).write_bytes(self.bundle[name])
        if work_mode is not None:
            from review_sensei.configuration import load_configuration

            config = root / "config.yml"
            config.write_bytes(
                (
                    "schema: 1\nreview:\n  quality: high-signal\n"
                    f"advanced:\n  review_work:\n    mode: {work_mode}\n"
                ).encode()
            )
            self.assertEqual(
                load_configuration(config).advanced.review_work.mode, work_mode
            )
            self.bundle["config.yml"] = config.read_bytes()
        reply = root / "fixture.json"
        reply.write_bytes(json.dumps(response).encode())
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("socket.socket.connect", side_effect=AssertionError),
            patch("socket.getaddrinfo", side_effect=AssertionError),
        ):
            rc = main(
                [
                    "--diff",
                    str(root / "candidate.patch"),
                    "--config",
                    str(root / "config.yml"),
                    "--provider",
                    "fixture",
                    "--model",
                    "fixture-v1",
                    "--fixture-response",
                    str(reply),
                    "--format",
                    "json",
                    "--exit-semantics",
                    "review",
                    "--no-learning-proposals",
                    "--base-sha",
                    req["merge_base_sha"],
                    "--head-sha",
                    req["candidate"]["commit"],
                    "--output",
                    str(root / "result.json"),
                    "--outcome",
                    str(root / "outcome.json"),
                ]
            )
        self.assertEqual(rc, 0)
        for name in ("result.json", "outcome.json"):
            self.bundle[name] = (root / name).read_bytes()
        result = json.loads(self.bundle["result.json"])
        self.assertEqual(result["evidence_policy"], "legacy")
        return result

    def test_real_local_cli_retains_legacy_without_upgrading_it(self):
        self.capture_legacy_cli({"summary": "No findings", "comments": []})
        self.change(
            ("request.repository", None),
            ("request.pull_request_number", None),
            ("request.evidence_policy", "legacy"),
            ("review.evidence_policy", "legacy"),
            ("review.result_sha256", sha(self.bundle["result.json"])),
            ("review.outcome_sha256", sha(self.bundle["outcome.json"])),
        )
        fact = self.check()
        self.assertEqual(fact["status"], "held")
        self.assertEqual(fact["reason"], "legacy-evidence")
        self.assertEqual(fact["provider_calls"], 1)  # Fixture backend, not live.

    def test_installed_comment_stage_cannot_prove_an_explicit_empty_candidate_set(self):
        """Compare omission and explicit empty separately in each planner."""
        base = self.bundle.copy()
        for mode in ("legacy", "unified"):
            with self.subTest(mode=mode):
                results = []
                for response in (
                    {"summary": "No findings", "comments": []},
                    {"summary": "No findings"},
                ):
                    self.bundle = base.copy()
                    review = self.capture_legacy_cli(response, work_mode=mode)
                    results.append(self.bundle["result.json"])
                    self.assertTrue(review["coverage"]["fully_reviewed"])
                    self.assertEqual(review["comments"], [])
                    self.change(
                        ("request.repository", None),
                        ("request.pull_request_number", None),
                        ("request.config_sha256", sha(self.bundle["config.yml"])),
                        ("request.evidence_policy", "legacy"),
                        ("review.evidence_policy", "legacy"),
                        ("review.result_sha256", sha(self.bundle["result.json"])),
                        ("review.outcome_sha256", sha(self.bundle["outcome.json"])),
                    )
                    proof = self.check()
                    self.assertEqual(proof["status"], "held")
                    self.assertEqual(proof["reason"], "legacy-evidence")
                    self.assertEqual(proof["provider_calls"], 1)
                # Do not infer the upstream collection existed from these bytes.
                self.assertEqual(results[0], results[1])

    def test_publication_verifier_does_not_replace_the_original_cli_capture(self):
        """Only separately retained producer inputs can exercise verification."""
        from unittest.mock import patch

        from review_sensei import CandidateFinding, prepare_publishable_review
        from review_sensei.convergence import ReviewConvergencePolicy
        from review_sensei.diff import analyze_diff
        from review_sensei.models import ReviewResult

        fixture = CASES / "finding"
        req = json.loads(self.bundle["request.json"])
        diff = analyze_diff(self.bundle["candidate.patch"].decode())
        sidecar = json.loads((fixture / "review.json").read_bytes())["findings"][0]
        candidate = (fixture / "finding-1.json").read_bytes()
        decision = (fixture / "verification-1.json").read_bytes()
        self.assertEqual(sha(candidate), sidecar["candidate_finding_sha256"])
        self.assertEqual(sha(decision), sidecar["verification_result_sha256"])
        self.assertEqual(sha(self.bundle["snapshot.json"]), req["snapshot_sha256"])
        typed = CandidateFinding.from_dict(json.loads(candidate))
        example = json.loads((fixture / "result.json").read_bytes())
        policy = ReviewConvergencePolicy(
            quality="high-signal", enforcement="publication"
        )

        def verify(original, candidates):
            with (
                patch(
                    "review_sensei.cli._run_review_provider", side_effect=AssertionError
                ),
                patch("socket.socket.connect", side_effect=AssertionError),
            ):
                return prepare_publishable_review(
                    original,
                    candidates=candidates,
                    evidence_policy="confirmed",
                    snapshot=json.loads(self.bundle["snapshot.json"]),
                    snapshot_sha256=req["snapshot_sha256"],
                    changed_lines=diff.changed_lines,
                    deleted_lines=diff.deleted_lines,
                    convergence_policy=policy,
                    current_head_sha=req["candidate"]["commit"],
                )

        # A clean publication label alone is NOT evidence of a verified review.
        clean = self.capture_legacy_cli({"summary": "No findings", "comments": []})
        empty = verify(ReviewResult.from_dict(clean), ())
        self.assertEqual(empty.evidence_policy, "confirmed")
        self.assertEqual(empty.verifications, ())
        self.assertIsNone(empty.result.coverage)

        # The CLI does not emit the typed sidecar. This one came independently
        # from the pinned fixture, not from parsing a comment as a candidate.
        raw = self.capture_legacy_cli({k: example[k] for k in ("summary", "comments")})
        original = ReviewResult.from_dict(raw)
        pins = {
            name: sha(self.bundle[name]) for name in ("result.json", "outcome.json")
        }
        with self.assertRaisesRegex(ValueError, "requires candidates"):
            verify(original, ())
        derived = verify(original, (typed,))
        self.assertEqual(len(derived.verifications), 1)
        self.assertTrue(derived.verifications[0].evaluation_complete)
        self.assertEqual(derived.verifications[0].to_dict(), json.loads(decision))
        self.assertEqual(derived.result.comments, original.comments)
        self.assertEqual(derived.result.review_verdict, original.review_verdict)
        self.assertEqual(derived.result.evidence_policy, "confirmed")
        self.assertIsNone(derived.result.coverage)
        self.assertEqual(original.evidence_policy, "legacy")
        self.assertTrue(original.coverage.fully_reviewed)
        self.assertEqual({name: sha(self.bundle[name]) for name in pins}, pins)

    def test_catalog_original_and_normalized_digests(self):
        manifest = json.loads((CASES / "catalog.json").read_bytes())
        self.assertIs(manifest["qualification_only"], True)
        self.assertEqual(
            manifest["producer_lock_sha256"],
            sha((ROOT / "docs/validation/review-0.9.4.lock.json").read_bytes()),
        )
        self.assertEqual(
            manifest["cases_sha256"], sha((CASES / "cases.json").read_bytes())
        )
        for name, digest in manifest["schema_sha256"].items():
            self.assertEqual(sha((DOC / name).read_bytes()), digest)
        for name, digest in manifest["native_sha256"].items():
            self.assertEqual(sha(self.bundle[name]), digest)

        def check_digest(data, pins):
            self.assertEqual(sha(data), pins["sha256"])
            self.assertEqual(
                sha(
                    json.dumps(
                        json.loads(data),
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                    ).encode()
                ),
                pins["normalized_sha256"],
            )

        check_digest(self.bundle["request.json"], manifest["request"])
        baseline = self.bundle.copy()
        for name, expected in manifest["examples"].items():
            with self.subTest(name=name):
                self.bundle = baseline.copy()
                if name == "finding":
                    self.bundle.update(
                        {
                            p.name: p.read_bytes()
                            for p in (CASES / "finding").iterdir()
                            if p.is_file()
                        }
                    )
                check_digest(self.bundle["review.json"], expected)
                self.review_sha = expected["sha256"]
                facts = self.check()
                for k in ("status", "assessment", "provider_calls"):
                    self.assertEqual(facts[k], expected[k])

    def test_null_or_identical_subjects_are_not_reviewable_changes(self):
        for key, value in (
            ("base_sha", "0" * 40),
            ("base_sha", json.loads(self.bundle["candidate.json"])["commit"]),
        ):
            with self.subTest(value=value):
                self.change(("request." + key, value))
                with self.assertRaisesRegex(ValueError, "subject"):
                    self.check()

    def test_context_is_data_and_not_a_policy_override(self):
        self.bundle["context.json"] = b'{"policy":1,"policy":2}'
        self.change(("request.context_sha256", sha(self.bundle["context.json"])))
        with self.assertRaises(ValueError):
            self.check()

    def test_inventory_cannot_be_replaced_with_self_consistent_metadata(self):
        inv = json.loads(self.bundle["inventory.json"])
        inv["hunks"][0]["path"] = "example.py"
        self.bundle["inventory.json"] = json.dumps(inv).encode()
        self.change(
            ("request.inventory_sha256", sha(self.bundle["inventory.json"])),
            ("request.inventory", inv),
        )
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.check()
