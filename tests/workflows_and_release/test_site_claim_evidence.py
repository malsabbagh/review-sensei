"""Offline website trust boundary. All positive run IDs below are synthetic."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from review_sensei_github.openrouter_qualification import (
    CURRENT_HOSTED_OPENROUTER_QUALIFICATION_TARGET as TARGET,
)
from review_sensei_github.openrouter_qualification import (
    qualification_record_from_reports,
)

from tests.github.test_openrouter_qualification import _make_openrouter_report
from tests.workflows_and_release.test_site_manifest import (
    MANIFEST_PATH,
    ROOT,
    _load_module,
    validate_module,
)

proof = _load_module("site_claim_evidence")


def _address(folder, data):
    raw = json.dumps(data, indent=2).encode()
    digest = hashlib.sha256(raw).hexdigest()
    (folder / (digest + ".json")).write_bytes(raw)
    return digest


class SiteEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(MANIFEST_PATH.read_bytes())
        self.lock = json.loads(
            (ROOT / "scripts/site_evidence/cutoff.json").read_bytes()
        )
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)

    def test_production_rejects_forged_flags_and_fabricated_observation(self):
        row = self.data["providers"][-1]
        obs = {field: row[field] for field in proof.IDENTITY}
        obs.update(
            run_id=7,
            run_attempt=1,
            workflow_commit=self.data["support_snapshot"]["workflow"]["commit"],
            config_sha256="b" * 64,
        )
        # Mismatched wheel presence is rejected first.
        row.update(
            wheel_contains_route=False,
            hosted_route="eligible",
            deployment=obs,
            qualification=obs,
        )
        with self.assertRaisesRegex(
            validate_module.SiteManifestError, "wheel registry"
        ):
            validate_module.validate_site_manifest(self.data)
        # With the genuine 0.9.9 wheel state (True) or Unverified (None),
        # forged hosted eligibility and fabricated observations still fail closed.
        for wheel_state in (True, None):
            with self.subTest(wheel_contains_route=wheel_state):
                row.update(wheel_contains_route=wheel_state)
                with self.assertRaisesRegex(
                    validate_module.SiteManifestError, "signed runner"
                ):
                    validate_module.validate_site_manifest(self.data)
        # Even on a genuinely wheel-present and hosted-eligible route,
        # fabricated deployment/qualification records fail closed.
        eligible_data = copy.deepcopy(self.data)
        eligible_row = eligible_data["providers"][0]
        eligible_obs = {field: eligible_row[field] for field in proof.IDENTITY}
        eligible_obs.update(
            run_id=7,
            run_attempt=1,
            workflow_commit=eligible_data["support_snapshot"]["workflow"]["commit"],
            config_sha256="b" * 64,
        )
        eligible_row.update(deployment=eligible_obs, qualification=eligible_obs)
        with self.assertRaisesRegex(
            validate_module.SiteManifestError, "installed deployment"
        ):
            validate_module.validate_site_manifest(eligible_data)

    def test_snapshot_and_borrowed_routes_rejected_even_without_qualification(self):
        for surface, key, val in (
            ("wheel", "sha256", "a" * 64),
            ("workflow", "commit", "b" * 40),
            ("workflow", "tag_object", "c" * 40),
        ):
            with self.subTest(surface=surface, key=key):
                doc = copy.deepcopy(self.data)
                doc["support_snapshot"][surface][key] = val
                with self.assertRaises(validate_module.SiteManifestError):
                    validate_module.validate_site_manifest(doc)
        for key, value in (
            ("model", "arbitrary"),
            ("destination", "https://elsewhere.example"),
            ("profile", "other"),
            ("credential_ref", "DIFFERENT_KEY"),
        ):
            with self.subTest(key=key):
                doc = copy.deepcopy(self.data)
                doc["providers"][6][key] = value
                with self.assertRaisesRegex(
                    validate_module.SiteManifestError, "matching inspected route"
                ):
                    validate_module.validate_site_manifest(doc)

    def test_unknown_runner_marker_does_not_imply_eligibility(self):
        self.lock["plans"][0]["runner"] = "something-new"
        with self.assertRaisesRegex(proof.EvidenceError, "signed runner"):
            proof._check(self.data, self.lock, self.folder)

    def test_manifest_cannot_repin_evidence_or_reach_test_artifacts(self):
        directory = self.folder / "scripts/site_evidence"
        directory.mkdir(parents=True)
        (directory / "cutoff.json").write_text(json.dumps(self.lock) + " ")
        with self.assertRaisesRegex(proof.EvidenceError, "bytes differ"):
            proof.validate(self.data, self.folder)
        (directory / "cutoff.json").unlink()
        with self.assertRaisesRegex(proof.EvidenceError, "missing retained"):
            proof.validate(self.data, self.folder)
        self.data["support_snapshot"].update(wheel=None, workflow=None)
        for row in self.data["providers"]:
            row.update(wheel_contains_route=None, hosted_route="unverified")
        proof.validate(self.data, self.folder)

    def test_evidence_directory_and_leaf_cannot_be_redirected(self):
        scripts = self.folder / "scripts"
        scripts.mkdir()
        external = self.folder / "outside"
        external.mkdir()
        try:
            (scripts / "site_evidence").symlink_to(external, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")
        with self.assertRaisesRegex(proof.EvidenceError, "directory"):
            proof.validate(self.data, self.folder)
        leaf = self.folder / "receipt.json"
        blob = external / "old"
        blob.write_bytes(b"old")
        leaf.symlink_to(blob)
        with self.assertRaisesRegex(proof.EvidenceError, "regular"):
            proof._read(leaf, hashlib.sha256(b"old").hexdigest(), 100)

    def test_attestation_subject_and_gate_must_match_original_bytes(self):
        fixture = ROOT / "scripts/site_evidence"
        for name in ("wheel.sigstore.json", "gate.json"):
            (self.folder / name).write_bytes((fixture / name).read_bytes())
        proof._check_origins(self.data["support_snapshot"], self.lock, self.folder)
        for key, value in (
            ("attested_subject", {"name": "wrong", "digest": {"sha256": "a" * 64}}),
            ("source_commit", "a" * 40),
            ("release_run", "https://github.com/elsewhere"),
        ):
            with self.subTest(key=key):
                lock = copy.deepcopy(self.lock)
                lock["wheel"][key] = value
                with self.assertRaisesRegex(proof.EvidenceError, "attestation"):
                    proof._check_origins(
                        self.data["support_snapshot"], lock, self.folder
                    )
        self.lock["workflow_gate"]["source_sha"] = "a" * 40
        with self.assertRaisesRegex(proof.EvidenceError, "gate differs"):
            proof._check_origins(self.data["support_snapshot"], self.lock, self.folder)
        (self.folder / "wheel.sigstore.json").write_bytes(b"{}")
        with self.assertRaisesRegex(proof.EvidenceError, "bytes differ"):
            proof._check_origins(self.data["support_snapshot"], self.lock, self.folder)

    def _synthetic(self):
        row = next(r for r in self.data["providers"] if r["id"] == "openrouter-primary")
        gate = self.lock["workflow_gate"]
        obs = {k: row[k] for k in proof.IDENTITY}
        obs.update(
            run_id=111,
            run_attempt=2,
            config_sha256="1" * 64,
            workflow_commit=gate["source_sha"],
        )
        row.update(deployment=obs.copy(), qualification=obs.copy())
        dep = {
            "observation": obs,
            "tag_object": gate["tag_object"],
            "installed_source": gate["source_sha"],
            "caller_sha256": gate["source_data_sha256"][
                ".github/workflows/review-sensei-review.yml"
            ],
            "worker_version": "00000000-0000-0000-0000-000000000001",
        }
        dep["receipt"] = _address(
            self.folder,
            {"kind": "observed-installed-v6", "repository": proof.REPOSITORY, **dep},
        )
        reports = [
            _make_openrouter_report(
                model=TARGET.model,
                routing_policy=TARGET.routing_policy(),
                invocation_id=f"synthetic-{n}",
                elapsed_total_ms=n,
            )
            for n in (1, 2, 3)
        ]
        artifacts = [json.dumps(r, indent=2).encode() for r in reports]
        repro = {"temperature": 0}
        evaluated = "2026-09-16T00:00:00Z"
        record = qualification_record_from_reports(
            reports,
            target=TARGET,
            observed_revision="openrouter-rev-1",
            reproducibility=repro,
            evaluated_at=evaluated,
            report_artifacts=artifacts,
        )
        expected = dep["evaluation"] = {
            "evaluated_at": evaluated,
            "upstream": TARGET.upstream_provider,
            "policy_digest": TARGET.routing_policy_digest(),
            "reproducibility": repro,
        }
        for f in (
            "engine_digest",
            "prompt_digest",
            "configuration_digest",
            "corpus_digest",
        ):
            expected[f] = getattr(record.promotion, f)
        quality = {
            "observation": obs,
            "deployment_receipt": dep["receipt"],
            "reports": [_address(self.folder, r) for r in reports],
            "record": _address(self.folder, record.to_dict()),
        }
        self.lock["deployments"][row["id"]] = dep
        self.lock["qualifications"][row["id"]] = quality
        return row, dep, quality

    def test_synthetic_deployment_and_separately_qualified_record(self):
        row, _, _ = self._synthetic()
        proof._check(self.data, self.lock, self.folder)
        row["qualification"] = None
        self.lock["qualifications"].clear()
        proof._check(self.data, self.lock, self.folder)
        row["deployment"] = None
        self.lock["deployments"].clear()
        proof._check(self.data, self.lock, self.folder)
        # An injected test authority is not available to either public CLI.
        obs = self._synthetic()[0]["qualification"]
        self.assertIsNotNone(obs)
        with self.assertRaisesRegex(
            validate_module.SiteManifestError, "installed deployment"
        ):
            validate_module.validate_site_manifest(self.data)

    def test_worker_caller_runtime_and_qualified_policy_must_be_the_same(self):
        row, dep, quality = self._synthetic()
        for target, key, value in (
            (row["deployment"], "run_attempt", 3),
            (row["deployment"], "config_sha256", "2" * 64),
            (dep, "installed_source", "f" * 40),
            (dep, "worker_version", "00000000-0000-0000-0000-000000000002"),
            (dep, "caller_sha256", "e" * 64),
            (dep, "tag_object", "e" * 40),
            (quality, "deployment_receipt", "c" * 64),
            (dep["evaluation"], "policy_digest", "c" * 64),
            (dep["evaluation"], "configuration_digest", "a" * 64),
            (dep["evaluation"], "prompt_digest", "d" * 64),
            (dep["evaluation"], "engine_digest", "e" * 64),
            (dep["evaluation"], "upstream", "anthropic"),
        ):
            with self.subTest(key=key):
                orig = target[key]
                target[key] = value
                with self.assertRaises(ValueError):
                    proof._check(self.data, self.lock, self.folder)
                target[key] = orig

    def test_retained_report_bytes_independent_invocations_and_no_fixture_promotion(
        self,
    ):
        _, _, quality = self._synthetic()
        original = quality["reports"][1]
        path = self.folder / (original + ".json")
        raw = path.read_bytes()
        first = json.loads(
            (self.folder / (quality["reports"][0] + ".json")).read_bytes()
        )
        for k, v in (
            ("invocation_id", first["run"]["invocation_id"]),
            ("mode", "fixture"),
            ("model", "unrelated-model"),
        ):
            with self.subTest(k=k):
                bad = json.loads(raw)
                bad["run"][k] = v
                quality["reports"][1] = _address(self.folder, bad)
                with self.assertRaises(proof.EvidenceError):
                    proof._check(self.data, self.lock, self.folder)
        quality["reports"][1] = original
        path.write_bytes(raw + b" ")
        with self.assertRaisesRegex(proof.EvidenceError, "bytes differ"):
            proof._check(self.data, self.lock, self.folder)
        path.unlink()
        with self.assertRaisesRegex(proof.EvidenceError, "missing"):
            proof._check(self.data, self.lock, self.folder)

    def test_pinned_site_evidence_bytes_survive_windows_style_git_checkout(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            source = ROOT / "scripts/site_evidence"
            target = checkout / "scripts/site_evidence"
            shutil.copytree(source, target)
            (checkout / ".gitattributes").write_bytes(
                (ROOT / ".gitattributes").read_bytes()
            )
            environment = {
                key: os.environ[key]
                for key in (
                    "PATH",
                    "SYSTEMROOT",
                    "WINDIR",
                    "COMSPEC",
                    "PATHEXT",
                    "TMP",
                    "TEMP",
                )
                if key in os.environ
            }
            environment.update(
                HOME=str(root), USERPROFILE=str(root), GIT_CONFIG_NOSYSTEM="1"
            )

            def git(*arguments):
                return subprocess.run(
                    ["git", "-C", str(checkout), *arguments],
                    check=True,
                    capture_output=True,
                    env=environment,
                )

            git("init", "-q")
            git("config", "core.autocrlf", "false")
            git("add", "--", ".gitattributes", "scripts/site_evidence")
            git(
                "-c",
                "user.name=Synthetic Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "Synthetic pinned site evidence fixtures",
            )
            git("config", "core.autocrlf", "true")
            git("config", "core.eol", "crlf")
            shutil.rmtree(checkout / "scripts")
            git("checkout", "--", "scripts/site_evidence")
            for original in sorted(source.iterdir()):
                self.assertEqual(
                    (target / original.name).read_bytes(), original.read_bytes()
                )
            proof.validate(self.data, checkout)
