"""Offline #733 correspondence tests binding #772 closed envelopes and 0.9.5 split typed CLI."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei_github import v6_fresh_analysis as v6
from review_sensei_github.v6_recovery_ledger import canonical_sha256
from review_sensei_github.v6_review_reads import read_git_blob

from review_sensei.diff import analyze_diff
from review_sensei.review_envelopes import (
    INVENTORY_CAPABILITY,
    build_review_request_envelope,
    build_review_result_envelope,
)
from review_sensei.typed_review import POLICY, STAGE_NAME
from tests.qualification.qualify_review_correspondence import main
from tests.qualification.test_review_correspondence import (
    SCRIPT,
    VECTOR,
    git,
    hosted_capture,
    save,
    sha,
    snapshot,
)

PROTOCOL = Path(__file__).parents[1] / "fixtures" / "review-protocol" / "v1"


def _build_split_typed_cli(
    root: Path, diff: bytes, base: str, head: str
) -> tuple[dict, dict, bytes, bytes, bytes]:
    """Run the real 0.9.5 split typed-CLI fixture once (zero live provider calls)."""
    snap_raw = (PROTOCOL / "snapshot.json").read_bytes()
    config = b"schema: 1\n"
    fixture_resp = b'{"summary":"Checked the fixture.","candidates":[]}'
    invocation_id = sha(b"correspondence-v2-invocation:" + root.name.encode())
    admission = {
        "schema": "review-sensei.evidence-request/1",
        "invocation_id": invocation_id,
        "provider": "fixture",
        "model": "fixture-v1",
        "base_sha": base,
        "head_sha": head,
        "config_sha256": sha(config),
        "diff_sha256": sha(diff),
        "snapshot_sha256": sha(snap_raw),
        "fixture_sha256": sha(fixture_resp),
    }
    request = admission | {"snapshot": json.loads(snap_raw)}
    (root / "input.diff").write_bytes(diff)
    (root / "fixture.json").write_bytes(fixture_resp)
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
        base,
        "--head-sha",
        head,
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
        raise AssertionError(
            f"Typed fixture exited {child.returncode}: {child.stderr.decode(errors='replace')}"
        )
    result_bytes = (root / "result.json").read_bytes()
    outcome_bytes = (root / "outcome.json").read_bytes()
    typed_bytes = (root / "typed.json").read_bytes()
    capture = {
        "exit_code": child.returncode,
        "result": sha(result_bytes),
        "outcome": sha(outcome_bytes),
        "typed": sha(typed_bytes),
    }
    return admission, capture, result_bytes, outcome_bytes, typed_bytes


def fixture_v2(root: Path, *, task_context_sha256: str | None = None) -> list[str]:
    repo, evidence = root / "checkout", root / "evidence"
    repo.mkdir()
    evidence.mkdir()
    git(repo, "init", "-q", "--object-format=sha1")
    before = 'message = "two words"\n' + "middle\n" * 5 + "old\n"
    after = before.replace("two words", "a b").replace("old", "new")
    base = snapshot(repo, {"example.py": before, "retired.txt": "removed\n"})
    head = snapshot(
        repo, {"example.py": after, "café.txt": "Value\u2028separator\n"}, base
    )
    tree = git(repo, "rev-parse", head + "^{tree}").decode().strip()
    raw = git(
        repo, "diff", "--binary", "--no-textconv", "--no-ext-diff", base, head, "--"
    )
    if raw != (VECTOR / "candidate.patch").read_bytes():
        raise AssertionError("Git diff does not reproduce the producer fixture")

    (evidence / "candidate.patch").write_bytes(raw)
    (evidence / "hosted.patch").write_bytes(raw)
    candidate_doc = json.loads((VECTOR / "candidate.json").read_bytes())
    candidate_sha = save(evidence / "candidate.json", candidate_doc)

    admission, capture, result_bytes, outcome_bytes, typed_bytes = (
        _build_split_typed_cli(evidence, raw, base, head)
    )
    typed_record = json.loads(typed_bytes)
    policy_sha = POLICY.digest()
    ctx_sha = (
        hashlib.sha256(b"untrusted-task-context").hexdigest()
        if task_context_sha256 == "default"
        else task_context_sha256
    )
    budget = {"max_calls": 1, "max_retries": 0, "timeout_seconds": 60}
    categories = ["correctness"]

    request_env = build_review_request_envelope(
        request_id="req-733-envelope-1",
        diff=raw.decode("utf-8"),
        base_sha=base,
        merge_base_sha=base,
        head_sha=head,
        generation_profile="git-diff-binary-v1",
        requested_categories=categories,
        qualified_route={
            "provider": "fixture",
            "model": "fixture-v1",
            "stage": STAGE_NAME,
            "mode": "fixture",
        },
        policy_sha256=policy_sha,
        budget=budget,
        task_context_sha256=ctx_sha,
    )
    result_env = build_review_result_envelope(
        request_envelope=request_env,
        result_bytes=result_bytes,
        outcome_bytes=outcome_bytes,
        exit_code=capture["exit_code"],
        covered_paths=list(request_env["inventory"]["paths"]),
        covered_hunks=len(request_env["inventory"]["hunks"]),
        findings=[],
        verification_decisions=typed_record["verification"]["decisions"],
    )
    capabilities = {"version": "0.9.5", "capabilities": [INVENTORY_CAPABILITY]}

    subject = {
        "repository": "example/demo",
        "repository_id": 101,
        "pull_request_number": 7,
        "base_sha": base,
        "merge_base_sha": base,
        "head_sha": head,
        "tree_sha": tree,
        "candidate_sha256": candidate_sha,
    }
    pins = {
        "schema": "review-correspondence/2",
        "subject": subject,
        "app_id": 12,
        "bot_user_id": 15,
        "review_id": 32,
        "check_id": 33,
        "run_id": 34,
        "candidate_repository": "/fixture/example-demo",
        "cli_policy_sha256": policy_sha,
        "hosted_policy_sha256": "2" * 64,
        "provider": "fixture",
        "model": "fixture-v1",
        "stage": STAGE_NAME,
        "mode": "fixture",
        "generation_profile": "git-diff-binary-v1",
        "requested_categories": categories,
        "budget": budget,
        "task_context_sha256": ctx_sha,
        "invocation_id": admission["invocation_id"],
        "request_envelope_sha256": save(
            evidence / "request-envelope.json", request_env
        ),
        "result_envelope_sha256": save(evidence / "result-envelope.json", result_env),
        "evidence_request_sha256": sha((evidence / "request.json").read_bytes()),
        "capabilities_sha256": save(evidence / "capabilities.json", capabilities),
        "capture": capture,
        "hosted_sha256": save(evidence / "hosted.json", hosted_capture(raw, subject)),
    }
    save(root / "trusted.json", pins)
    return [
        "--repo",
        str(repo),
        "--trusted",
        str(root / "trusted.json"),
        "--evidence",
        str(evidence),
    ]


class EnvelopeCorrespondenceTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket.connect", side_effect=AssertionError))
        self.enterContext(patch("socket.getaddrinfo", side_effect=AssertionError))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.args = fixture_v2(self.root, task_context_sha256="default")
        self.repo = self.root / "checkout"
        self.evidence = self.root / "evidence"
        self.trusted = self.root / "trusted.json"
        self.pins = json.loads(self.trusted.read_bytes())
        self.subject = self.pins["subject"]
        self.raw = (self.evidence / "candidate.patch").read_bytes()

    def run_gate(self, code=2):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            actual = main(self.args)
        body = json.loads(stdout.getvalue())
        self.assertEqual(actual, code, body.get("reason"))
        if code:
            self.assertEqual(set(body), {"status", "reason"})
            self.assertEqual(body["status"], "held")
        return body

    def load(self, name):
        return json.loads((self.evidence / f"{name}.json").read_bytes())

    def repin_file(self, filename, value, pin_key):
        self.pins[pin_key] = save(self.evidence / filename, value)
        save(self.trusted, self.pins)

    def repin_result_env(self, result_env):
        self.repin_file("result-envelope.json", result_env, "result_envelope_sha256")

    def repin_request_env(self, req_env, *, rebuild_result=True):
        self.repin_file("request-envelope.json", req_env, "request_envelope_sha256")
        if rebuild_result:
            typed_record = self.load("typed")
            res_env = build_review_result_envelope(
                request_envelope=req_env,
                result_bytes=(self.evidence / "result.json").read_bytes(),
                outcome_bytes=(self.evidence / "outcome.json").read_bytes(),
                exit_code=0,
                covered_paths=list(req_env["inventory"]["paths"]),
                covered_hunks=len(req_env["inventory"]["hunks"]),
                findings=[],
                verification_decisions=typed_record["verification"]["decisions"],
            )
            self.repin_result_env(res_env)

    def replace_hosted(self, raw):
        (self.evidence / "hosted.patch").write_bytes(raw)
        self.repin_file(
            "hosted.json", hosted_capture(raw, self.subject), "hosted_sha256"
        )

    def test_identical_envelope_and_split_typed_cli_emits_separate_facts(self):
        command = [sys.executable, "-I", str(SCRIPT), *self.args]
        process = subprocess.run(command, cwd=self.root, capture_output=True)
        self.assertEqual(process.returncode, 0, process.stderr + process.stdout)
        proof = json.loads(process.stdout)
        self.assertEqual(proof, self.run_gate(0))
        self.assertEqual(proof["schema"], "review-correspondence/2")
        self.assertEqual(proof["status"], "corresponds")
        self.assertEqual(proof["mapping"], "identical")
        self.assertNotIn(b"two words", process.stdout)
        self.assertNotIn(b"/fixture/", process.stdout)

        # Separate facts keep CLI assessment distinct from native App review and check/run.
        facts = proof["facts"]
        self.assertIs(facts["corresponds"], True)
        self.assertEqual(facts["mapping"], "identical")
        self.assertEqual(facts["head_sha"], self.subject["head_sha"])
        self.assertEqual(
            facts["cli_assessment"],
            {
                "verdict": "approved",
                "verification_status": "verified",
                "analysis_evidence_policy": "legacy",
                "verification_evidence_policy": "confirmed",
                "exit_code": 0,
                "provider_calls": 1,
            },
        )
        self.assertEqual(
            facts["app_review"],
            {
                "id": 32,
                "verdict": "APPROVED",
                "commit_id": self.subject["head_sha"],
                "html_url": "https://github.com/example/demo/pull/7#pullrequestreview-32",
            },
        )
        self.assertEqual(
            facts["check_run"],
            {
                "check_id": 33,
                "check_name": "ReviewSensei",
                "check_head_sha": self.subject["head_sha"],
                "check_conclusion": "success",
                "run_id": 34,
                "run_head_sha": self.subject["head_sha"],
                "run_html_url": "https://github.com/example/demo/actions/runs/34",
            },
        )
        self.assertEqual(
            facts["coverage"]["cli_paths"],
            ["café.txt", "example.py", "retired.txt"],
        )
        self.assertEqual(facts["coverage"]["cli_hunks"], 3)
        self.assertIs(facts["coverage"]["cli_complete"], True)
        self.assertIs(facts["coverage"]["hosted_complete"], True)
        self.assertEqual(len(facts["coverage"]["hosted_hunk_ids"]), 3)
        self.assertEqual(facts["unresolved_findings"], {"cli": 0, "hosted": 0})
        # Split legacy coverage and confirmed verdict stay distinct.
        self.assertNotIn("review_verdict", self.load("result"))
        self.assertNotIn("coverage", self.load("typed")["verification"]["result"])

    def test_same_blobs_different_hunk_grouping_retains_both_digests(self):
        split = git(
            self.repo,
            "diff",
            "--unified=0",
            self.subject["merge_base_sha"],
            self.subject["head_sha"],
            "--",
        )
        self.replace_hosted(split)
        proof = self.run_gate(0)
        self.assertEqual(proof["facts"]["corresponds"], True)
        self.assertEqual(proof["mapping"], "same-blob-edits")
        self.assertEqual(proof["cli"]["inventory"]["diff_sha256"], sha(self.raw))
        self.assertEqual(proof["hosted"]["combined_diff_sha256"], sha(split))
        self.assertNotEqual(sha(self.raw), sha(split))
        self.assertEqual(proof["facts"]["coverage"]["cli_hunks"], 3)
        self.assertEqual(len(proof["facts"]["coverage"]["hosted_hunk_ids"]), 4)

    def test_hosted_v6_blob_reconstruction_without_mode_headers(self):
        def execute(operation, *, method, path, **kwargs):
            self.assertEqual(method, "GET")
            oid = path.split("?")[0].split("/")[-1]
            if operation == "git_blob":
                source = git(self.repo, "cat-file", "blob", oid)
                body = read_git_blob(io.BytesIO(source), str(len(source)), oid)
            else:
                entries = []
                for line in (
                    git(self.repo, "ls-tree", "-rz", oid).decode().split("\0")[:-1]
                ):
                    meta, name = line.split("\t")
                    mode, kind, blob_sha = meta.split()
                    entries.append(dict(path=name, mode=mode, type=kind, sha=blob_sha))
                body = dict(truncated=False, tree=entries)
            return SimpleNamespace(status=200, body=body)

        sections, inventory = v6._build_authoritative_inventory_and_diffs(
            read_client=SimpleNamespace(execute=execute),
            owner="example",
            repo="demo",
            merge_base_sha=self.subject["merge_base_sha"],
            head_sha=self.subject["head_sha"],
            compare_files_by_path={},
            compare_diff_records_by_path={},
            event=v6.GitHubEventKind.PULL_REQUEST,
            visibility=v6.RepositoryVisibility.PUBLIC,
            granted_scopes=(),
            clock=lambda: 0.0,
        )
        raw = "".join(sections).encode()
        capture = hosted_capture(raw, self.subject)
        capture["inventory"] = inventory
        capture["inventory_sha256"] = canonical_sha256(inventory)
        (self.evidence / "hosted.patch").write_bytes(raw)
        self.repin_file("hosted.json", capture, "hosted_sha256")
        proof = self.run_gate(0)
        self.assertEqual(proof["mapping"], "same-blob-edits")
        self.assertIs(proof["facts"]["corresponds"], True)
        # Bare unified body without diff --git header holds.
        (self.evidence / "hosted.patch").write_bytes(raw.partition(b"\n")[2])
        self.run_gate()

    def test_reordered_hosted_paths_corresponds(self):
        rows = analyze_diff(self.raw.decode()).file_records
        reordered = "".join(r.text for r in reversed(rows)).encode()
        self.replace_hosted(reordered)
        proof = self.run_gate(0)
        self.assertIs(proof["facts"]["corresponds"], True)
        self.assertEqual(
            [r["path"] for r in proof["hosted"]["inventory"]],
            list(reversed(proof["cli"]["inventory"]["paths"])),
        )

    def test_null_task_context_is_accepted_only_when_pinned(self):
        req_env = self.load("request-envelope")
        self.repin_request_env({**req_env, "task_context_sha256": None})
        self.assertEqual(self.run_gate()["reason"], "request-envelope")
        self.pins["task_context_sha256"] = None
        save(self.trusted, self.pins)
        self.assertIs(self.run_gate(0)["facts"]["corresponds"], True)

    def test_missing_or_mismatched_envelope_artifacts_hold(self):
        # Missing capability or artifact holds.
        self.repin_file(
            "capabilities.json",
            {"version": "0.9.5", "capabilities": []},
            "capabilities_sha256",
        )
        self.assertEqual(self.run_gate()["reason"], "cli-capability")
        self.repin_file(
            "capabilities.json",
            {"version": "0.9.5", "capabilities": [INVENTORY_CAPABILITY]},
            "capabilities_sha256",
        )
        self.run_gate(0)

        for filename in (
            "capabilities.json",
            "request-envelope.json",
            "result-envelope.json",
            "input.diff",
            "request.json",
            "result.json",
            "outcome.json",
            "typed.json",
        ):
            with self.subTest(missing=filename):
                path = self.evidence / filename
                backup = path.read_bytes()
                path.unlink()
                self.run_gate()
                path.write_bytes(backup)

    def test_stale_request_and_non_approved_result_envelopes_hold(self):
        orig_req = self.load("request-envelope")
        orig_res = self.load("result-envelope")
        for req_update in (
            {"candidate": {**orig_req["candidate"], "head_sha": "e" * 40}},
            {"candidate": {**orig_req["candidate"], "base_sha": "e" * 40}},
            {"candidate": {**orig_req["candidate"], "merge_base_sha": "e" * 40}},
            {"policy_sha256": "9" * 64},
            {"generation_profile": "other-profile"},
            {"requested_categories": ["security"]},
            {"budget": {"max_calls": 2, "max_retries": 0, "timeout_seconds": 60}},
            {"qualified_route": {**orig_req["qualified_route"], "model": "other"}},
            {"task_context_sha256": "8" * 64},
        ):
            with self.subTest(req_update=req_update):
                self.repin_request_env({**orig_req, **req_update})
                self.assertEqual(self.run_gate()["reason"], "request-envelope")
        self.repin_request_env(orig_req)

        # Result envelope non-approved / partial / recovery / unresolved / stale hashes.
        paths = orig_req["inventory"]["paths"]
        hunks = len(orig_req["inventory"]["hunks"])
        res_bytes = (self.evidence / "result.json").read_bytes()
        out_bytes = (self.evidence / "outcome.json").read_bytes()
        decisions = self.load("typed")["verification"]["decisions"]

        def build(**kw):
            params = dict(
                request_envelope=orig_req,
                result_bytes=res_bytes,
                outcome_bytes=out_bytes,
                exit_code=0,
                covered_paths=paths,
                covered_hunks=hunks,
                findings=[],
                verification_decisions=decisions,
            )
            params.update(kw)
            return build_review_result_envelope(**params)

        blocking = {
            "fingerprint": "fp-blocking-1",
            "path": paths[0],
            "severity": "high",
            "blocking": True,
            "status": "open",
        }
        for label, bad_res in (
            ("partial_paths", build(covered_paths=paths[:-1])),
            ("missing_hunk", build(covered_hunks=hunks - 1)),
            ("reordered_paths", build(covered_paths=list(reversed(paths)))),
            ("resumable", build(recovery_state="resumable")),
            ("paused", build(recovery_state="paused")),
            ("held", build(recovery_state="held", effect_certainty="unknown")),
            (
                "unknown_pub",
                build(publication_status="unknown", effect_certainty="none"),
            ),
            ("exit_nonzero", build(exit_code=1)),
            ("unresolved_finding", build(findings=[blocking])),
            ("extra_obligation", build(obligations=["manual-followup"])),
            ("stale_result_bytes", build(result_bytes=b'{"stale":true}')),
            ("stale_outcome_bytes", build(outcome_bytes=b'{"stale":true}')),
            ("stale_decisions", build(verification_decisions=[{"id": "d1"}])),
            ("stale_request_sha", {**orig_res, "request_sha256": "0" * 64}),
            ("stale_inventory_sha", {**orig_res, "inventory_sha256": "0" * 64}),
        ):
            with self.subTest(label=label):
                self.repin_result_env(bad_res)
                self.assertEqual(self.run_gate()["reason"], "result-envelope")
        self.repin_result_env(orig_res)
        self.assertIs(self.run_gate(0)["facts"]["corresponds"], True)

    def test_stale_or_mismatched_split_typed_evidence_holds(self):
        orig_diff = (self.evidence / "input.diff").read_bytes()
        (self.evidence / "input.diff").write_bytes(orig_diff + b"\n")
        self.assertEqual(self.run_gate()["reason"], "typed-diff")
        (self.evidence / "input.diff").write_bytes(orig_diff)

        orig_pins = dict(self.pins)
        self.pins["invocation_id"] = "a" * 64
        save(self.trusted, self.pins)
        self.assertEqual(self.run_gate()["reason"], "typed-admission")
        self.pins = dict(orig_pins)
        save(self.trusted, self.pins)

        self.pins["capture"] = {**orig_pins["capture"], "exit_code": 2}
        save(self.trusted, self.pins)
        self.assertEqual(self.run_gate()["reason"], "binding")
        self.pins = dict(orig_pins)
        save(self.trusted, self.pins)

        # mode="live" without config_sha256 or with fixture provider/model holds.
        self.pins["mode"] = "live"
        save(self.trusted, self.pins)
        self.assertEqual(self.run_gate()["reason"], "binding")
        self.pins["config_sha256"] = sha(b"schema: 1\n")
        save(self.trusted, self.pins)
        self.assertEqual(self.run_gate()["reason"], "binding")
        self.pins = dict(orig_pins)
        save(self.trusted, self.pins)

        # Incomplete sidecar missing verification verdict holds even if re-pinned.
        orig_typed = (self.evidence / "typed.json").read_bytes()
        broken_typed = json.loads(orig_typed)
        del broken_typed["verification"]["result"]["review_verdict"]
        broken_sha = save(self.evidence / "typed.json", broken_typed)
        self.pins["capture"] = {**orig_pins["capture"], "typed": broken_sha}
        save(self.trusted, self.pins)
        self.run_gate()
        (self.evidence / "typed.json").write_bytes(orig_typed)
        self.pins = dict(orig_pins)
        save(self.trusted, self.pins)

        # Tampered snapshot outside unified=3 hunk context passes CLI hunk check
        # and must still be caught against the real Git head blob.
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            trepo, tevid = troot / "checkout", troot / "evidence"
            trepo.mkdir()
            tevid.mkdir()
            git(trepo, "init", "-q", "--object-format=sha1")
            before = 'header = "one"\n' + "middle\n" * 10 + "old\n"
            after = before.replace("one", "two").replace("old", "new")
            tbase = snapshot(trepo, {"example.py": before})
            thead = snapshot(trepo, {"example.py": after}, tbase)
            ttree = git(trepo, "rev-parse", thead + "^{tree}").decode().strip()
            traw = git(
                trepo,
                "diff",
                "--binary",
                "--no-textconv",
                "--no-ext-diff",
                tbase,
                thead,
                "--",
            )
            (tevid / "candidate.patch").write_bytes(traw)
            (tevid / "hosted.patch").write_bytes(traw)
            tcand_sha = save(
                tevid / "candidate.json",
                {
                    "schema": "sensei.candidate/1.0",
                    "repository": "/fixture/example-demo",
                    "base_commit": tbase,
                    "commit": thead,
                    "tree": ttree,
                    "dirty": False,
                    "untracked_sha256": sha(b"[]"),
                    "diff_sha256": sha(traw),
                    "fixture_sha256": sha(b"fixture"),
                    "environment_sha256": sha(b"env"),
                },
            )
            # Flip line 6 ("middle\n"), strictly outside both unified=3 hunks.
            lines = after.splitlines(keepends=True)
            lines[5] = "TAMPERED\n"
            snap = {"example.py": "".join(lines)}
            snap_bytes = json.dumps(
                snap, sort_keys=True, separators=(",", ":")
            ).encode()
            fixture_resp = b'{"summary":"Checked the fixture.","candidates":[]}'
            config = b"schema: 1\n"
            admission = {
                "schema": "review-sensei.evidence-request/1",
                "invocation_id": sha(b"tampered-snapshot-outside-context"),
                "provider": "fixture",
                "model": "fixture-v1",
                "base_sha": tbase,
                "head_sha": thead,
                "config_sha256": sha(config),
                "diff_sha256": sha(traw),
                "snapshot_sha256": sha(snap_bytes),
                "fixture_sha256": sha(fixture_resp),
            }
            (tevid / "input.diff").write_bytes(traw)
            (tevid / "fixture.json").write_bytes(fixture_resp)
            (tevid / "config.yml").write_bytes(config)
            (tevid / "request.json").write_text(
                json.dumps(admission | {"snapshot": snap}), encoding="utf-8"
            )
            child = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-m",
                    "review_sensei",
                    "--diff",
                    "input.diff",
                    "--config",
                    "config.yml",
                    "--base-sha",
                    tbase,
                    "--head-sha",
                    thead,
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
                ],
                cwd=tevid,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(child.returncode, 0, child.stderr)
            tres_bytes = (tevid / "result.json").read_bytes()
            tout_bytes = (tevid / "outcome.json").read_bytes()
            ttyped_bytes = (tevid / "typed.json").read_bytes()
            tpolicy = POLICY.digest()
            tbudget = {"max_calls": 1, "max_retries": 0, "timeout_seconds": 60}
            treq_env = build_review_request_envelope(
                request_id="req-tampered-snap",
                diff=traw.decode("utf-8"),
                base_sha=tbase,
                merge_base_sha=tbase,
                head_sha=thead,
                generation_profile="git-diff-binary-v1",
                requested_categories=["correctness"],
                qualified_route={
                    "provider": "fixture",
                    "model": "fixture-v1",
                    "stage": STAGE_NAME,
                    "mode": "fixture",
                },
                policy_sha256=tpolicy,
                budget=tbudget,
                task_context_sha256=None,
            )
            tres_env = build_review_result_envelope(
                request_envelope=treq_env,
                result_bytes=tres_bytes,
                outcome_bytes=tout_bytes,
                exit_code=0,
                covered_paths=list(treq_env["inventory"]["paths"]),
                covered_hunks=len(treq_env["inventory"]["hunks"]),
                findings=[],
                verification_decisions=json.loads(ttyped_bytes)["verification"][
                    "decisions"
                ],
            )
            tsubject = {
                "repository": "example/demo",
                "repository_id": 101,
                "pull_request_number": 7,
                "base_sha": tbase,
                "merge_base_sha": tbase,
                "head_sha": thead,
                "tree_sha": ttree,
                "candidate_sha256": tcand_sha,
            }
            save(
                troot / "trusted.json",
                {
                    "schema": "review-correspondence/2",
                    "subject": tsubject,
                    "app_id": 12,
                    "bot_user_id": 15,
                    "review_id": 32,
                    "check_id": 33,
                    "run_id": 34,
                    "candidate_repository": "/fixture/example-demo",
                    "cli_policy_sha256": tpolicy,
                    "hosted_policy_sha256": "2" * 64,
                    "provider": "fixture",
                    "model": "fixture-v1",
                    "stage": STAGE_NAME,
                    "mode": "fixture",
                    "generation_profile": "git-diff-binary-v1",
                    "requested_categories": ["correctness"],
                    "budget": tbudget,
                    "task_context_sha256": None,
                    "invocation_id": admission["invocation_id"],
                    "request_envelope_sha256": save(
                        tevid / "request-envelope.json", treq_env
                    ),
                    "result_envelope_sha256": save(
                        tevid / "result-envelope.json", tres_env
                    ),
                    "evidence_request_sha256": sha(
                        (tevid / "request.json").read_bytes()
                    ),
                    "capabilities_sha256": save(
                        tevid / "capabilities.json",
                        {"version": "0.9.5", "capabilities": [INVENTORY_CAPABILITY]},
                    ),
                    "capture": {
                        "exit_code": 0,
                        "result": sha(tres_bytes),
                        "outcome": sha(tout_bytes),
                        "typed": sha(ttyped_bytes),
                    },
                    "hosted_sha256": save(
                        tevid / "hosted.json", hosted_capture(traw, tsubject)
                    ),
                },
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = main(
                    [
                        "--repo",
                        str(trepo),
                        "--trusted",
                        str(troot / "trusted.json"),
                        "--evidence",
                        str(tevid),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertEqual(
                json.loads(stdout.getvalue()),
                {"status": "held", "reason": "typed-snapshot"},
            )

    def test_different_pr_repo_changed_base_outdated_approval_and_unrelated_check_hold(
        self,
    ):
        original = self.load("hosted")
        for field, key, invalid in (
            ("subject", "repository", "other/demo"),
            ("subject", "repository_id", 102),
            ("subject", "pull_request_number", 8),
            ("subject", "base_sha", "e" * 40),
            ("subject", "merge_base_sha", "e" * 40),
            ("subject", "tree_sha", "e" * 40),
            ("subject", "head_sha", "e" * 40),
            ("review", "commit_id", self.subject["base_sha"]),
            ("review", "id", 31),
            ("review", "state", "CHANGES_REQUESTED"),
            ("review", "app_id", 19),
            ("review", "bot_user_id", 16),
            ("check", "id", 12),
            ("check", "name", "Lint"),
            ("check", "app_id", 13),
            ("check", "head_sha", self.subject["base_sha"]),
            ("check", "conclusion", "failure"),
            ("run", "id", 7),
            ("run", "head_sha", self.subject["base_sha"]),
        ):
            with self.subTest(field=field, key=key):
                self.repin_file(
                    "hosted.json",
                    {**original, field: {**original[field], key: invalid}},
                    "hosted_sha256",
                )
                self.run_gate()
        for key, invalid in (
            ("review", None),
            ("coverage_complete", False),
            ("unresolved_findings", 1),
            ("reviewed_hunk_ids", original["reviewed_hunk_ids"][:-1]),
            ("reviewed_hunk_ids", original["reviewed_hunk_ids"] + ["unrelated"]),
        ):
            with self.subTest(key=key):
                self.repin_file(
                    "hosted.json", {**original, key: invalid}, "hosted_sha256"
                )
                self.run_gate()

    def test_missing_extra_hunk_and_unsupported_entries_hold(self):
        split = git(
            self.repo,
            "diff",
            "--unified=0",
            self.subject["merge_base_sha"],
            self.subject["head_sha"],
            "--",
        )
        recs = analyze_diff(split.decode()).file_records
        missing = split.replace(recs[1].hunks[-1].text.encode(), b"")
        marker = recs[1].hunks[0].text.encode()
        extra = split.replace(marker, marker + b"@@ -3 +3 @@\n-middle\n+middle\n")
        for label, raw in (
            ("whitespace", split.replace(b'"a b"', b'"ab"')),
            ("missing_hunk", missing),
            ("extra_noop_hunk", extra),
            ("missing_path", split.replace(recs[2].text.encode(), b"")),
            ("wrong_mode", split.replace(b"100644", b"100755")),
        ):
            with self.subTest(label=label):
                self.replace_hosted(raw)
                self.run_gate()

        for problem in (
            b"diff --git a/x b/y\nsimilarity index 100%\nrename from x\nrename to y\n",
            b"diff --git a/x b/y\nsimilarity index 100%\ncopy from x\ncopy to y\n",
            b"diff --git a/x b/x\nold mode 100644\nnew mode 100755\n",
            b"diff --git a/x b/x\nBinary files a/x and b/x differ\n",
            b"\xff",
        ):
            with self.subTest(problem=problem):
                (self.evidence / "hosted.patch").write_bytes(self.raw + problem)
                self.run_gate()

    def test_immutable_replay_ignores_working_tree_and_holds_missing_repo(self):
        report = self.run_gate(0)
        (self.repo / "example.py").write_text("unrelated local edits", encoding="utf-8")
        self.assertEqual(report, self.run_gate(0))
        self.args[1] = str(self.root / "missing-repository")
        self.assertEqual(self.run_gate()["reason"], "git-repository")


def _build_split_typed_cli_live(
    root: Path,
    diff: bytes,
    base: str,
    head: str,
    *,
    provider: str = "local-ollama",
    model: str = "qwen3.5:4b",
    snapshot_dict: dict[str, str] | None = None,
    stage: dict | None = None,
) -> tuple[dict, dict, bytes, bytes, bytes, bytes]:
    """Run the real 0.9.5 split typed-CLI local-ollama path offline (zero network)."""
    from review_sensei.cli import main as cli_main

    config = b"schema: 1\n"
    if snapshot_dict is None:
        snap_raw = (PROTOCOL / "snapshot.json").read_bytes()
        snapshot_dict = json.loads(snap_raw)
    else:
        snap_raw = json.dumps(
            snapshot_dict, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    stage_payload = stage or {
        "summary": "Checked live review offline.",
        "candidates": [],
    }
    invocation_id = sha(b"correspondence-v2-live-invocation:" + root.name.encode())
    admission = {
        "schema": "review-sensei.evidence-request/1",
        "invocation_id": invocation_id,
        "provider": provider,
        "model": model,
        "base_sha": base,
        "head_sha": head,
        "config_sha256": sha(config),
        "diff_sha256": sha(diff),
        "snapshot_sha256": sha(snap_raw),
        "fixture_sha256": None,
    }
    request = admission | {"snapshot": snapshot_dict}
    (root / "input.diff").write_bytes(diff)
    (root / "config.yml").write_bytes(config)
    (root / "request.json").write_text(json.dumps(request), encoding="utf-8")
    assert not (root / "fixture.json").exists()

    def fake_ollama(_, req, *, timeout):
        if req.full_url != "http://127.0.0.1:11434/api/generate":
            raise AssertionError(f"unexpected URL: {req.full_url}")
        return io.BytesIO(
            json.dumps(
                {
                    "response": json.dumps(stage_payload),
                    "model": model,
                    "done": True,
                    "done_reason": "stop",
                    "eval_count": 12,
                }
            ).encode("utf-8")
        )

    cli_args = [
        "--diff",
        str(root / "input.diff"),
        "--config",
        str(root / "config.yml"),
        "--base-sha",
        base,
        "--head-sha",
        head,
        "--provider",
        provider,
        "--model",
        model,
        "--format",
        "json",
        "--exit-semantics",
        "review",
        "--no-learning-proposals",
        "--output",
        str(root / "result.json"),
        "--outcome",
        str(root / "outcome.json"),
        "--evidence-request",
        str(root / "request.json"),
        "--review-evidence",
        str(root / "typed.json"),
    ]
    with patch("urllib.request.OpenerDirector.open", fake_ollama):
        rc = cli_main(cli_args)
    if rc != 0:
        raise AssertionError(f"Live offline typed CLI exited {rc}")
    result_bytes = (root / "result.json").read_bytes()
    outcome_bytes = (root / "outcome.json").read_bytes()
    typed_bytes = (root / "typed.json").read_bytes()
    capture = {
        "exit_code": rc,
        "result": sha(result_bytes),
        "outcome": sha(outcome_bytes),
        "typed": sha(typed_bytes),
    }
    return admission, capture, result_bytes, outcome_bytes, typed_bytes, config


def fixture_v2_live(
    root: Path,
    *,
    provider: str = "local-ollama",
    model: str = "qwen3.5:4b",
    task_context_sha256: str | None = "default",
) -> list[str]:
    repo, evidence = root / "checkout", root / "evidence"
    repo.mkdir()
    evidence.mkdir()
    git(repo, "init", "-q", "--object-format=sha1")
    before = 'message = "two words"\n' + "middle\n" * 5 + "old\n"
    after = before.replace("two words", "a b").replace("old", "new")
    base = snapshot(repo, {"example.py": before, "retired.txt": "removed\n"})
    head = snapshot(
        repo, {"example.py": after, "café.txt": "Value\u2028separator\n"}, base
    )
    tree = git(repo, "rev-parse", head + "^{tree}").decode().strip()
    raw = git(
        repo, "diff", "--binary", "--no-textconv", "--no-ext-diff", base, head, "--"
    )
    if raw != (VECTOR / "candidate.patch").read_bytes():
        raise AssertionError("Git diff does not reproduce the producer fixture")

    (evidence / "candidate.patch").write_bytes(raw)
    (evidence / "hosted.patch").write_bytes(raw)
    candidate_doc = json.loads((VECTOR / "candidate.json").read_bytes())
    candidate_sha = save(evidence / "candidate.json", candidate_doc)

    admission, capture, result_bytes, outcome_bytes, typed_bytes, config = (
        _build_split_typed_cli_live(
            evidence, raw, base, head, provider=provider, model=model
        )
    )
    typed_record = json.loads(typed_bytes)
    policy_sha = POLICY.digest()
    ctx_sha = (
        hashlib.sha256(b"untrusted-live-task-context").hexdigest()
        if task_context_sha256 == "default"
        else task_context_sha256
    )
    budget = {"max_calls": 1, "max_retries": 0, "timeout_seconds": 60}
    categories = ["correctness"]

    request_env = build_review_request_envelope(
        request_id="req-682-live-envelope-1",
        diff=raw.decode("utf-8"),
        base_sha=base,
        merge_base_sha=base,
        head_sha=head,
        generation_profile="git-diff-binary-v1",
        requested_categories=categories,
        qualified_route={
            "provider": provider,
            "model": model,
            "stage": STAGE_NAME,
            "mode": "live",
        },
        policy_sha256=policy_sha,
        budget=budget,
        task_context_sha256=ctx_sha,
    )
    result_env = build_review_result_envelope(
        request_envelope=request_env,
        result_bytes=result_bytes,
        outcome_bytes=outcome_bytes,
        exit_code=capture["exit_code"],
        covered_paths=list(request_env["inventory"]["paths"]),
        covered_hunks=len(request_env["inventory"]["hunks"]),
        findings=[],
        verification_decisions=typed_record["verification"]["decisions"],
    )
    capabilities = {"version": "0.9.5", "capabilities": [INVENTORY_CAPABILITY]}

    subject = {
        "repository": "example/demo",
        "repository_id": 101,
        "pull_request_number": 7,
        "base_sha": base,
        "merge_base_sha": base,
        "head_sha": head,
        "tree_sha": tree,
        "candidate_sha256": candidate_sha,
    }
    pins = {
        "schema": "review-correspondence/2",
        "subject": subject,
        "app_id": 12,
        "bot_user_id": 15,
        "review_id": 32,
        "check_id": 33,
        "run_id": 34,
        "candidate_repository": "/fixture/example-demo",
        "cli_policy_sha256": policy_sha,
        "hosted_policy_sha256": "2" * 64,
        "provider": provider,
        "model": model,
        "stage": STAGE_NAME,
        "mode": "live",
        "config_sha256": sha(config),
        "generation_profile": "git-diff-binary-v1",
        "requested_categories": categories,
        "budget": budget,
        "task_context_sha256": ctx_sha,
        "invocation_id": admission["invocation_id"],
        "request_envelope_sha256": save(
            evidence / "request-envelope.json", request_env
        ),
        "result_envelope_sha256": save(evidence / "result-envelope.json", result_env),
        "evidence_request_sha256": sha((evidence / "request.json").read_bytes()),
        "capabilities_sha256": save(evidence / "capabilities.json", capabilities),
        "capture": capture,
        "hosted_sha256": save(evidence / "hosted.json", hosted_capture(raw, subject)),
    }
    save(root / "trusted.json", pins)
    return [
        "--repo",
        str(repo),
        "--trusted",
        str(root / "trusted.json"),
        "--evidence",
        str(evidence),
    ]


class LiveEnvelopeCorrespondenceTests(unittest.TestCase):
    def setUp(self):
        connect = self.enterContext(
            patch("socket.socket.connect", side_effect=AssertionError)
        )
        self.addCleanup(connect.assert_not_called)
        resolve = self.enterContext(
            patch("socket.getaddrinfo", side_effect=AssertionError)
        )
        self.addCleanup(resolve.assert_not_called)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.args = fixture_v2_live(self.root)
        self.repo = self.root / "checkout"
        self.evidence = self.root / "evidence"
        self.trusted = self.root / "trusted.json"
        self.pins = json.loads(self.trusted.read_bytes())
        self.subject = self.pins["subject"]
        self.raw = (self.evidence / "candidate.patch").read_bytes()

    def run_gate(self, code=2):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            actual = main(self.args)
        body = json.loads(stdout.getvalue())
        self.assertEqual(actual, code, body.get("reason"))
        if code:
            self.assertEqual(set(body), {"status", "reason"})
            self.assertEqual(body["status"], "held")
        return body

    def load(self, name):
        return json.loads((self.evidence / f"{name}.json").read_bytes())

    def repin_file(self, filename, value, pin_key):
        self.pins[pin_key] = save(self.evidence / filename, value)
        save(self.trusted, self.pins)

    def repin_result_env(self, result_env):
        self.repin_file("result-envelope.json", result_env, "result_envelope_sha256")

    def repin_request_env(self, req_env, *, rebuild_result=True):
        self.repin_file("request-envelope.json", req_env, "request_envelope_sha256")
        if rebuild_result:
            typed_record = self.load("typed")
            res_env = build_review_result_envelope(
                request_envelope=req_env,
                result_bytes=(self.evidence / "result.json").read_bytes(),
                outcome_bytes=(self.evidence / "outcome.json").read_bytes(),
                exit_code=0,
                covered_paths=list(req_env["inventory"]["paths"]),
                covered_hunks=len(req_env["inventory"]["hunks"]),
                findings=[],
                verification_decisions=typed_record["verification"]["decisions"],
            )
            self.repin_result_env(res_env)

    def replace_hosted(self, raw):
        (self.evidence / "hosted.patch").write_bytes(raw)
        self.repin_file(
            "hosted.json", hosted_capture(raw, self.subject), "hosted_sha256"
        )

    def test_live_identical_corresponds_without_fixture_file(self):
        self.assertFalse((self.evidence / "fixture.json").exists())
        command = [sys.executable, "-I", str(SCRIPT), *self.args]
        process = subprocess.run(command, cwd=self.root, capture_output=True)
        self.assertEqual(process.returncode, 0, process.stderr + process.stdout)
        proof = json.loads(process.stdout)
        self.assertEqual(proof, self.run_gate(0))
        self.assertEqual(proof["schema"], "review-correspondence/2")
        self.assertEqual(proof["status"], "corresponds")
        self.assertEqual(proof["mapping"], "identical")
        self.assertEqual(
            proof["cli"]["envelopes"]["request"]["qualified_route"],
            {
                "provider": "local-ollama",
                "model": "qwen3.5:4b",
                "stage": STAGE_NAME,
                "mode": "live",
            },
        )
        self.assertEqual(self.load("result")["provider"], "ollama")
        self.assertEqual(self.load("request")["fixture_sha256"], None)
        self.assertNotIn("review_verdict", self.load("result"))
        self.assertNotIn("coverage", self.load("typed")["verification"]["result"])
        self.assertIs(proof["facts"]["corresponds"], True)
        self.assertEqual(proof["facts"]["cli_assessment"]["provider_calls"], 1)
        self.assertEqual(proof["facts"]["app_review"]["verdict"], "APPROVED")
        self.assertNotIn(b"two words", process.stdout)
        self.assertNotIn(b"/fixture/", process.stdout)

    def test_live_custom_config_bytes_accepted_when_pinned(self):
        custom_config = b"schema: 1\nprofile: live-qualification\n"
        (self.evidence / "config.yml").write_bytes(custom_config)
        new_cfg_sha = sha(custom_config)
        req = self.load("request")
        req["config_sha256"] = new_cfg_sha
        self.repin_file("request.json", req, "evidence_request_sha256")
        typed_doc = self.load("typed")
        typed_doc["admission"]["config_sha256"] = new_cfg_sha
        self.pins["capture"] = {
            **self.pins["capture"],
            "typed": save(self.evidence / "typed.json", typed_doc),
        }
        self.pins["config_sha256"] = new_cfg_sha
        save(self.trusted, self.pins)
        proof = self.run_gate(0)
        self.assertIs(proof["facts"]["corresponds"], True)
        # Wrong config_sha256 pin holds.
        self.pins["config_sha256"] = "c" * 64
        save(self.trusted, self.pins)
        self.assertEqual(self.run_gate()["reason"], "typed-admission")

    def test_live_unified_zero_same_blob_edits_retains_both_digests(self):
        split = git(
            self.repo,
            "diff",
            "--unified=0",
            self.subject["merge_base_sha"],
            self.subject["head_sha"],
            "--",
        )
        self.replace_hosted(split)
        proof = self.run_gate(0)
        self.assertEqual(proof["facts"]["corresponds"], True)
        self.assertEqual(proof["mapping"], "same-blob-edits")
        self.assertEqual(proof["cli"]["inventory"]["diff_sha256"], sha(self.raw))
        self.assertEqual(proof["hosted"]["combined_diff_sha256"], sha(split))
        self.assertNotEqual(sha(self.raw), sha(split))
        self.assertEqual(proof["facts"]["coverage"]["cli_hunks"], 3)
        self.assertEqual(len(proof["facts"]["coverage"]["hosted_hunk_ids"]), 4)

    def test_live_hosted_v6_blob_reconstruction_without_mode_headers(self):
        def execute(operation, *, method, path, **kwargs):
            self.assertEqual(method, "GET")
            oid = path.split("?")[0].split("/")[-1]
            if operation == "git_blob":
                source = git(self.repo, "cat-file", "blob", oid)
                body = read_git_blob(io.BytesIO(source), str(len(source)), oid)
            else:
                entries = []
                for line in (
                    git(self.repo, "ls-tree", "-rz", oid).decode().split("\0")[:-1]
                ):
                    meta, name = line.split("\t")
                    mode, kind, blob_sha = meta.split()
                    entries.append(dict(path=name, mode=mode, type=kind, sha=blob_sha))
                body = dict(truncated=False, tree=entries)
            return SimpleNamespace(status=200, body=body)

        sections, inventory = v6._build_authoritative_inventory_and_diffs(
            read_client=SimpleNamespace(execute=execute),
            owner="example",
            repo="demo",
            merge_base_sha=self.subject["merge_base_sha"],
            head_sha=self.subject["head_sha"],
            compare_files_by_path={},
            compare_diff_records_by_path={},
            event=v6.GitHubEventKind.PULL_REQUEST,
            visibility=v6.RepositoryVisibility.PUBLIC,
            granted_scopes=(),
            clock=lambda: 0.0,
        )
        raw = "".join(sections).encode()
        capture = hosted_capture(raw, self.subject)
        capture["inventory"] = inventory
        capture["inventory_sha256"] = canonical_sha256(inventory)
        (self.evidence / "hosted.patch").write_bytes(raw)
        self.repin_file("hosted.json", capture, "hosted_sha256")
        proof = self.run_gate(0)
        self.assertEqual(proof["mapping"], "same-blob-edits")
        self.assertIs(proof["facts"]["corresponds"], True)
        # Bare unified body without diff --git header holds.
        (self.evidence / "hosted.patch").write_bytes(raw.partition(b"\n")[2])
        self.run_gate()

    def test_live_rejects_fixture_provider_model_and_invalid_mode(self):
        orig_pins = dict(self.pins)
        for update in (
            {"provider": "fixture"},
            {"model": "fixture-v1"},
            {"mode": "invalid"},
            {"mode": None},
            {"mode": ""},
        ):
            with self.subTest(update=update):
                self.pins = {**orig_pins, **update}
                save(self.trusted, self.pins)
                self.assertEqual(self.run_gate()["reason"], "binding")
        # Missing config_sha256 in live mode holds.
        self.pins = {k: v for k, v in orig_pins.items() if k != "config_sha256"}
        save(self.trusted, self.pins)
        self.assertEqual(self.run_gate()["reason"], "binding")

    def test_live_rejects_wrong_config_sha256_and_fixture_sha256(self):
        orig_pins = dict(self.pins)
        orig_cfg = (self.evidence / "config.yml").read_bytes()
        # Wrong config_sha256 in pins.
        self.pins["config_sha256"] = "0" * 64
        save(self.trusted, self.pins)
        self.assertEqual(self.run_gate()["reason"], "typed-admission")
        self.pins = dict(orig_pins)
        save(self.trusted, self.pins)
        # Tampered config.yml bytes on disk.
        (self.evidence / "config.yml").write_bytes(b"schema: 1\ntampered: true\n")
        self.assertEqual(self.run_gate()["reason"], "artifact-digest")
        # Missing config.yml.
        (self.evidence / "config.yml").unlink()
        self.assertEqual(self.run_gate()["reason"], "missing-artifact")
        (self.evidence / "config.yml").write_bytes(orig_cfg)
        # Non-null fixture_sha256 smuggled into live admission.
        orig_req = self.load("request")
        self.repin_file(
            "request.json",
            {**orig_req, "fixture_sha256": "a" * 64},
            "evidence_request_sha256",
        )
        self.assertEqual(self.run_gate()["reason"], "typed-admission")

    def test_live_rejects_route_mode_publication_and_provider_mismatches(self):
        orig_req_env = self.load("request-envelope")
        orig_res_env = self.load("result-envelope")
        for route_update in (
            {"mode": "fixture"},
            {"provider": "ollama"},
            {"provider": "fixture"},
            {"model": "other-model"},
        ):
            with self.subTest(route_update=route_update):
                self.repin_request_env(
                    {
                        **orig_req_env,
                        "qualified_route": {
                            **orig_req_env["qualified_route"],
                            **route_update,
                        },
                    }
                )
                self.assertEqual(self.run_gate()["reason"], "request-envelope")
        self.repin_request_env(orig_req_env)

        # Result envelope publication_status / effect_certainty / stale hashes.
        paths = orig_req_env["inventory"]["paths"]
        hunks = len(orig_req_env["inventory"]["hunks"])
        res_bytes = (self.evidence / "result.json").read_bytes()
        out_bytes = (self.evidence / "outcome.json").read_bytes()
        decisions = self.load("typed")["verification"]["decisions"]

        def build(**kw):
            params = dict(
                request_envelope=orig_req_env,
                result_bytes=res_bytes,
                outcome_bytes=out_bytes,
                exit_code=0,
                covered_paths=paths,
                covered_hunks=hunks,
                findings=[],
                verification_decisions=decisions,
            )
            params.update(kw)
            return build_review_result_envelope(**params)

        for label, bad_res in (
            (
                "published",
                build(publication_status="published", effect_certainty="confirmed"),
            ),
            (
                "unknown_pub",
                build(publication_status="unknown", effect_certainty="none"),
            ),
            (
                "unknown_effect",
                build(publication_status="not_requested", effect_certainty="unknown"),
            ),
            ("stale_inventory_sha", {**orig_res_env, "inventory_sha256": "0" * 64}),
            (
                "stale_decisions_sha",
                {
                    **orig_res_env,
                    "verification": {
                        **orig_res_env["verification"],
                        "decisions_sha256": "0" * 64,
                    },
                },
            ),
        ):
            with self.subTest(label=label):
                self.repin_result_env(bad_res)
                self.assertEqual(self.run_gate()["reason"], "result-envelope")
        self.repin_result_env(orig_res_env)

        # input.diff mismatch against candidate.patch.
        orig_diff = (self.evidence / "input.diff").read_bytes()
        (self.evidence / "input.diff").write_bytes(orig_diff + b"\n")
        self.assertEqual(self.run_gate()["reason"], "typed-diff")
        (self.evidence / "input.diff").write_bytes(orig_diff)

        # Missing diff_inventory_v1 capability.
        orig_caps = self.load("capabilities")
        self.repin_file(
            "capabilities.json",
            {"version": "0.9.5", "capabilities": []},
            "capabilities_sha256",
        )
        self.assertEqual(self.run_gate()["reason"], "cli-capability")
        self.repin_file("capabilities.json", orig_caps, "capabilities_sha256")

        # Result provider mismatch (fixture or raw backend alias instead of adapter name).
        orig_result = self.load("result")
        orig_typed = self.load("typed")
        orig_outcome = self.load("outcome")
        for bad_provider in ("fixture", "local-ollama"):
            with self.subTest(bad_provider=bad_provider):
                bad_res_doc = {**orig_result, "provider": bad_provider}
                bad_res_bytes = json.dumps(bad_res_doc).encode("utf-8")
                (self.evidence / "result.json").write_bytes(bad_res_bytes)
                bad_typed_doc = {
                    **orig_typed,
                    "result_sha256": sha(bad_res_bytes),
                    "verification": {
                        **orig_typed["verification"],
                        "result": {
                            **orig_typed["verification"]["result"],
                            "provider": bad_provider,
                        },
                    },
                }
                bad_typed_bytes = json.dumps(bad_typed_doc).encode("utf-8")
                (self.evidence / "typed.json").write_bytes(bad_typed_bytes)
                self.pins["capture"] = {
                    **self.pins["capture"],
                    "result": sha(bad_res_bytes),
                    "typed": sha(bad_typed_bytes),
                }
                save(self.trusted, self.pins)
                self.repin_result_env(
                    build_review_result_envelope(
                        request_envelope=orig_req_env,
                        result_bytes=bad_res_bytes,
                        outcome_bytes=out_bytes,
                        exit_code=0,
                        covered_paths=paths,
                        covered_hunks=hunks,
                        findings=[],
                        verification_decisions=decisions,
                    )
                )
                self.assertEqual(self.run_gate()["reason"], "typed-result")

        # Zero response_bytes in outcome holds in live mode.
        (self.evidence / "result.json").write_bytes(res_bytes)
        (self.evidence / "typed.json").write_bytes(json.dumps(orig_typed).encode())
        bad_out_doc = {**orig_outcome, "response_bytes": 0}
        bad_out_bytes = json.dumps(bad_out_doc).encode("utf-8")
        (self.evidence / "outcome.json").write_bytes(bad_out_bytes)
        bad_typed_doc = {**orig_typed, "outcome_sha256": sha(bad_out_bytes)}
        bad_typed_bytes = json.dumps(bad_typed_doc).encode("utf-8")
        (self.evidence / "typed.json").write_bytes(bad_typed_bytes)
        self.pins["capture"] = {
            "exit_code": 0,
            "result": sha(res_bytes),
            "outcome": sha(bad_out_bytes),
            "typed": sha(bad_typed_bytes),
        }
        save(self.trusted, self.pins)
        self.repin_result_env(
            build_review_result_envelope(
                request_envelope=orig_req_env,
                result_bytes=res_bytes,
                outcome_bytes=bad_out_bytes,
                exit_code=0,
                covered_paths=paths,
                covered_hunks=hunks,
                findings=[],
                verification_decisions=decisions,
            )
        )
        self.assertEqual(self.run_gate()["reason"], "typed-outcome")

    def test_live_rejects_tampered_snapshot_outside_hunk_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            trepo, tevid = troot / "checkout", troot / "evidence"
            trepo.mkdir()
            tevid.mkdir()
            git(trepo, "init", "-q", "--object-format=sha1")
            before = 'header = "one"\n' + "middle\n" * 10 + "old\n"
            after = before.replace("one", "two").replace("old", "new")
            tbase = snapshot(trepo, {"example.py": before})
            thead = snapshot(trepo, {"example.py": after}, tbase)
            ttree = git(trepo, "rev-parse", thead + "^{tree}").decode().strip()
            traw = git(
                trepo,
                "diff",
                "--binary",
                "--no-textconv",
                "--no-ext-diff",
                tbase,
                thead,
                "--",
            )
            (tevid / "candidate.patch").write_bytes(traw)
            (tevid / "hosted.patch").write_bytes(traw)
            tcand_sha = save(
                tevid / "candidate.json",
                {
                    "schema": "sensei.candidate/1.0",
                    "repository": "/fixture/example-demo",
                    "base_commit": tbase,
                    "commit": thead,
                    "tree": ttree,
                    "dirty": False,
                    "untracked_sha256": sha(b"[]"),
                    "diff_sha256": sha(traw),
                    "fixture_sha256": sha(b"fixture"),
                    "environment_sha256": sha(b"env"),
                },
            )
            # Flip line 6 ("middle\n"), strictly outside both unified=3 hunks.
            lines = after.splitlines(keepends=True)
            lines[5] = "TAMPERED\n"
            snap = {"example.py": "".join(lines)}
            admission, capture, tres_bytes, tout_bytes, ttyped_bytes, config = (
                _build_split_typed_cli_live(
                    tevid, traw, tbase, thead, snapshot_dict=snap
                )
            )
            tpolicy = POLICY.digest()
            tbudget = {"max_calls": 1, "max_retries": 0, "timeout_seconds": 60}
            treq_env = build_review_request_envelope(
                request_id="req-live-tampered-snap",
                diff=traw.decode("utf-8"),
                base_sha=tbase,
                merge_base_sha=tbase,
                head_sha=thead,
                generation_profile="git-diff-binary-v1",
                requested_categories=["correctness"],
                qualified_route={
                    "provider": "local-ollama",
                    "model": "qwen3.5:4b",
                    "stage": STAGE_NAME,
                    "mode": "live",
                },
                policy_sha256=tpolicy,
                budget=tbudget,
                task_context_sha256=None,
            )
            tres_env = build_review_result_envelope(
                request_envelope=treq_env,
                result_bytes=tres_bytes,
                outcome_bytes=tout_bytes,
                exit_code=0,
                covered_paths=list(treq_env["inventory"]["paths"]),
                covered_hunks=len(treq_env["inventory"]["hunks"]),
                findings=[],
                verification_decisions=json.loads(ttyped_bytes)["verification"][
                    "decisions"
                ],
            )
            tsubject = {
                "repository": "example/demo",
                "repository_id": 101,
                "pull_request_number": 7,
                "base_sha": tbase,
                "merge_base_sha": tbase,
                "head_sha": thead,
                "tree_sha": ttree,
                "candidate_sha256": tcand_sha,
            }
            save(
                troot / "trusted.json",
                {
                    "schema": "review-correspondence/2",
                    "subject": tsubject,
                    "app_id": 12,
                    "bot_user_id": 15,
                    "review_id": 32,
                    "check_id": 33,
                    "run_id": 34,
                    "candidate_repository": "/fixture/example-demo",
                    "cli_policy_sha256": tpolicy,
                    "hosted_policy_sha256": "2" * 64,
                    "provider": "local-ollama",
                    "model": "qwen3.5:4b",
                    "stage": STAGE_NAME,
                    "mode": "live",
                    "config_sha256": sha(config),
                    "generation_profile": "git-diff-binary-v1",
                    "requested_categories": ["correctness"],
                    "budget": tbudget,
                    "task_context_sha256": None,
                    "invocation_id": admission["invocation_id"],
                    "request_envelope_sha256": save(
                        tevid / "request-envelope.json", treq_env
                    ),
                    "result_envelope_sha256": save(
                        tevid / "result-envelope.json", tres_env
                    ),
                    "evidence_request_sha256": sha(
                        (tevid / "request.json").read_bytes()
                    ),
                    "capabilities_sha256": save(
                        tevid / "capabilities.json",
                        {"version": "0.9.5", "capabilities": [INVENTORY_CAPABILITY]},
                    ),
                    "capture": capture,
                    "hosted_sha256": save(
                        tevid / "hosted.json", hosted_capture(traw, tsubject)
                    ),
                },
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = main(
                    [
                        "--repo",
                        str(trepo),
                        "--trusted",
                        str(troot / "trusted.json"),
                        "--evidence",
                        str(tevid),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertEqual(
                json.loads(stdout.getvalue()),
                {"status": "held", "reason": "typed-snapshot"},
            )

    def test_live_rejects_changed_base_same_head_and_outdated_approval(self):
        original = self.load("hosted")
        for field, key, invalid in (
            ("subject", "base_sha", "e" * 40),
            ("subject", "merge_base_sha", "e" * 40),
            ("subject", "tree_sha", "e" * 40),
            ("review", "commit_id", self.subject["base_sha"]),
            ("review", "id", 31),
            ("review", "state", "CHANGES_REQUESTED"),
            ("review", "app_id", 19),
            ("review", "bot_user_id", 16),
            ("check", "id", 12),
            ("check", "name", "Lint"),
            ("check", "head_sha", self.subject["base_sha"]),
            ("check", "conclusion", "failure"),
            ("run", "id", 7),
            ("run", "head_sha", self.subject["base_sha"]),
        ):
            with self.subTest(field=field, key=key):
                self.repin_file(
                    "hosted.json",
                    {**original, field: {**original[field], key: invalid}},
                    "hosted_sha256",
                )
                self.run_gate()
        for key, invalid in (
            ("coverage_complete", False),
            ("unresolved_findings", 1),
            ("reviewed_hunk_ids", original["reviewed_hunk_ids"][:-1]),
        ):
            with self.subTest(key=key):
                self.repin_file(
                    "hosted.json", {**original, key: invalid}, "hosted_sha256"
                )
                self.run_gate()

    def test_live_immutable_replay_ignores_working_tree_and_holds_missing_repo(self):
        report = self.run_gate(0)
        (self.repo / "example.py").write_text("unrelated local edits", encoding="utf-8")
        self.assertEqual(report, self.run_gate(0))
        self.args[1] = str(self.root / "missing-repository")
        self.assertEqual(self.run_gate()["reason"], "git-repository")
