"""Offline product PR fixture. The native inventory is real. Both verdicts are synthetic."""

import contextlib
import hashlib
import io
import json
import os
import shutil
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

from review_sensei.cli import main as cli
from review_sensei.diff import analyze_diff, analyze_materialized_file_diff
from review_sensei.primary_diff_planner import compute_hunk_id
from tests.qualification.qualify_review_correspondence import main

VECTOR = Path(__file__).parents[1] / "fixtures" / "review-correspondence" / "v1"
SCRIPT = Path(__file__).with_name("qualify_review_correspondence.py")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, obj):
    raw = json.dumps(obj, ensure_ascii=False).encode() + b"\n"
    path.write_bytes(raw)
    return sha(raw)


def git(repo, *args, raw=None):
    return subprocess.check_output(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "core.autocrlf=false",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        input=raw,
        env={
            **{
                k: os.environ[k]
                for k in ("PATH", "SYSTEMROOT", "TMPDIR")
                if k in os.environ
            },
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_DATE": "2001-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2001-01-01T00:00:00Z",
        },
    )


def hosted_capture(raw, subject):
    inventory, reviewed = [], []
    for record in analyze_diff(raw.decode()).file_records:
        path = record.canonical_path
        status = (
            "added"
            if not record.old_path
            else "removed"
            if not record.new_path
            else "modified"
        )
        ids = [compute_hunk_id(path, h) for h in record.hunks]
        inventory.append(
            dict(
                path=path,
                status=status,
                disposition="text",
                reason="compare_reconciled",
                hunk_ids=ids,
            )
        )
        # Review units are indexed per-file, not by ordinal in the Compare response.
        local = analyze_materialized_file_diff(record.text)
        reviewed.extend(compute_hunk_id(path, h) for h in local.hunk_records)
    head = subject["head_sha"]
    return dict(
        subject=subject,
        generation_profile="v6-materialized-v1",
        policy_sha256="2" * 64,
        combined_diff_sha256=sha(raw),
        inventory=inventory,
        inventory_sha256=canonical_sha256(inventory),
        reviewed_hunk_ids=reviewed,
        coverage_complete=True,
        unresolved_findings=0,
        review=dict(
            id=32,
            app_id=12,
            bot_user_id=15,
            commit_id=head,
            state="APPROVED",
            html_url="https://github.com/example/demo/pull/7#pullrequestreview-32",
        ),
        check=dict(
            id=33,
            app_id=12,
            name="ReviewSensei",
            head_sha=head,
            conclusion="success",
            url="https://api.github.com/repos/example/demo/check-runs/33",
        ),
        run=dict(
            id=34,
            head_sha=head,
            html_url="https://github.com/example/demo/actions/runs/34",
        ),
    )


def snapshot(repo, files, parent=None):
    """Write deterministic Git objects without relying on a filesystem's Unicode form."""
    rows = []
    for name, content in sorted(files.items()):
        oid = git(repo, "hash-object", "-w", "--stdin", raw=content.encode()).strip()
        rows.append(b"100644 blob " + oid + b"\t" + name.encode() + b"\0")
    tree = git(repo, "mktree", "-z", raw=b"".join(rows)).decode().strip()
    parents = ["-p", parent] if parent else []
    return git(repo, "commit-tree", tree, *parents, "-m", "fixture").decode().strip()


def native_plan(path):
    out = io.StringIO()
    with (
        contextlib.redirect_stdout(out),
        patch("review_sensei.cli.default_registry", side_effect=AssertionError),
    ):
        rc = cli(["plan", "--diff", str(path), "--json", "--diff-inventory-only"])
    if rc != 0:
        raise AssertionError("native inventory operation failed")
    return out.getvalue().encode()


def fixture(root):
    repo, evidence = root / "checkout", root / "evidence"
    repo.mkdir()
    shutil.copytree(VECTOR, evidence)
    git(repo, "init", "-q", "--object-format=sha1")
    before = 'message = "two words"\n' + "middle\n" * 5 + "old\n"
    after = before.replace("two words", "a b").replace("old", "new")
    base = snapshot(repo, {"example.py": before, "retired.txt": "removed\n"})
    head = snapshot(
        repo, {"example.py": after, "café.txt": "Value\u2028separator\n"}, base
    )
    raw = git(
        repo, "diff", "--binary", "--no-textconv", "--no-ext-diff", base, head, "--"
    )
    if raw != (evidence / "candidate.patch").read_bytes():
        raise AssertionError("Git diff does not reproduce the producer fixture")
    (evidence / "hosted.patch").write_bytes(raw)
    request = json.loads((evidence / "request.json").read_bytes())
    subject = dict(
        repository="example/demo",
        repository_id=101,
        pull_request_number=7,
        base_sha=base,
        merge_base_sha=base,
        head_sha=head,
        tree_sha=git(repo, "rev-parse", head + "^{tree}").decode().strip(),
        candidate_sha256=sha((evidence / "candidate.json").read_bytes()),
    )
    pins = dict(
        schema="review-correspondence/1",
        subject=subject,
        app_id=12,
        bot_user_id=15,
        review_id=32,
        check_id=33,
        run_id=34,
        candidate_repository="/fixture/example-demo",
        cli_policy_sha256=request["policy_sha256"],
        hosted_policy_sha256="2" * 64,
        provider="fixture",
        evidence_policy="confirmed",
        profile="fixture",
        categories=["correctness"],
        context_sha256=sha(b"[]"),
        budget={
            "max_provider_calls": 1,
            "max_input_bytes": 65536,
            "deadline_seconds": 60,
        },
        model="fixture-v1",
        wheel_sha256=request["wheel_sha256"],
        request_sha256=sha((evidence / "request.json").read_bytes()),
        receipt_sha256="a8fcf300b4bb25fac0de9d72caf95778f2bf40b8a8280aa5f11c0fe4473841da",
        hosted_sha256=save(evidence / "hosted.json", hosted_capture(raw, subject)),
    )
    save(root / "trusted.json", pins)
    return [
        "--repo",
        str(repo),
        "--trusted",
        str(root / "trusted.json"),
        "--evidence",
        str(evidence),
    ]


class CorrespondenceTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket.connect", side_effect=AssertionError))
        self.enterContext(patch("socket.getaddrinfo", side_effect=AssertionError))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.args = fixture(self.root)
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
        return json.loads((self.evidence / (name + ".json")).read_bytes())

    def repin(self, name, value):
        """Exercise semantic checks beyond raw digest rejection."""
        stamp = save(self.evidence / (name + ".json"), value)
        if name in ("result", "outcome"):
            return self.repin(
                "receipt", {**self.load("receipt"), name + "_sha256": stamp}
            )
        if name == "inventory":
            return self.repin(
                "request", {**self.load("request"), "inventory_sha256": stamp}
            )
        if name == "request":
            self.repin("receipt", {**self.load("receipt"), "request_sha256": stamp})
        self.pins[name + "_sha256"] = stamp
        save(self.trusted, self.pins)

    def replace_hosted(self, raw):
        (self.evidence / "hosted.patch").write_bytes(raw)
        self.repin("hosted", hosted_capture(raw, self.subject))

    def test_exact_git_change_through_entry_point(self):
        self.assertEqual(
            native_plan(self.evidence / "candidate.patch"),
            (self.evidence / "inventory.json").read_bytes(),
        )
        command = [sys.executable, "-I", str(SCRIPT), *self.args]
        process = subprocess.run(command, cwd=self.root, capture_output=True)
        self.assertEqual(process.returncode, 0, process.stderr + process.stdout)
        proof = json.loads(process.stdout)
        self.assertEqual(proof, self.run_gate(0))
        self.assertEqual(proof["mapping"], "identical")
        self.assertEqual(proof["hosted"]["review"]["state"], "APPROVED")
        self.assertEqual(
            proof["cli"]["coverage"]["enumerated_paths"],
            ["café.txt", "example.py", "retired.txt"],
        )
        self.assertEqual(proof["cli"]["provider_calls"], 0)
        self.assertNotIn(b"two words", process.stdout)
        self.assertNotIn(b"/fixture/", process.stdout)

    def test_same_blobs_different_hunk_grouping(self):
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
        self.assertEqual(proof["mapping"], "same-blob-edits")
        self.assertEqual(proof["cli"]["inventory"]["diff_sha256"], sha(self.raw))
        self.assertEqual(proof["hosted"]["combined_diff_sha256"], sha(split))
        self.assertNotEqual(sha(self.raw), sha(split))
        self.assertEqual(len(proof["cli"]["coverage"]["hunks"]), 3)
        self.assertEqual(len(proof["hosted"]["reviewed_hunk_ids"]), 4)

    def test_hosted_v6_blob_reconstruction_without_mode_headers(self):
        # Replace only GitHub reads. Both patch framing and inventory must
        # come from the installed V6 materializer, not the test.
        def execute(operation, *, method, path, **kwargs):
            self.assertEqual(method, "GET")
            oid = path.split("?")[0].split("/")[-1]
            self.assertRegex(oid, r"^[a-f0-9]{40}$")
            if operation == "git_blob":
                source = git(self.repo, "cat-file", "blob", oid)
                body = read_git_blob(io.BytesIO(source), str(len(source)), oid)
            else:
                self.assertEqual(operation, "git_tree")
                entries = []
                for line in (
                    git(self.repo, "ls-tree", "-rz", oid).decode().split("\0")[:-1]
                ):
                    meta, name = line.split("\t")
                    mode, kind, sha = meta.split()
                    entries.append(dict(path=name, mode=mode, type=kind, sha=sha))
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
        self.assertEqual(len(sections), 3)
        for section, item in zip(sections, inventory, strict=True):
            self.assertEqual(item["reason"], "blob_unified_diff")
            self.assertTrue(section.startswith("diff --git "))
            self.assertNotIn("\nindex ", section)
        raw = "".join(sections).encode()
        capture = hosted_capture(raw, self.subject)
        capture["inventory"] = inventory
        capture["inventory_sha256"] = canonical_sha256(inventory)
        (self.evidence / "hosted.patch").write_bytes(raw)
        self.repin("hosted", capture)
        proof = self.run_gate(0)
        self.assertEqual(proof["mapping"], "same-blob-edits")
        self.assertEqual(proof["hosted"]["inventory"], inventory)
        # A bare unified body is not what the installed producer reviewed.
        (self.evidence / "hosted.patch").write_bytes(raw.partition(b"\n")[2])
        self.run_gate()

    def test_path_order_is_checked_within_each_independent_capture(self):
        rows = analyze_diff(self.raw.decode()).file_records
        reordered = "".join(r.text for r in reversed(rows)).encode()
        self.replace_hosted(reordered)
        proof = self.run_gate(0)
        self.assertEqual(
            [r["path"] for r in proof["hosted"]["inventory"]],
            list(reversed(proof["cli"]["inventory"]["paths"])),
        )
        capture = self.load("hosted")
        capture["inventory"].reverse()
        capture["inventory_sha256"] = canonical_sha256(capture["inventory"])
        self.repin("hosted", capture)
        self.assertEqual(self.run_gate()["reason"], "hosted-inventory")

    def test_rehashed_request_cannot_change_admitted_categories(self):
        self.repin("request", {**self.load("request"), "categories": ["architecture"]})
        self.assertEqual(self.run_gate()["reason"], "cli-request")

    def test_native_inventory_for_git_spaces_unicode_and_literal_separator(self):
        base = self.subject["base_sha"]
        head = snapshot(self.repo, {"café notes.txt": "a\u2028b\n"}, base)
        path = self.root / "input.patch"
        raw = git(self.repo, "diff", "--binary", base, head, "--")
        path.write_bytes(raw)
        inventory = json.loads(native_plan(path))
        self.assertEqual(
            inventory["paths"], ["café notes.txt", "example.py", "retired.txt"]
        )
        self.assertEqual(inventory["diff_sha256"], sha(raw))
        self.assertIn("a\u2028b".encode(), raw)
        self.assertEqual(path.read_bytes(), raw)

    def test_fresh_hosted_identity_and_approval_are_not_implied_by_green_ci(self):
        original = self.load("hosted")
        for field, key, invalid in (
            ("subject", "repository", "other/demo"),
            ("subject", "repository_id", 102),
            ("subject", "pull_request_number", 8),
            ("subject", "base_sha", "e" * 40),
            ("subject", "merge_base_sha", "e" * 40),
            ("subject", "tree_sha", "e" * 40),
            ("subject", "head_sha", "e" * 40),
            ("subject", "candidate_sha256", "e" * 64),
            ("review", "commit_id", self.subject["base_sha"]),
            ("review", "id", 31),
            ("review", "state", "CHANGES_REQUESTED"),
            ("review", "app_id", 19),
            ("review", "bot_user_id", 16),
            (
                "review",
                "html_url",
                "https://github.com/example/demo/pull/8#pullrequestreview-32",
            ),
            ("check", "id", 12),
            ("check", "name", "Lint"),
            ("check", "app_id", 13),
            ("check", "head_sha", self.subject["base_sha"]),
            ("check", "conclusion", "failure"),
            ("run", "id", 7),
            ("run", "head_sha", self.subject["base_sha"]),
        ):
            with self.subTest(field=field, key=key):
                self.repin(
                    "hosted", {**original, field: {**original[field], key: invalid}}
                )
                self.run_gate()
        for key, invalid in (
            ("review", None),
            ("coverage_complete", False),
            ("unresolved_findings", 1),
            ("unresolved_findings", False),
            ("generation_profile", "unknown"),
            ("policy_sha256", "3" * 64),
            ("inventory_sha256", "0" * 64),
            ("combined_diff_sha256", "0" * 64),
            ("inventory", original["inventory"][::-1]),
            ("reviewed_hunk_ids", original["reviewed_hunk_ids"][:-1]),
            ("reviewed_hunk_ids", original["reviewed_hunk_ids"] + ["unrelated"]),
        ):
            with self.subTest(key=key):
                self.repin("hosted", {**original, key: invalid})
                self.run_gate()

    def test_fully_reviewed_flag_cannot_hide_missing_hunks_or_unverified_results(self):
        original = self.load("result")
        coverage = original["coverage"]
        verdict = original["review_verdict"]
        for update in (
            {"review_status": "partial"},
            {"coverage": {**coverage, "hunks": []}},
            {"coverage": {**coverage, "hunks": coverage["hunks"][:-1]}},
            {
                "coverage": {
                    **coverage,
                    "hunks": coverage["hunks"] + [{**coverage["hunks"][0], "index": 4}],
                }
            },
            {"coverage": {**coverage, "hunks": coverage["hunks"][::-1]}},
            {"coverage": {**coverage, "files": coverage["files"][:-1]}},
            {"coverage": {**coverage, "fully_reviewed": False}},
            {"provider": "another"},
            {"evidence_policy": "legacy"},
            {"review_verdict": {**verdict, "unselected_human_decision": True}},
            {"review_verdict": {**verdict, "unselected_blocking_defect": True}},
            {"review_verdict": {**verdict, "policy_digest": "7" * 64}},
        ):
            with self.subTest(update=update):
                self.repin("result", {**original, **update})
                self.run_gate()
        del original["review_verdict"]
        self.repin("result", original)
        self.run_gate()

    def test_held_or_interrupted_native_receipts_cannot_pass(self):
        for name, cases in (
            (
                "outcome",
                {
                    "status": "partial",
                    "head_sha": "1" * 40,
                    "base_sha": "2" * 40,
                    "stage_summary": {},
                    "provider_calls": 3,
                    "prompt_bytes": 65537,
                    "elapsed_ms": 61000,
                },
            ),
            (
                "request",
                {
                    "policy_sha256": "a" * 64,
                    "wheel_sha256": "7" * 64,
                    "profile": "unknown",
                    "candidate_sha256": "5" * 64,
                    "categories": [],
                    "diff_sha256": "1" * 64,
                },
            ),
            (
                "inventory",
                {"hunks": [], "paths": ["not-a-file"], "schema_version": "1.1"},
            ),
            (
                "receipt",
                {
                    "effect": "unknown",
                    "recovery": "resumable",
                    "obligations": ["missing"],
                    "exit_code": False,
                    "publication": {},
                },
            ),
        ):
            original = self.load(name)
            for key, invalid in cases.items():
                with self.subTest(name=name, key=key):
                    self.repin(name, {**original, key: invalid})
                    self.run_gate()
            self.repin(name, original)
        self.run_gate(0)

    def test_tampered_hunks_are_held_even_with_matching_coverage_and_new_hashes(self):
        split = git(
            self.repo,
            "diff",
            "--unified=0",
            self.subject["merge_base_sha"],
            self.subject["head_sha"],
            "--",
        )
        records = analyze_diff(split.decode()).file_records
        missing = split.replace(records[1].hunks[-1].text.encode(), b"")
        marker = records[1].hunks[0].text.encode()
        extra = split.replace(marker, marker + b"@@ -3 +3 @@\n-middle\n+middle\n")
        for name, raw in (
            ("whitespace", split.replace(b'"a b"', b'"ab"')),
            ("missing hunk", missing),
            ("extra no-op hunk", extra),
            ("missing path", split.replace(records[2].text.encode(), b"")),
            ("wrong mode", split.replace(b"100644", b"100755")),
            ("duplicate", split + records[1].text.encode()),
        ):
            with self.subTest(name=name):
                self.assertNotEqual(raw, split)
                self.replace_hosted(raw)
                self.run_gate()

    def test_unsupported_changes_and_malformed_evidence_hold_without_patch_output(self):
        for problem in (
            b"diff --git a/x b/y\nsimilarity index 100%\nrename from x\nrename to y\n",
            b"diff --git a/x b/y\nsimilarity index 100%\ncopy from x\ncopy to y\n",
            b"diff --git a/x b/x\nold mode 100644\nnew mode 100755\n",
            b"diff --git a/x b/x\nBinary files a/x and b/x differ\n",
            b"\xff",
            b"-unexpected\n",
        ):
            with self.subTest(problem=problem):
                (self.evidence / "hosted.patch").write_bytes(self.raw + problem)
                self.run_gate()
        (self.evidence / "hosted.patch").write_bytes(self.raw)
        for bad in (
            b"{}",
            b'{"wrong":1,"wrong":2}',
            b'{"wrong":Infinity}',
            b"x" * (1 + 2**20),
        ):
            (self.evidence / "result.json").write_bytes(bad)
            self.repin("receipt", {**self.load("receipt"), "result_sha256": sha(bad)})
            self.run_gate()
        (self.evidence / "inventory.json").unlink()
        self.run_gate()

    def test_immutable_replay_requires_the_original_capture_and_git_objects(self):
        report = self.run_gate(0)
        (self.repo / "example.py").write_text("unrelated local edits", encoding="utf-8")
        self.assertEqual(report, self.run_gate(0))
        self.assertEqual(
            (self.repo / "example.py").read_text(), "unrelated local edits"
        )
        self.args[1] = str(self.root / "missing-repository")
        self.assertEqual(self.run_gate()["reason"], "git-repository")
        self.args[1] = str(self.repo)
        (self.evidence / "result.json").write_bytes(
            (self.evidence / "result.json").read_bytes() + b" "
        )
        self.run_gate()

    def test_legacy_evidence_requires_an_explicit_pin_and_native_verdict(self):
        # High-signal CLI can bind a verdict without performing any finding
        # verification if there were no findings. Do not call this "confirmed".
        result = {**self.load("result"), "evidence_policy": "legacy"}
        self.repin("result", result)
        self.run_gate()
        self.pins["evidence_policy"] = "legacy"
        save(self.trusted, self.pins)
        facts = self.run_gate(0)["cli"]
        self.assertEqual(facts["evidence_policy"], "legacy")
        self.assertEqual(facts["finding_verification"], "not-applicable-empty")
        result.pop("review_verdict")
        self.repin("result", result)
        self.run_gate()

    def test_missing_record_in_both_complete_views_is_caught_by_git(self):
        # Both captures claim full coverage of their own retained bytes.
        # Only the immutable tree comparison exposes the omitted deletion.
        shortened = self.raw[: self.raw.index(b"diff --git a/retired.txt")]
        (self.evidence / "candidate.patch").write_bytes(shortened)
        candidate = {**self.load("candidate"), "diff_sha256": sha(shortened)}
        self.subject["candidate_sha256"] = save(
            self.evidence / "candidate.json", candidate
        )
        inventory = native_plan(self.evidence / "candidate.patch")
        (self.evidence / "inventory.json").write_bytes(inventory)
        request = {
            **self.load("request"),
            "candidate_sha256": self.subject["candidate_sha256"],
            "diff_sha256": sha(shortened),
            "inventory_sha256": sha(inventory),
        }
        self.repin("request", request)
        result = self.load("result")
        for key in ("enumerated_paths", "files", "hunks"):
            result["coverage"][key].pop()
        self.repin("result", result)
        self.replace_hosted(shortened)
        self.assertEqual(self.run_gate()["reason"], "changed-path")
