"""Pinned local/GitHub source readers and shared review-level progress limits."""

from __future__ import annotations

import base64
import hashlib
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from review_sensei_github.v6_credential_matrix import WORKFLOW_READ_ONLY_SCOPES
from review_sensei_github.v6_decision_evidence_fetch import (
    make_v6_decision_evidence_fetcher,
)

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_evidence_sources import (
    LocalGitSource,
    PinnedSourceDecisionEvidenceFetcher,
    local_decision_evidence_fetcher,
)
from review_sensei.decision_provider import digest
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment
from review_sensei.review_decision_evidence import (
    CoveredEvidenceIndex,
    DecisionEvidenceSession,
    EvidenceFetchBudget,
    PinnedEvidenceExcerpt,
    original_head_excerpts,
)

HEAD = "a" * 40
BASE = "b" * 40
C = ReviewComment("src/engine.py", 2, "Check dispatch", blocking=True)
CFG = DecisionConfiguration(
    enabled=True, provider="ollama", model="clef", verdict_mode="enforce"
)
BUDGET = EvidenceFetchBudget(2, 4, 24576)


def hunk(text):
    return {"kind": "reviewed_diff_hunk", "text": text, "sha256": digest(text)}


def excerpt(
    text, start=1, path="src/engine.py", symbol="route", kind="enclosing_scope"
):
    return PinnedEvidenceExcerpt(
        path,
        HEAD,
        start,
        start + len(text.splitlines()) - 1,
        symbol,
        kind,
        text,
        hashlib.sha256(text.encode()).hexdigest(),
    )


def fetch(source, index=None, remaining=BUDGET):
    return source.fetch(
        head_sha=HEAD,
        candidate_comment=C,
        covered_evidence_index=index or CoveredEvidenceIndex(HEAD),
        fetch_round=1,
        remaining_finding_budget=remaining,
        remaining_review_budget=remaining,
    )


class EvidenceCoverageTests(unittest.TestCase):
    def test_authenticated_rhs_exact_cr_and_absent_final_lf(self):
        text = "@@ -5,2 +5,2 @@ position\n unchanged\r\n-old\n+new\r\n\\ No newline at end of file\n"
        rhs = original_head_excerpts(C.path, HEAD, [hunk(text)])
        self.assertEqual(
            [(x.start_line, x.end_line, x.text) for x in rhs],
            [(5, 6, "unchanged\r\nnew\r")],
        )
        self.assertEqual(
            rhs[0].sha256, hashlib.sha256(b"unchanged\r\nnew\r").hexdigest()
        )
        self.assertNotIn("text", rhs[0].provenance())
        for invalid in [
            {**hunk(text), "sha256": "0" * 64},
            hunk(text.replace("+5,2", "+5,3")),
            hunk("@@ -1 +0,0 @@\n-old\n"),
        ]:
            self.assertEqual(original_head_excerpts(C.path, HEAD, [invalid]), ())

    def test_wrapping_surrounding_trivia_not_new_even_when_digest_and_label_change(
        self,
    ):
        original = hunk("@@ -4 +4 @@\n-old\n+    do_work()\n")
        covered = CoveredEvidenceIndex.from_hunks(C.path, HEAD, [original])
        self.assertFalse(
            covered.add(
                excerpt("# nearby\n    do_work()\n\n", start=3, symbol="different")
            )
        )
        self.assertTrue(
            covered.add(
                excerpt("# nearby\n    do_work()\n    assert validated\n", start=3)
            )
        )
        self.assertFalse(covered.add(excerpt("    assert validated\n", start=5)))
        self.assertTrue(
            covered.add(
                excerpt("assert validated\n", path="tests/unit.py", kind="test_file")
            )
        )
        self.assertFalse(
            covered.add(replace(excerpt("new_call()\n", start=23), head_sha=BASE))
        )

    def test_global_and_finding_allowance_and_cold_recovery(self):
        cfg = replace(
            CFG,
            max_total_evidence_fetch_calls=2,
            max_total_evidence_fetch_bytes=12,
            max_evidence_fetch_files=1,
        )

        class Source:
            def fetch(self, **kwargs):
                return (
                    excerpt("run()\n", path="other.py"),
                    excerpt("ok()\n", path="unused.py"),
                )

        session = DecisionEvidenceSession(cfg, Source(), HEAD)
        self.assertEqual(len(session.fetch_next("batch1/c0", C, [])), 1)
        self.assertEqual(len(session.fetch_next("batch1/c1", C, [])), 1)
        self.assertEqual(session.total_bytes_used, 12)
        self.assertEqual(session.fetch_next("batch2/c0", C, []), ())
        self.assertEqual(session.stop_reason("batch2/c0"), "budget_exhausted")
        fresh = DecisionEvidenceSession(cfg, Source(), HEAD)
        fresh.restore_spend(2, 12)
        self.assertEqual(fresh.fetch_next("batch2/c0", C, []), ())
        with self.assertRaises(ReviewInputError):
            fresh.restore_spend(1, 0)

    def test_no_progress_terminates_after_one_read(self):
        class Source:
            def fetch(self, **kwargs):
                return (excerpt("# pad\n    run()\n", start=3),)

        session = DecisionEvidenceSession(CFG, Source(), HEAD)
        ev = [hunk("@@ -4 +4 @@\n-    old()\n+    run()\n")]
        self.assertEqual(session.fetch_next("key", C, ev), ())
        self.assertEqual(session.fetch_next("key", C, ev), ())
        self.assertEqual(session.total_calls_used, 1)
        self.assertEqual(session.stop_reason("key"), "no_new_evidence")

    def test_real_source_relations_not_unrelated_files_or_invented_symbols(self):
        data = {
            "src/engine.py": "from worker import validate\ndef route(v):\n    return validate(v)\n",
            "src/worker.py": "def validate(v):\n    assert v > 0\n    return v\n",
            "tests/test_engine.py": "def test_trip():\n    assert route(3)\n",
            "extra.py": "def unrelated():\n    return validate(8)\n",
        }
        source = PinnedSourceDecisionEvidenceFetcher(
            head_sha=HEAD, read=data.get, paths=data, validate_head=lambda: True
        )
        session = DecisionEvidenceSession(
            replace(CFG, max_evidence_fetch_rounds=3), source, HEAD
        )
        comment = replace(C, line=3)
        got = [
            session.fetch_next(
                "k",
                comment,
                [hunk("@@ -3 +3 @@\n-    pass\n+    return validate(v)\n")],
            )[0]
            for _ in range(3)
        ]
        self.assertEqual(
            [(e.path, e.kind) for e in got],
            [
                ("src/engine.py", "enclosing_scope"),
                ("src/worker.py", "symbol_definition"),
                ("tests/test_engine.py", "test_file"),
            ],
        )
        self.assertEqual(session.fetch_next("k", comment, []), ())
        self.assertTrue(all("text" not in e.provenance() for e in got))

    def test_local_real_git_not_dirty_checkout_or_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)

            def git(*args):
                return subprocess.check_output(["git", "-C", str(p), *args])

            git("init", "-q")
            git("config", "user.name", "Test")
            git("config", "user.email", "t@example.invalid")
            (p / "src").mkdir()
            f = p / C.path
            f.write_text("def route(v):\n    return False\n")
            (p / "alias.py").symlink_to(f)
            (p / "aliasdir").symlink_to(p / "src")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD").decode().strip()
            f.write_text("def route(v):\n    return True\n")
            git("add", ".")
            git("commit", "-qm", "head")
            head = git("rev-parse", "HEAD").decode().strip()
            patch = git("diff", base, head).decode()
            f.write_text("LOCAL_DIRTY_NOT_AUTHORIZED\n")
            store = LocalGitSource(p, head)
            self.assertEqual(store.read(C.path), "def route(v):\n    return True\n")
            for forbidden in (
                "alias.py",
                "aliasdir/engine.py",
                "../src/engine.py",
                ".env",
                "/tmp/x.py",
            ):
                self.assertIsNone(store.read(forbidden))
            self.assertIsNotNone(
                local_decision_evidence_fetcher(
                    p, head, patch, base_sha=base, changed_paths=(C.path,)
                )
            )
            self.assertIsNone(
                local_decision_evidence_fetcher(
                    p, head, patch + "changed", base_sha=base, changed_paths=(C.path,)
                )
            )
            git("add", ".")
            git("commit", "-qm", "moved")
            self.assertFalse(store.live())
            self.assertIsNone(
                local_decision_evidence_fetcher(
                    p, head, patch, base_sha=base, changed_paths=(C.path,)
                )
            )


class _ReadOnlyGitHub:
    def __init__(self):
        self.data = b"def route(v):\n    return v > 0\n"
        self.blob = hashlib.sha1(
            b"blob " + str(len(self.data)).encode() + b"\0" + self.data,
            usedforsecurity=False,
        ).hexdigest()
        self.mode = "100644"
        self.corrupt = False
        self.heads = [HEAD, HEAD]
        self.paths = []

    def request(self, method, path, **kwargs):
        assert method == "GET"
        self.paths.append(path)
        if path.endswith("pulls/1"):
            return (
                200,
                {},
                {
                    "state": "open",
                    "head": {"sha": self.heads.pop(0) if self.heads else HEAD},
                },
            )
        if path.endswith("commits/" + HEAD):
            return 200, {}, {"sha": HEAD, "tree": {"sha": "1" * 40}}
        if path.endswith("trees/" + "1" * 40):
            return (
                200,
                {},
                {
                    "sha": "1" * 40,
                    "truncated": False,
                    "tree": [
                        {
                            "path": "src",
                            "sha": "2" * 40,
                            "type": "tree",
                            "mode": "040000",
                        }
                    ],
                },
            )
        if path.endswith("trees/" + "2" * 40):
            return (
                200,
                {},
                {
                    "sha": "2" * 40,
                    "truncated": False,
                    "tree": [
                        {
                            "path": "engine.py",
                            "sha": self.blob,
                            "type": "blob",
                            "mode": self.mode,
                            "size": len(self.data),
                        }
                    ],
                },
            )
        if path.endswith("blobs/" + self.blob):
            return (
                200,
                {},
                {
                    "sha": self.blob,
                    "size": len(self.data),
                    "encoding": "base64",
                    "content": base64.b64encode(
                        b"X" * len(self.data) if self.corrupt else self.data
                    ).decode(),
                },
            )
        return 404, {}, {}

    def fetcher(self):
        return make_v6_decision_evidence_fetcher(
            context=SimpleNamespace(
                head_sha=HEAD,
                owner="o",
                repo="r",
                pull_request=1,
                inventory=({"path": C.path},),
            ),
            workflow_token_transport=self,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
        )


class HostedImmutableEvidenceTests(unittest.TestCase):
    def test_reads_only_pinned_tree_blob_and_rechecks_live_head(self):
        github = _ReadOnlyGitHub()
        got = fetch(github.fetcher())
        self.assertEqual([x.text for x in got], [github.data.decode()])
        self.assertEqual(github.paths[0], github.paths[-1])
        self.assertTrue(any(p.endswith("blobs/" + github.blob) for p in github.paths))

    def test_advanced_head_drops_acquired_bytes(self):
        github = _ReadOnlyGitHub()
        github.heads = [HEAD, BASE]
        self.assertEqual(fetch(github.fetcher()), ())

    def test_corrupt_blob_and_link_are_ineligible(self):
        for variant in ("hash", "symlink"):
            with self.subTest(variant=variant):
                github = _ReadOnlyGitHub()
                if variant == "hash":
                    github.corrupt = True
                else:
                    github.mode = "120000"
                self.assertEqual(fetch(github.fetcher()), ())
                if variant == "symlink":
                    self.assertFalse(any("/blobs/" in p for p in github.paths))


class LocalEntryPointTests(unittest.TestCase):
    def test_local_cli_publishes_before_isolated_observation_or_failure(self):
        import io
        import json
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch

        from review_sensei.cli import main
        from review_sensei.providers.decision import DecisionRegistry
        from tests.core.test_review_decision_configuration import (
            LOCAL,
            FakeDecisionProvider,
            configuration_text,
        )

        with tempfile.TemporaryDirectory() as name:
            root = Path(name)

            def git(*args):
                return subprocess.check_output(["git", "-C", name, *args])

            git("init", "-q")
            git("config", "user.name", "Test")
            git("config", "user.email", "t@example.invalid")
            (root / "src").mkdir()
            source = root / "src/app.py"
            source.write_text("def calculate():\n    return 2\n")
            git("add", "src")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD").decode().strip()
            source.write_text("def calculate():\n    return 1\n")
            git("add", "src")
            git("commit", "-qm", "head")
            head = git("rev-parse", "HEAD").decode().strip()
            d = root / "change.diff"
            d.write_bytes(git("diff", base, head))
            f = root / "reply.json"
            f.write_text(
                json.dumps(
                    {
                        "summary": "Test finding",
                        "comments": [
                            {
                                "path": "src/app.py",
                                "line": 2,
                                "body": "Review the new return value.",
                                "severity": "high",
                                "category": "correctness",
                            }
                        ],
                        "learning_proposals": [],
                    }
                )
            )
            conf = root / "review.yml"
            out = root / "result.json"
            args = [
                "--config",
                str(conf),
                "--provider",
                "fixture",
                "--fixture-response",
                str(f),
                "--diff",
                str(d),
                "--no-learning-proposals",
                "--format",
                "json",
                "--output",
                str(out),
                "--context-root",
                name,
                "--base-sha",
                base,
                "--head-sha",
                head,
            ]

            def invoke(*, mode, fail):
                if out.exists():
                    out.unlink()
                settings = dict(LOCAL)
                if mode:
                    settings["verdict_mode"] = mode
                conf.write_text(configuration_text(settings))
                finalized = []

                class Adapter(FakeDecisionProvider):
                    def evaluate(self, request, execution):
                        finalized.append(out.exists())
                        if fail and len(finalized) > 1:
                            raise TimeoutError("PRIVATE_PROVIDER_FAILURE")
                        return super().evaluate(request, execution)

                reg = DecisionRegistry()
                reg.register("ollama", lambda *_: Adapter())
                err = io.StringIO()
                with (
                    patch(
                        "review_sensei.cli.default_decision_registry", return_value=reg
                    ),
                    patch(
                        "socket.socket.connect",
                        side_effect=AssertionError("unexpected network"),
                    ),
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(err),
                ):
                    code = main(args)
                self.assertTrue(out.is_file(), err.getvalue())
                result = json.loads(out.read_text())
                return code, result, err.getvalue(), finalized

            base_code, real, _, calls = invoke(mode=None, fail=False)
            self.assertEqual(calls, [False])
            for fail in (False, True):
                with self.subTest(fail=fail):
                    status, result, stderr, calls = invoke(mode="shadow", fail=fail)
                    self.assertEqual(status, base_code)
                    self.assertEqual(calls, [False, True])
                    self.assertEqual(
                        result["decision_pass"]["calls"], real["decision_pass"]["calls"]
                    )
                    self.assertEqual(result["comments"], real["comments"])
                    self.assertEqual(result["review_status"], real["review_status"])
                    self.assertNotIn("PRIVATE_PROVIDER_FAILURE", stderr)
                    observation = json.loads(
                        next(
                            s.removeprefix("review-sensei: shadow-evaluation ")
                            for s in stderr.splitlines()
                            if s.startswith("review-sensei: shadow-evaluation ")
                        )
                    )
                    if fail:
                        self.assertIn(
                            observation["proposed_verdict"], ("hold", "unavailable")
                        )
                    else:
                        self.assertEqual(observation["proposed_verdict"], "hold")
                        self.assertEqual(
                            observation["candidates"][0]["settlement"],
                            "needs_human",
                        )
                    self.assertNotIn(
                        "Review the new return value", json.dumps(observation)
                    )
