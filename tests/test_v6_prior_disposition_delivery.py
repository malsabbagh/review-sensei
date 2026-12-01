"""Issue 557 through the maintainer v6-run CLI, PR ledger and native delivery."""

from __future__ import annotations

import base64
import difflib
import hashlib
import io
import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

from review_sensei_github.v6_credential_matrix import WORKFLOW_READ_ONLY_SCOPES
from review_sensei_github.v6_finding_history import load_prior_finding_history
from review_sensei_github.v6_fresh_analysis import _review_result_to_unresolved_payload
from review_sensei_github.v6_recovery_engine import (
    _effect_tag,
    _format_overflow_finding_section,
)
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    DurableHoldRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_comment,
)
from review_sensei_github.v6_review_presentation import github_markdown_finding

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ProviderResponse, ReviewComment, ReviewResult
from review_sensei.presentation import render_markdown_finding
from tests.test_v6_one_writer_runner import (
    APP_ID,
    HEAD_A,
    HEAD_B,
    PR_NUMBER,
    _make_owner_record,
    _ScriptedTransport,
)
from tests.test_v6_wave2b_integration import BASE_SHA, _Wave2BHarness

FIRST = "d" * 40
SECOND = "e" * 40
ORIGINAL = ReviewComment(
    "src/legacy.py",
    2,
    "save_item accepts an absent value and writes it.",
    blocking=True,
)
OTHER = ReviewComment(
    "src/store.py",
    4,
    "remove_item does not validate the item before deletion.",
    blocking=True,
)
MOVED = ReviewComment(
    "src/store.py", 2, "An empty item can be persisted here.", blocking=False
)
CURRENT = "def save_item(value):\n    return write_item(value)\ndef remove_item(value):\n    delete_item(value)\n"
FIXED = CURRENT.replace(
    "    return write_item",
    "    if value is None: raise ValueError('save_item requires a value')\n    return write_item",
).replace("    delete_item", "    return delete_item")
FIX_LINE = "+    if value is None: raise ValueError('save_item requires a value')"


def _fp(finding):
    return finding_lifecycle_for_comment(finding).fingerprint


class PriorDispositionDeliveryTests(_Wave2BHarness):
    def setUp(self):
        super().setUp()
        self.sandbox.enter_context(
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network"),
            )
        )
        self.response_head = HEAD_A
        self.fixed = [ORIGINAL]
        self.evidence_excerpt = FIX_LINE
        self.invalid_decision = False
        self.new_findings = ()
        self.same = set()
        self.ambiguous = set()
        self.verify_inputs = []
        self.decisions = []
        self.checked_diff = []
        self.current = FIXED
        self.result_status = "complete"
        config = self.tmp / ".reviewsensei.yml"
        config.write_text(
            config.read_text()
            + "inference:\n  backend: local-ollama\n  model: fixture-review\ndecision:\n  enabled: true\n  provider: ollama\n  model: fixture-decisions\n  max_calls: 4\n"
        )
        wf = self.pr.handle_wf

        def read(call):
            path = urlsplit(call["path"]).path
            path_name = "src/store.py"
            patch_lines = "".join(
                difflib.unified_diff(
                    CURRENT.splitlines(True),
                    self.current.splitlines(True),
                    fromfile="a/" + path_name,
                    tofile="b/" + path_name,
                )
            )
            self.pr.native_review_diff = (
                f"diff --git a/{path_name} b/{path_name}\n" + patch_lines
            )
            blob_by_id = {
                hashlib.sha1(f"blob {len(t)}\0{t}".encode()).hexdigest(): t
                for t in (CURRENT, self.current)
            }
            if "/compare/" in path:
                if "diff" in (call.get("headers") or {}).get("Accept", ""):
                    return 200, {}, self.pr.native_review_diff
                return (
                    200,
                    {},
                    {
                        "merge_base_commit": {
                            "sha": path.split("/")[-1].split("...")[0]
                        },
                        "status": "ahead",
                        "files": [
                            {
                                "filename": path_name,
                                "status": "modified",
                                "patch": "\n".join(patch_lines.splitlines()[2:]),
                            }
                        ],
                    },
                )
            if "/git/trees/" in path:
                oid = path.rsplit("/", 1)[-1]
                text = self.current if oid == HEAD_A else CURRENT
                sha = next(key for key, value in blob_by_id.items() if value == text)
                return (
                    200,
                    {},
                    {
                        "sha": oid,
                        "truncated": False,
                        "tree": [
                            {
                                "path": path_name,
                                "mode": "100644",
                                "type": "blob",
                                "sha": sha,
                            }
                        ],
                    },
                )
            if "/git/blobs/" in path:
                sha = path.rsplit("/", 1)[-1]
                raw = blob_by_id[sha].encode()
                return (
                    200,
                    {},
                    {
                        "sha": sha,
                        "size": len(raw),
                        "encoding": "base64",
                        "content": base64.b64encode(raw).decode(),
                    },
                )
            return wf(call)

        self.sandbox.enter_context(patch.object(self.pr, "handle_wf", side_effect=read))

        def assess(request):
            packet = json.loads(
                request.prompt.split("<untrusted-candidate-findings>\n")[1].split(
                    "\n</untrusted-candidate-findings>"
                )[0]
            )
            self.verify_inputs.append(packet)
            return ProviderResponse(
                text=json.dumps(
                    {
                        "head_sha": self.response_head,
                        "assessments": [
                            {
                                "fingerprint": _fp(c),
                                "status": "fixed",
                                "evidence_path": "src/store.py",
                                "evidence_excerpt": self.evidence_excerpt,
                                "rationale": "The save_item guard raises before write_item can persist a missing value.",
                            }
                            for c in self.fixed
                        ],
                    }
                ),
                provider="fixture",
                model="fixture-review",
            )

        def decide(request, **kwargs):
            sent = json.loads(request.data)
            prompt = json.loads(sent["prompt"])
            state = json.loads(prompt["untrusted_state"])
            self.decisions.append((sent["model"], state))
            witness = next(
                (
                    key
                    for key, line in state["new_finding"]["witnesses"].items()
                    if "write_item" in line
                ),
                "uncertain",
            )
            answers = {}
            for key, prior in state["prior_findings"].items():
                pair = (prior["id"], state["new_finding"]["id"])
                answers[key] = (
                    "uncertain"
                    if pair in self.ambiguous
                    else (witness if pair in self.same else "distinct_operations")
                )
            if self.invalid_decision:
                answers["unknown_old_id"] = "same_at_999"
            return io.BytesIO(
                json.dumps(
                    {
                        "model": sent["model"],
                        "done": True,
                        "done_reason": "stop",
                        "response": json.dumps(answers),
                    }
                ).encode()
            )

        def service(provider, **kwargs):
            decisions = kwargs["decision_provider"]
            decisions._opener = decide
            return SimpleNamespace(
                provider=SimpleNamespace(complete=assess),
                decision_provider=decisions,
                decision_configuration=kwargs["decision_configuration"],
                budget=kwargs["budget"],
                review=self._new_review,
            )

        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_fresh_analysis.ReviewService",
                side_effect=service,
            )
        )

    def _new_review(self, request):
        self.checked_diff.append(request.diff)
        return ReviewResult(
            summary="Synthetic diff review",
            comments=self.new_findings,
            provider="fixture",
            review_status=self.result_status,
        )

    def _run(self):
        rc, out = self._invoke_cli("pull_request")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["status"], "completed", out)
        results = [
            rec
            for comment in self.pr.comments
            for rec in extract_v6_record_markers(comment["body"])
            if isinstance(rec, UnresolvedResultRecord) and rec.pr_head_sha == HEAD_A
        ]
        self.assertEqual(len(results), 1)
        return out, results[0].findings_payload[0]

    def test_only_explicit_fix_resolves_across_two_published_heads_and_retry_is_inert(
        self,
    ):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self._seed_review_envelope_and_thread(comments=(OTHER,), review_head=SECOND)
        out, env = self._run()
        self.assertEqual(
            [f["fingerprint"] for f in self.verify_inputs[0]["candidates"]],
            [_fp(ORIGINAL), _fp(OTHER)],
        )
        rows = {r["fingerprint"]: r for r in env["prior_finding_dispositions"]}
        self.assertEqual(
            (rows[_fp(ORIGINAL)]["status"], rows[_fp(ORIGINAL)]["evidence_excerpt"]),
            ("fixed", FIX_LINE),
        )
        self.assertEqual(
            (rows[_fp(OTHER)]["status"], rows[_fp(OTHER)]["head_sha"]),
            ("uncertain", HEAD_A),
        )
        self.assertEqual(out["resolved_thread_ids"], ["THREAD-1"])
        self.assertEqual(out["check_conclusion"], "failure")
        self.assertNotIn("approval_review_id", out)
        self.assertFalse(self.pr.review_threads[1]["isResolved"])
        reviews = len(self.pr.reviews)
        repeated, _ = self._run()
        self.assertEqual(repeated.get("resolved_thread_ids", []), [])
        self.assertEqual(
            (len(self.verify_inputs), len(self.checked_diff), len(self.pr.reviews)),
            (1, 1, reviews),
        )

    def test_moved_reworded_finding_links_original_thread_and_distinct_operation_stays_separate(
        self,
    ):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.current = CURRENT.replace(
            "return write_item(value)", "return write_item(value.strip())"
        ).replace("delete_item(value)", "delete_item(value.strip())")
        remove = ReviewComment(
            "src/store.py", 4, "An empty item can be deleted here.", blocking=True
        )
        self.new_findings = (MOVED, remove)
        self.same = {(_fp(ORIGINAL), finding_instance_fingerprint(MOVED))}
        self.fixed = []
        out, env = self._run()
        row = env["prior_finding_dispositions"][0]
        self.assertEqual(
            (row["status"], row["new_finding_id"], row["thread_id"]),
            ("still_present", finding_instance_fingerprint(MOVED), "THREAD-1"),
        )
        self.assertIn("write_item(value.strip())", row["evidence_excerpt"])
        self.assertEqual({m for m, _ in self.decisions}, {"fixture-decisions"})
        self.assertEqual([c["line"] for c in env["comments"]], [4])
        self.assertEqual(out["check_conclusion"], "failure")
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_resolved_original_excludes_its_linked_summary_on_a_later_push(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.same = {(_fp(ORIGINAL), finding_instance_fingerprint(MOVED))}
        self._run()
        self.pr.review_threads[0]["isResolved"] = True
        self.pr.head_sha = HEAD_B
        history = load_prior_finding_history(
            owner=self.slug.split("/")[0],
            repo=self.slug.split("/")[1],
            pull_request=PR_NUMBER,
            current_head_sha=HEAD_B,
            repository_id=self.repo_info["id"],
            expected_app_id=APP_ID,
            workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
        )
        self.assertEqual(history.prior_findings, ())

    def test_conflicting_decision_targets_and_stale_verification_preserve_originals(
        self,
    ):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self._seed_review_envelope_and_thread(comments=(OTHER,), review_head=SECOND)
        self.new_findings = (MOVED,)
        self.same = {
            (_fp(c), finding_instance_fingerprint(MOVED)) for c in (ORIGINAL, OTHER)
        }
        self.response_head = FIRST
        out, env = self._run()
        self.assertTrue(
            all(r["status"] == "uncertain" for r in env["prior_finding_dispositions"])
        )
        self.assertEqual(len(env["comments"]), 1)
        self.assertFalse(any(n["isResolved"] for n in self.pr.review_threads))
        self.assertNotIn("approval_review_id", out)

    def test_stale_verdict_and_missing_human_clearance_preserve_policy(
        self,
    ):
        human = ReviewComment(
            "src/store.py",
            2,
            "A maintainer must select the save_item policy.",
            needs_human=True,
        )
        self._seed_review_envelope_and_thread(
            comments=(ORIGINAL, human), review_head=FIRST
        )
        self.response_head = SECOND
        self.fixed = [ORIGINAL, human]
        out, env = self._run()
        self.assertEqual(env["resolved_finding_fingerprints"], [])
        self.assertEqual(
            {r["fingerprint"] for r in env["carried_forward_findings"]},
            {_fp(ORIGINAL), _fp(human)},
        )
        self.assertNotIn(
            _fp(human), [p["fingerprint"] for p in self.verify_inputs[0]["candidates"]]
        )
        self.assertFalse(any(n["isResolved"] for n in self.pr.review_threads))
        self.assertNotIn("approval_review_id", out)

    def test_verifies_all_batches_of_published_findings(self):
        findings = tuple(
            ReviewComment(
                f"src/old_{i}.py", 2, f"save_{i} loses its item.", blocking=True
            )
            for i in range(11)
        )
        self._seed_review_envelope_and_thread(comments=findings, review_head=FIRST)
        self.fixed = []
        out, env = self._run()
        self.assertEqual(
            [len(packet["candidates"]) for packet in self.verify_inputs], [10, 1]
        )
        self.assertEqual(
            {row["fingerprint"] for row in env["prior_finding_dispositions"]},
            {_fp(c) for c in findings},
        )
        self.assertEqual(out["check_conclusion"], "failure")

    def test_unknown_decision_target_and_fabricated_code_preserve_the_thread(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.invalid_decision = True
        self.evidence_excerpt = "+    raise UnimplementedGuard(value)"
        out, env = self._run()
        self.assertTrue(self.decisions)
        self.assertEqual(env["prior_finding_dispositions"][0]["status"], "uncertain")
        self.assertEqual(len(env["comments"]), 1)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertEqual(out["check_conclusion"], "failure")

    def test_unsupported_file_preserves_published_blocker(self):
        self._seed_review_envelope_and_thread(comments=(OTHER,), review_head=FIRST)
        self.current = "\0binary fixture"
        _, out = self._invoke_cli("pull_request")
        self.assertEqual(self.verify_inputs, [])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertNotIn("approval_review_id", out)
        self.assertNotEqual(out.get("check_conclusion"), "success")

    def test_partial_batch_preserves_published_blocker(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.result_status = "partial"
        _, out = self._invoke_cli("pull_request")
        self.assertNotEqual(out["status"], "completed", out)
        self.assertEqual(self.verify_inputs, [])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertNotIn("approval_review_id", out)

    def _seed_partial_details(self, *, overflow=False, previous_overview=False):
        # The first detail landed before the parent native write failed. The
        # second detail has an intent and visible text but lacks confirmation.
        candidates = (
            replace(ORIGINAL, severity="high"),
            replace(OTHER, severity="high"),
        )
        payload, digests = _review_result_to_unresolved_payload(
            ReviewResult(
                summary="Draft findings", comments=candidates, provider="fixture"
            ),
            diff_sha256="c" * 64,
            publication_scope=(self.repo_info["id"], PR_NUMBER, FIRST, BASE_SHA),
        )
        if previous_overview:
            # Preserve the exact text emitted before the metadata icons shipped.
            envelope = dict(payload[0])
            envelope["github_overview_v1"] = envelope.pop("github_overview_v2")
            for row, finding in zip(envelope["comments"], candidates, strict=True):
                _, instance, marker = row["body"].rsplit("\n\n", 2)
                row["body"] = (
                    f"🔧 **Required fix** · high severity\n\n{finding.body}\n\n"
                    f"{instance}\n\n{marker}"
                )
            payload = (envelope,)
        op = "historical-partial"
        record = UnresolvedResultRecord(
            "old-result",
            op,
            FIRST,
            canonical_sha256(payload),
            tuple(payload),
            tuple(digests),
        )
        self.pr.add_comment(format_v6_record_comment(record))
        for i, finding in enumerate(candidates):
            if overflow:
                section = _format_overflow_finding_section(
                    i, payload[0]["comments"][i]
                ).rstrip()
            elif previous_overview:
                section = render_markdown_finding(finding)
            else:
                section = github_markdown_finding(finding)
            content = f"## ReviewSensei Detail ({i + 1}/2)\n\n{section}"
            digest = canonical_sha256(
                {
                    "kind": "v6_detail_comment",
                    "parent_operation_id": op,
                    "detail_index": i,
                    "detail_count": 2,
                    "pr_head_sha": FIRST,
                    "content": content,
                }
            )
            child = f"{op}:detail:{i}"
            intent = WriteIntentRecord(
                f"intent-{i}",
                child,
                0,
                FIRST,
                "issue_comment",
                digest,
                digest,
                target_location=f"/repos/{self.slug}/issues/{PR_NUMBER}/comments",
            )
            self.pr.add_comment(format_v6_record_comment(intent))
            effect = self.pr.add_comment(content + "\n\n" + _effect_tag(child, digest))
            if i == 0:
                receipt = CompletionReceiptRecord(
                    "receipt-one",
                    child,
                    0,
                    effect["id"],
                    digest,
                    "2026-01-01T00:00:00Z",
                )
                self.pr.add_comment(format_v6_record_comment(receipt))
        return op

    def test_failed_partial_detail_verified_while_unconfirmed_sibling_excluded(self):
        self._seed_partial_details()
        _, env = self._run()
        self.assertEqual(
            [p["fingerprint"] for p in self.verify_inputs[0]["candidates"]],
            [_fp(ORIGINAL)],
        )
        self.assertEqual(env["resolved_finding_fingerprints"], [_fp(ORIGINAL)])

    def test_previous_overview_recovers_confirmed_summary_and_overflow_details(self):
        for overflow in (False, True):
            with self.subTest(overflow=overflow):
                self.pr.comments.clear()
                self._seed_partial_details(overflow=overflow, previous_overview=True)
                history = load_prior_finding_history(
                    owner=self.slug.split("/")[0],
                    repo=self.slug.split("/")[1],
                    pull_request=PR_NUMBER,
                    current_head_sha=HEAD_A,
                    repository_id=self.repo_info["id"],
                    expected_app_id=APP_ID,
                    workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                )
                self.assertEqual(
                    [p.body for p in history.prior_findings], [ORIGINAL.body]
                )

    def test_held_writer_allows_verification_of_confirmed_detail_on_new_head(self):
        op = self._seed_partial_details(overflow=True)
        self.store.state = "HOLD"
        self.store.generation = self.store.lease_epoch = 1
        self.store.owner_head_sha = FIRST
        self.store.token_cleared = True
        self.store.last_reason_code = "v6_lease_hold"
        owner = _make_owner_record(
            slot_key=self.store.slot_key, operation_id=op, pr_head_sha=FIRST
        )
        self.store.owner_comment_id = self.pr.add_comment(
            format_v6_record_comment(owner)
        )["id"]
        hold = DurableHoldRecord(
            "hold",
            self.store.slot_key,
            1,
            1,
            op,
            FIRST,
            "lost_write_outcome_unverified",
            ("native_review",),
            "2026-01-01T00:00:00Z",
        )
        self.pr.add_comment(format_v6_record_comment(hold))
        rc, out = self._invoke_cli("pull_request")
        self.assertEqual(
            self.store.analysis_run_by_head, {HEAD_A: str(self.pr.run_id)}, out
        )
        self.assertEqual(
            [p["fingerprint"] for p in self.verify_inputs[0]["candidates"]],
            [_fp(ORIGINAL)],
        )
        self.assertGreater(out["model_calls_started"], 0)
        self.assertEqual(self.pr.reviews, [])
