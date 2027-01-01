"""Issue 557 through the maintainer v6-run CLI, PR ledger and native delivery."""

from __future__ import annotations

import base64
import difflib
import hashlib
import io
import json
import os
import sys
import unittest
from dataclasses import replace
from http.client import IncompleteRead
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

if __name__ == "__main__" and not __package__:
    # Direct file execution puts tests/ on sys.path. Sibling fixtures use tests.*.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from review_sensei_github.v6_credential_matrix import WORKFLOW_READ_ONLY_SCOPES
from review_sensei_github.v6_finding_history import load_prior_finding_history
from review_sensei_github.v6_fresh_analysis import (
    _review_result_to_unresolved_payload,
    v6_provider_settings,
)
from review_sensei_github.v6_maintainer_commands import (
    execute_v6_maintainer_command,
    format_maintainer_state_comment,
    load_v6_maintainer_state,
)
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
from review_sensei_github.v6_review_presentation import (
    ReviewStyle,
    github_markdown_finding,
    github_review_body,
)

from review_sensei.configuration import parse_configuration_text
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError
from review_sensei.hosted import validate_hosted_decision_credential
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ProviderResponse, ReviewComment, ReviewResult
from review_sensei.presentation import render_markdown_finding
from review_sensei.service import ReviewService
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    HEAD_A,
    HEAD_B,
    PR_NUMBER,
    _make_owner_record,
    _ScriptedTransport,
)
from tests.github.test_v6_wave2b_integration import BASE_SHA, _Wave2BHarness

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
MISSING_ERROR = ReviewComment(
    "src/store.py",
    2,
    "save_item fails to report a missing value.",
    symbol="save_item",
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


class _PriorDispositionHarness(_Wave2BHarness):
    inference_policy = """\
inference:
  backend: local-ollama
  model: fixture-review
decision:
  enabled: true
  provider: ollama
  model: fixture-decisions
"""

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
        self.invalid_answers = {}
        self.truncated_response = False
        self.renamed_from = None
        self.new_findings = ()
        self.same = set()
        self.uncertain_pairs = set()
        self.verify_inputs = []
        self.decisions = []
        self.checked_diff = []
        self.current = FIXED
        self.result_status = "complete"
        config = self.tmp / ".reviewsensei.yml"
        # This scenario has a separately admitted Decision and matching Review
        # adapter. Replace the base harness model rather than adding a second
        # inference mapping to the trusted synthetic policy.
        _head, marker, publication = config.read_text().partition("github:")
        self.assertTrue(marker)
        config.write_text("schema: 1\n" + self.inference_policy + marker + publication)
        wf = self.pr.handle_wf

        def read(call):
            path = urlsplit(call["path"]).path
            path_name = "src/store.py"
            old_path = self.renamed_from or path_name
            patch_lines = "".join(
                difflib.unified_diff(
                    CURRENT.splitlines(True),
                    self.current.splitlines(True),
                    fromfile="a/" + old_path,
                    tofile="b/" + path_name,
                )
            )
            self.pr.native_review_diff = (
                f"diff --git a/{old_path} b/{path_name}\n"
                + (
                    f"rename from {old_path}\nrename to {path_name}\n"
                    if self.renamed_from
                    else ""
                )
                + patch_lines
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
                                **(
                                    {"status": "renamed", "previous_filename": old_path}
                                    if self.renamed_from
                                    else {"status": "modified"}
                                ),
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
                                "path": path_name if oid == HEAD_A else old_path,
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

        def service(provider, **kwargs):
            decisions = kwargs["decision_provider"]
            decisions._opener = self._decision_transport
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

    def _choices(self, state):
        self.decisions.append(state)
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
            if pair in self.same:
                answers[key] = witness
            elif pair in self.uncertain_pairs:
                answers[key] = "uncertain"
            else:
                answers[key] = "distinct_operations"
        answers.update(self.invalid_answers)
        return answers

    def _decision_transport(self, request, *, timeout):
        sent = json.loads(request.data)
        self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/generate")
        self.assertEqual(sent["model"], "fixture-decisions")
        self.assertIsNone(request.get_header("Authorization"))
        self.assertIs(sent["stream"], False)
        state = json.loads(json.loads(sent["prompt"])["untrusted_state"])
        labels = [
            *state["new_finding"]["witnesses"],
            "distinct_operations",
            "uncertain",
        ]
        names = list(state["prior_findings"])
        schema = sent["format"]
        self.assertFalse(schema["additionalProperties"])
        self.assertCountEqual(schema["required"], names)
        self.assertEqual(
            schema["properties"],
            {name: {"type": "string", "enum": labels} for name in names},
        )
        choices = self._choices(state)
        return self._wire_response(
            {
                "model": sent["model"],
                "done": True,
                "done_reason": "stop",
                "response": json.dumps(choices),
            }
        )

    def _wire_response(self, envelope):
        if self.truncated_response:

            class BrokenResponse(io.BytesIO):
                def read(self, size=-1):
                    raise IncompleteRead(b"{", 12)

            return BrokenResponse()
        return io.BytesIO(json.dumps(envelope).encode())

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

    def _next_push_findings(self):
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
        return history.prior_findings


class BodyFindingOverrideTests(_PriorDispositionHarness):
    finding = replace(ORIGINAL, path="src/store.py", side="FILE", line=None)

    def _overridden_body(self, *, standalone=True):
        (instance,) = self._seed_review_envelope_and_thread(
            comments=(self.finding,), review_head=FIRST
        )
        self.assertFalse(self.pr.review_threads)
        # Publish the same decorated body as the hosted writer, not the
        # undecorated staging text used by the inline-thread fixture.
        (record,) = extract_v6_record_markers(self.pr.comments[0]["body"])
        (env,) = record.findings_payload
        body = github_review_body(env, env["review_body"])
        tag = _effect_tag(record.operation_id, record.payload_sha256)
        self.pr.reviews[0]["body"] = f"{body.rstrip()}\n\n{tag}"
        override = f"@reviewsensei override RS-{instance[:6].upper()} acceptable risk"
        command = execute_v6_maintainer_command(
            body=override,
            actor="maintainer",
            actor_association="OWNER",
            head_sha=FIRST,
            comments=self.pr.comments,
            reviews=self.pr.reviews,
            expected_app_id=APP_ID,
            now_epoch=self.now,
        )
        self.assertTrue(command.applied, command.diagnostic)
        self.assertEqual(command.resolved_fingerprints, (instance,))
        state_body = (
            format_maintainer_state_comment(command.state_record)
            if standalone
            else f"{command.state_comment_body}\n\n<!-- reviewsensei:command-reply op={command.state_record.operation_id} -->"
        )
        self.pr.add_comment(state_body, is_app=True)
        state = load_v6_maintainer_state(self.pr.comments, expected_app_id=APP_ID)
        self.assertEqual(state.disposed_fingerprints_for_head(FIRST), {instance})
        self.assertFalse(state.disposed_fingerprints_for_head(HEAD_A))
        return override

    def _assert_still_open(self):
        self.current = CURRENT.replace("    delete_item", "    return delete_item")
        self.fixed = []
        out, env = self._run()
        self.assertEqual(len(self.verify_inputs), 1)
        (row,) = env["prior_finding_dispositions"]
        self.assertEqual((row["status"], row["head_sha"]), ("uncertain", HEAD_A))
        (carried,) = env["carried_forward_findings"]
        self.assertEqual(carried["fingerprint"], _fp(self.finding))
        self.assertEqual(out["check_conclusion"], "failure")
        self.assertNotIn("approval_review_id", out)
        self.assertFalse(
            any(review["state"] == "APPROVED" for review in self.pr.reviews)
        )

    def test_standalone_state_requires_new_head_override_before_approval(self):
        override = self._overridden_body()
        self._assert_still_open()
        self.source_comment.update(id=820, body=override)
        rc, recheck = self._invoke_cli("issue_comment")
        self.assertEqual((rc, recheck["check_conclusion"]), (0, "success"), recheck)
        self.assertEqual(recheck["model_calls_started"], 0)
        self.assertEqual(recheck["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(self.pr.reviews[-1]["commit_id"], HEAD_A)
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")
        (still_open,) = self._next_push_findings()
        self.assertEqual(still_open.fingerprint, _fp(self.finding))

    def test_command_reply_also_preserves_the_prior_body_finding(self):
        self._overridden_body(standalone=False)
        self._assert_still_open()

    def test_verified_fix_retires_the_prior_body_finding(self):
        self._overridden_body()
        self.fixed = [self.finding]
        out, env = self._run()
        self.assertEqual(len(self.verify_inputs), 1)
        (row,) = env["prior_finding_dispositions"]
        self.assertEqual((row["status"], row["evidence_excerpt"]), ("fixed", FIX_LINE))
        self.assertFalse(env.get("carried_forward_findings"))
        self.assertEqual(out["check_conclusion"], "success")
        self.assertIn("approval_review_id", out)
        usage = out["provider_usage"]
        self.assertEqual(
            usage["by_stage"]["carried-verification"]["dispatched_attempts"], 1
        )
        self.assertEqual(self._next_push_findings(), ())


class PriorDispositionDeliveryTests(_PriorDispositionHarness):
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

    def test_resolved_original_excludes_its_linked_summary_on_a_later_push(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.same = {(_fp(ORIGINAL), finding_instance_fingerprint(MOVED))}
        self._run()
        self.pr.review_threads[0]["isResolved"] = True
        self.assertEqual(self._next_push_findings(), ())

    def test_new_head_after_thread_scan_prevents_automatic_resolution(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        read = self.pr.handle_wf.side_effect
        mutate = self.pr.handle_app
        head_changes = []
        thread_writes = []

        def push_after_snapshot(call):
            response = read(call)
            if (
                self.verify_inputs
                and (call.get("body") or {}).get("operationName")
                == "V6PostDeliveryThreads"
                and not head_changes
            ):
                # The verifier and thread snapshot were exact when obtained.
                # GitHub accepts threadId independently of the original PR head.
                head_changes.append(self.pr.head_sha)
                self.pr.head_sha = HEAD_B
            return response

        def record_write(call):
            if (call.get("body") or {}).get("operationName") == "ResolveReviewThread":
                thread_writes.append(call)
            return mutate(call)

        with (
            patch.object(self.pr.handle_wf, "side_effect", push_after_snapshot),
            patch.object(self.pr, "handle_app", side_effect=record_write),
        ):
            _, out = self._invoke_cli("pull_request")
        self.assertEqual(head_changes, [HEAD_A])
        (saved,) = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, UnresolvedResultRecord)
            and record.pr_head_sha == HEAD_A
        ]
        self.assertEqual(
            saved.findings_payload[0]["resolved_finding_fingerprints"], [_fp(ORIGINAL)]
        )
        self.assertEqual(thread_writes, [])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertNotIn("approval_review_id", out)
        self.assertIn(
            "thread_resolution_write_fence_unverified", out["post_delivery_diagnostics"]
        )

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

    def test_exact_head_proof_cannot_dispose_a_human_finding(self):
        human = ReviewComment(
            "src/store.py",
            2,
            "A maintainer must decide how save_item handles an absent value.",
            needs_human=True,
        )
        self._seed_review_envelope_and_thread(
            comments=(ORIGINAL, human), review_head=FIRST
        )
        # The provider attempts a fix verdict even for the unrequested human finding.
        self.fixed = [ORIGINAL, human]
        out, envelope = self._run()
        self.assertEqual(envelope["resolved_finding_fingerprints"], [_fp(ORIGINAL)])
        self.assertEqual(
            [r["fingerprint"] for r in envelope["carried_forward_findings"]],
            [_fp(human)],
        )
        self.assertEqual(out["resolved_thread_ids"], ["THREAD-1"])
        self.assertFalse(self.pr.review_threads[1]["isResolved"])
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
            envelope["github_overview_v1"] = envelope.pop(ReviewStyle.STRUCTURED.value)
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


class _FindingEquivalenceScenarios:
    def test_moved_reworded_finding_links_original_thread_and_distinct_operation_stays_separate(
        self,
    ):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.renamed_from = ORIGINAL.path
        self.current = CURRENT.replace(
            "return write_item(value)", "return write_item(value.strip())"
        ).replace("delete_item(value)", "delete_item(value.strip())")
        remove = ReviewComment(
            "src/store.py", 4, "An empty item can be deleted here.", blocking=True
        )
        self.new_findings = (MOVED, remove)
        self.same = {(_fp(ORIGINAL), finding_instance_fingerprint(MOVED))}
        # The verifier cites an actual changed line. A witnessed match must
        # still keep the original thread open even if the verifier calls it fixed.
        self.evidence_excerpt = "+    return write_item(value.strip())"
        out, env = self._run()
        self.assertTrue(self.verify_inputs)
        row = env["prior_finding_dispositions"][0]
        self.assertEqual(
            (row["status"], row["new_finding_id"], row["thread_id"]),
            ("still_present", finding_instance_fingerprint(MOVED), "THREAD-1"),
        )
        self.assertIn("write_item(value.strip())", row["evidence_excerpt"])
        self.assertEqual(len(self.decisions), 2)
        for state in self.decisions:
            self.assertEqual(state["head_sha"], HEAD_A)
            self.assertEqual(state["prior_findings"]["old0"]["prior_head_sha"], FIRST)
            self.assertEqual(state["prior_findings"]["old0"]["path"], ORIGINAL.path)
            self.assertEqual(state["new_finding"]["path"], MOVED.path)
            self.assertIn(
                "write_item(value.strip())", state["new_finding"]["current_code"]
            )
        self.assertEqual(row["head_sha"], HEAD_A)
        self.assertEqual(env["resolved_finding_fingerprints"], [])
        self.assertEqual(out.get("resolved_thread_ids", []), [])
        self._assert_no_approval(out)
        self.assertEqual([c["line"] for c in env["comments"]], [4])
        self.assertEqual(out["check_conclusion"], "failure")
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_conflicting_targets_preserve_originals_and_allow_a_distinct_verified_fix(
        self,
    ):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self._seed_review_envelope_and_thread(
            comments=(OTHER, MISSING_ERROR), review_head=SECOND
        )
        self.new_findings = (MOVED,)
        self.fixed = [ORIGINAL, MISSING_ERROR]
        self.same = {
            (_fp(c), finding_instance_fingerprint(MOVED)) for c in (ORIGINAL, OTHER)
        }
        out, env = self._run()
        (packet,) = self.decisions
        self.assertEqual(len(packet["prior_findings"]), 3)
        self.assertEqual(
            {r["thread_id"]: r["status"] for r in env["prior_finding_dispositions"]},
            {"THREAD-1": "uncertain", "THREAD-2": "uncertain", "THREAD-3": "fixed"},
        )
        self.assertEqual(out["resolved_thread_ids"], ["THREAD-3"])
        self.assertEqual(env["resolved_finding_fingerprints"], [_fp(MISSING_ERROR)])
        self.assertEqual(len(env["comments"]), 1)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertFalse(self.pr.review_threads[1]["isResolved"])
        self._assert_no_approval(out)

    def test_unknown_decision_target_preserves_the_thread_despite_fix_assessment(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.same = {(_fp(ORIGINAL), finding_instance_fingerprint(MOVED))}
        self.invalid_answers = {"unknown_old_id": "distinct_operations"}
        self._assert_failed_decision()

    def test_invalid_witness_for_known_prior_preserves_the_thread(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.invalid_answers = {"old0": "same_at_999"}
        self._assert_failed_decision()
        (packet,) = self.decisions
        self.assertEqual(set(packet["prior_findings"]), {"old0"})
        self.assertNotIn("same_at_999", packet["new_finding"]["witnesses"])

    def test_distinct_decision_with_fabricated_fix_evidence_preserves_the_thread(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.evidence_excerpt = "+    raise UnimplementedGuard(value)"
        self._assert_failed_decision()

    def test_unknown_decision_target_and_fabricated_code_preserve_the_thread(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.invalid_answers = {"unknown_old_id": "same_at_999"}
        self.evidence_excerpt = "+    raise UnimplementedGuard(value)"
        self._assert_failed_decision()
        (packet,) = self.decisions
        self.assertNotIn("unknown_old_id", packet["prior_findings"])
        self.assertNotIn("same_at_999", packet["new_finding"]["witnesses"])
        self.assertNotIn("UnimplementedGuard", self.current)

    def test_distinct_decision_with_stale_verification_preserves_the_thread(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.response_head = FIRST
        self._assert_failed_decision()

    def test_broken_decision_response_retains_thread_despite_fix_assessment(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.truncated_response = True
        self._assert_failed_decision()

    def test_uncertain_choice_keeps_both_findings_despite_fix_assessment(self):
        self._seed_review_envelope_and_thread(
            comments=(ORIGINAL, MISSING_ERROR), review_head=FIRST
        )
        self.fixed = [ORIGINAL, MISSING_ERROR]
        self.new_findings = (MOVED,)
        moved_id = finding_instance_fingerprint(MOVED)
        self.uncertain_pairs = {(_fp(ORIGINAL), moved_id)}
        out, env = self._run()
        (verification,) = self.verify_inputs
        self.assertEqual(
            {c["fingerprint"] for c in verification["candidates"]},
            {_fp(ORIGINAL), _fp(MISSING_ERROR)},
        )
        (packet,) = self.decisions
        self.assertEqual(packet["new_finding"]["id"], moved_id)
        self.assertEqual(
            {p["id"] for p in packet["prior_findings"].values()},
            {_fp(ORIGINAL), _fp(MISSING_ERROR)},
        )
        # The distinct sibling can use its verified fix only if this mixed
        # decision response was accepted. Rejecting the batch would retain both.
        rows = {r["fingerprint"]: r for r in env["prior_finding_dispositions"]}
        self.assertEqual(rows[_fp(ORIGINAL)]["status"], "uncertain")
        self.assertIsNone(rows[_fp(ORIGINAL)]["new_finding_id"])
        self.assertEqual(rows[_fp(MISSING_ERROR)]["status"], "fixed")
        self.assertEqual(rows[_fp(MISSING_ERROR)]["evidence_excerpt"], FIX_LINE)
        self.assertEqual(env["resolved_finding_fingerprints"], [_fp(MISSING_ERROR)])
        self.assertEqual(out["resolved_thread_ids"], ["THREAD-2"])
        (comment,) = env["comments"]
        self.assertIn(MOVED.body, comment["body"])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertEqual(out["check_conclusion"], "failure")
        self._assert_no_approval(out)

    def test_abstention_after_rename_keeps_reworded_and_distinct_findings(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self._seed_review_envelope_and_thread(
            comments=(MISSING_ERROR,), review_head=SECOND
        )
        self.renamed_from = ORIGINAL.path
        self.fixed = [MISSING_ERROR]
        repeated = ReviewComment(
            MOVED.path,
            3,
            "write_item still persists the unchecked value.",
            blocking=True,
        )
        deletion = ReviewComment(
            MOVED.path, 5, "An empty item can be deleted here.", blocking=True
        )
        self.new_findings = (MOVED, repeated, deletion)
        self.uncertain_pairs = {(_fp(ORIGINAL), finding_instance_fingerprint(MOVED))}
        # This witness would link to the original if abstention were treated as distinct.
        self.same = {(_fp(ORIGINAL), finding_instance_fingerprint(repeated))}
        out, env = self._run()
        self.assertCountEqual(
            [packet["new_finding"]["id"] for packet in self.decisions],
            [finding_instance_fingerprint(c) for c in self.new_findings],
        )
        for packet in self.decisions:
            self.assertEqual(packet["head_sha"], HEAD_A)
            self.assertEqual(packet["new_finding"]["path"], MOVED.path)
            prior_paths = {
                p["id"]: p["path"] for p in packet["prior_findings"].values()
            }
            self.assertEqual(prior_paths[_fp(ORIGINAL)], ORIGINAL.path)
        rows = {r["fingerprint"]: r for r in env["prior_finding_dispositions"]}
        self.assertEqual(rows[_fp(ORIGINAL)]["status"], "uncertain")
        self.assertIsNone(rows[_fp(ORIGINAL)]["new_finding_id"])
        # The distinct sibling can use its verified fix only after every comparison succeeds.
        self.assertEqual(rows[_fp(MISSING_ERROR)]["status"], "fixed")
        self.assertEqual(env["resolved_finding_fingerprints"], [_fp(MISSING_ERROR)])
        self.assertEqual(out["resolved_thread_ids"], ["THREAD-2"])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertCountEqual(
            [c["line"] for c in env["comments"]], [c.line for c in self.new_findings]
        )
        self._assert_no_approval(out)

    def _assert_failed_decision(self):
        out, env = self._run()
        self.assertEqual(len(self.decisions), 1)
        self.assertEqual(len(self.verify_inputs), 1)
        (row,) = env["prior_finding_dispositions"]
        self.assertEqual(
            (row["thread_id"], row["status"], row["new_finding_id"], row["head_sha"]),
            ("THREAD-1", "uncertain", None, HEAD_A),
        )
        self.assertEqual(env["resolved_finding_fingerprints"], [])
        self.assertEqual(out.get("resolved_thread_ids", []), [])
        (comment,) = env["comments"]
        self.assertIn(MOVED.body, comment["body"])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertEqual(out["check_conclusion"], "failure")
        self._assert_no_approval(out)

    def _assert_no_approval(self, out):
        self.assertNotIn("approval_review_id", out)
        self.assertNotIn("APPROVED", [r["state"] for r in self.pr.reviews])


class OllamaFindingEquivalenceTests(
    _FindingEquivalenceScenarios, _PriorDispositionHarness
):
    """Exercise the shared scenarios with the loopback Ollama configuration."""


class SystemOneFindingEquivalenceTests(
    _FindingEquivalenceScenarios, _PriorDispositionHarness
):
    inference_policy = """\
inference:
  backend: openrouter
  model: fixture/review
advanced:
  routing:
    upstream_provider: fixture-review-upstream
decision:
  enabled: true
  provider: openrouter
  model: typesafe/jev-1.13
  upstream_provider: typesafe
  api_key_env: OPENROUTER_API_KEY
  allow_remote: true
"""

    def setUp(self):
        super().setUp()
        self.enterContext(patch.dict(os.environ, {"OPENROUTER_API_KEY": "fixture"}))
        self.usage = {"input_tokens": 24, "output_tokens": 3}

    def _decision_transport(self, request, *, timeout):
        sent = json.loads(request.data)
        self.assertEqual(request.full_url, "https://openrouter.ai/api/v1/systemone")
        self.assertEqual(sent["model"], "typesafe/jev-1.13")
        self.assertEqual(
            sent["provider"],
            {
                "order": ["typesafe"],
                "allow_fallbacks": False,
                "require_parameters": True,
                "data_collection": "deny",
                "zdr": True,
            },
        )
        state = sent["state"]
        if "candidates" in state:
            self.assertEqual(state["head_sha"], HEAD_A)
            choices = {
                "c0000_kind": "behavioral_defect",
                "c0000_evidence": "supported",
                "c0000_next": "continue",
                "c0000_duplicate": "different_concern",
            }
            self.assertEqual(set(sent["questions"]), set(choices))
            return self._systemone_response(choices)

        labels = {
            *state["new_finding"]["witnesses"],
            "distinct_operations",
            "uncertain",
        }
        self.assertEqual(set(sent["questions"]), set(state["prior_findings"]))
        for question in sent["questions"].values():
            self.assertEqual(question["type"], "choice")
            self.assertEqual(set(question["criteria"]), labels)
        return self._systemone_response(self._choices(state))

    def _systemone_response(self, choices):
        return self._wire_response(
            {
                "model": "typesafe/jev-1.13-20260917",
                "provider": "TypeSafe",
                "answers": {
                    name: {"type": "choice", "choice": choice}
                    for name, choice in choices.items()
                },
                "usage": self.usage,
            }
        )

    def test_review_service_triages_and_links_through_systemone(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.renamed_from = ORIGINAL.path
        self.current = CURRENT.replace("write_item(value)", "write_item(value.strip())")
        moved_id = finding_instance_fingerprint(MOVED)
        self.same = {(_fp(ORIGINAL), moved_id)}
        review_steps = []

        def review_wire(request, *, timeout):
            sent = json.loads(request.data)
            self.assertEqual(
                request.full_url, "https://openrouter.ai/api/v1/chat/completions"
            )
            self.assertEqual(sent["model"], "fixture/review")
            self.assertEqual(sent["provider"]["order"], ["fixture-review-upstream"])
            if "<untrusted-candidate-findings>" in sent["messages"][0]["content"]:
                review_steps.append("verify")
                result = {"head_sha": HEAD_A, "assessments": []}
            else:
                review_steps.append("review")
                result = {
                    "summary": "Synthetic finding",
                    "comments": [
                        {
                            "path": MOVED.path,
                            "line": MOVED.line,
                            "body": MOVED.body,
                            "blocking": True,
                            "severity": "high",
                            "fix_effort": "small",
                            "category": "correctness",
                        }
                    ],
                }
            return self._wire_response(
                {
                    "model": sent["model"],
                    "choices": [
                        {
                            "message": {"content": json.dumps(result)},
                            "finish_reason": "stop",
                        }
                    ],
                }
            )

        with (
            patch(
                "review_sensei_github.v6_fresh_analysis.ReviewService", ReviewService
            ),
            patch(
                "review_sensei.providers.openrouter.build_opener",
                return_value=SimpleNamespace(open=review_wire),
            ),
            patch(
                "review_sensei.providers.decision.build_opener",
                return_value=SimpleNamespace(open=self._decision_transport),
            ),
        ):
            out, env = self._run()
        self.assertEqual(review_steps, ["review", "verify"])
        triage = env["decision_pass"]
        self.assertEqual(
            (triage["status"], triage["calls"], triage["model"]),
            ("complete", 1, "typesafe/jev-1.13"),
        )
        self.assertEqual(len(self.decisions), 1)
        (row,) = env["prior_finding_dispositions"]
        self.assertEqual(
            (row["status"], row["thread_id"], row["new_finding_id"]),
            ("still_present", "THREAD-1", moved_id),
        )
        self.assertIn("write_item(value.strip())", row["evidence_excerpt"])
        self.assertEqual(env["resolved_finding_fingerprints"], [])
        self.assertEqual(env["comments"], [])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertEqual(out["check_conclusion"], "failure")
        self.assertNotIn("approval_review_id", out)

    def test_incomplete_systemone_usage_cannot_link_or_release_the_thread(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.same = {(_fp(ORIGINAL), finding_instance_fingerprint(MOVED))}
        self.usage = {"input_tokens": 24}
        self._assert_failed_decision()


class _HostedFindingEquivalenceScenarios(_FindingEquivalenceScenarios):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.dict(os.environ, {self.key_env: "fixture"}))
        self.response_model = self.decision_model
        self.usage = {"input_tokens": 24, "output_tokens": 3}
        self.refusal = False

    def _request_json(self, request):
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.full_url, self.decision_url)
        self.assertEqual(request.get_header("Authorization"), "Bearer fixture")
        sent = json.loads(request.data)
        self.assertEqual(sent["model"], self.decision_model)
        self.assertNotIn("provider", sent)
        return sent

    def _expected_questions(self, state):
        self.assertEqual(state["head_sha"], HEAD_A)
        labels = [
            *state["new_finding"]["witnesses"],
            "distinct_operations",
            "uncertain",
        ]
        return {name: labels for name in state["prior_findings"]}

    def _answer_rows(self, state, questions):
        for name, choice in self._choices(state).items():
            if self.refusal:
                yield name, {"type": "refusal"}
                continue
            labels = questions.get(name, next(iter(questions.values())))
            # Keep other response fields valid even when a scenario invents a name
            # or choice, so malformed distributions cannot mask that failure.
            predicted = choice if choice in labels else labels[0]
            yield (
                name,
                {
                    "type": "choice",
                    "choice": choice,
                    "probabilities": {
                        label: float(label == predicted) for label in labels
                    },
                    "confidence": 1.0,
                },
            )

    def test_runtime_override_cannot_share_the_review_secret_with_another_origin(self):
        policy = parse_configuration_text("schema: 1\n" + self.inference_policy)
        alternate = "https://alternate.invalid/v1"
        # An enabled Decision binds the plan before any runtime override.
        with self.assertRaisesRegex(
            ReviewInputError, "trusted inference plan changed"
        ) as caught:
            v6_provider_settings(
                policy,
                provider_base_url=alternate,
                allow_custom_endpoint=True,
            )
        self.assertEqual(caught.exception.diagnostic, "v6_workflow_plan_changed")

        # Independently preserve the original origin check for both adapters.
        with self.assertRaisesRegex(ReviewInputError, "same provider's HTTPS origin"):
            validate_hosted_decision_credential(
                policy.decision,
                backend=policy.inference.backend,
                base_url=alternate,
                credential_env=self.key_env,
            )

    def _seed_one_match(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.same = {(_fp(ORIGINAL), finding_instance_fingerprint(MOVED))}

    def test_native_refusal_preserves_thread_despite_fix_assessment(self):
        self._seed_one_match()
        self.refusal = True
        self._assert_failed_decision()

    def test_missing_usage_cannot_link_or_release_thread(self):
        self._seed_one_match()
        del self.usage["output_tokens"]
        self._assert_failed_decision()

    def test_unexpected_model_cannot_link_or_release_thread(self):
        self._seed_one_match()
        self.response_model = "unconfigured-model"
        self._assert_failed_decision()

    def test_distinct_choice_cannot_resolve_without_independent_fix_assessment(self):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self.new_findings = (MOVED,)
        self.fixed = []
        self._assert_failed_decision()


class CloudOllamaFindingEquivalenceTests(
    _HostedFindingEquivalenceScenarios, _PriorDispositionHarness
):
    key_env = "OLLAMA_API_KEY"
    decision_model = "clef"
    decision_url = "https://ollama.com/v1/systemone"
    inference_policy = """\
inference:
  backend: cloud-ollama
  model: fixture-review
decision:
  enabled: true
  provider: cloud-ollama
  model: clef
  api_key_env: OLLAMA_API_KEY
  allow_remote: true
"""

    def _decision_transport(self, request, *, timeout):
        sent = self._request_json(request)
        state = sent["state"]
        questions = self._expected_questions(state)
        self.assertEqual(set(sent["questions"]), set(questions))
        for name, question in sent["questions"].items():
            self.assertEqual(question["type"], "choice")
            self.assertTrue(question["instructions"])
            self.assertCountEqual(question["criteria"], questions[name])
        return self._wire_response(
            {
                "model": self.response_model,
                "answers": dict(self._answer_rows(state, questions)),
                "usage": self.usage,
            }
        )


class OpenAIFindingEquivalenceTests(
    _HostedFindingEquivalenceScenarios, _PriorDispositionHarness
):
    key_env = "OPENAI_API_KEY"
    decision_model = "gpt-6-luna"
    decision_url = "https://api.openai.com/v1/decisions"
    inference_policy = """\
inference:
  backend: openai-compatible
  model: fixture-review
decision:
  enabled: true
  provider: openai
  model: gpt-6-luna
  api_key_env: OPENAI_API_KEY
  allow_remote: true
"""

    incomplete_sibling = None

    def _assert_incomplete_sibling_preserves_both(self, kind):
        self._seed_review_envelope_and_thread(comments=(ORIGINAL,), review_head=FIRST)
        self._seed_review_envelope_and_thread(
            comments=(MISSING_ERROR,), review_head=SECOND
        )
        self.new_findings = (MOVED,)
        self.fixed = [ORIGINAL, MISSING_ERROR]
        self.same = {(_fp(ORIGINAL), finding_instance_fingerprint(MOVED))}
        self.incomplete_sibling = kind
        out, env = self._run()
        (packet,) = self.decisions
        self.assertEqual(len(packet["prior_findings"]), 2)
        self.assertEqual(
            [row["status"] for row in env["prior_finding_dispositions"]],
            ["uncertain", "uncertain"],
        )
        self.assertFalse(any(t["isResolved"] for t in self.pr.review_threads))
        self.assertEqual(out.get("resolved_thread_ids", []), [])
        self._assert_no_approval(out)

    def test_refused_sibling_does_not_apply_another_valid_answer(self):
        self._assert_incomplete_sibling_preserves_both("refused")

    def test_omitted_sibling_does_not_apply_another_valid_answer(self):
        self._assert_incomplete_sibling_preserves_both("missing")

    def _decision_transport(self, request, *, timeout):
        sent = self._request_json(request)
        (message,) = sent["input"]
        self.assertEqual(message["role"], "user")
        (content,) = message["content"]
        self.assertEqual(content["type"], "input_json")
        state = content["data"]
        questions = self._expected_questions(state)
        self.assertCountEqual([q["name"] for q in sent["questions"]], questions)
        for question in sent["questions"]:
            self.assertEqual(question["type"], "choice")
            self.assertTrue(question["instructions"])
            self.assertCountEqual(
                [c["value"] for c in question["choices"]], questions[question["name"]]
            )
            for choice in question["choices"]:
                self.assertTrue(choice["description"])
        answers = []
        for name, answer in self._answer_rows(state, questions):
            if answer["type"] == "refusal":
                answers.append({**answer, "name": name})
                continue
            probabilities = answer["probabilities"]
            answers.append(
                {
                    **answer,
                    "name": name,
                    "probabilities": [
                        {"value": label, "probability": value}
                        for label, value in probabilities.items()
                    ],
                }
            )
        # Native answers are matched by echoed name, never by array position.
        answers.reverse()
        if self.incomplete_sibling:
            row = answers.pop()
            if self.incomplete_sibling == "refused":
                answers.append({"name": row["name"], "type": "refusal"})
        return self._wire_response(
            {
                "model": self.response_model,
                "answers": answers,
                "usage": self.usage,
            }
        )


if __name__ == "__main__":
    unittest.main()
