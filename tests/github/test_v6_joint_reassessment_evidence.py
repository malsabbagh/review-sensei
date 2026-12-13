"""Installed V6 entry-point qualifications for exact multi-request reassessment."""

from __future__ import annotations

import hashlib
import json
import os
import unittest
from unittest.mock import patch

from review_sensei_github.v6_reassessment_evidence import (
    assess_group,
    dictionary_patches,
    extra_target_paths,
    quotes_changed_code,
)
from review_sensei_github.v6_recovery_ledger import (
    UnresolvedResultRecord,
    canonical_sha256,
    extract_v6_record_markers,
)
from review_sensei_github.v6_reply_reassessment import (
    V6PendingFinding,
    V6ReassessmentContext,
    reassess_v6_human_reply,
)

from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderRequest, ProviderResponse, ReviewComment
from review_sensei.providers.ollama import OllamaProvider
from tests.github.test_v6_one_writer_runner import HEAD_A
from tests.github.test_v6_wave2b_integration import _Wave2BHarness
from tests.support.provider_common_flow_contract import ollama_recording_opener

_A, _B = "src/producer.py", "src/consumer.py"
_WITNESS = {
    _A: "+return validate_produced_record(record)",
    _B: "+return validate_consumed_record(record)",
}
_REPLY = "Both the producer and the consumer now validate every accepted record."
_BODY = "Check the producer/consumer contract: both must validate before accepting the record."


def _decode(encoded):
    lines = encoded["lines"]
    return {
        path: "".join(x if isinstance(x, str) else lines[x[0]] * x[1] for x in file)
        for path, file in encoded["files"].items()
    }


class EncodingTests(unittest.TestCase):
    def test_all_literal_bytes_round_trip_on_all_paths(self):
        src = {
            "résumé.py": "⛵\r\n\r\n\r\nx\u2028y",
            "filé": "\r\n" * 7 + "no final newline",
        }
        self.assertEqual(_decode(dictionary_patches(src)), src)

    def test_mixed_findings_do_not_borrow_each_others_witness_sets(self):
        f1 = V6PendingFinding(
            "a" * 64, "a", "Confirm both validators.", required_paths=("b",)
        )
        f2 = V6PendingFinding("b" * 64, "c", "Confirm the written record.")
        witnesses = {p: "+current code " + p for p in ("a", "b", "c")}
        context = V6ReassessmentContext(
            HEAD_A,
            "b" * 40,
            (f1, f2),
            {p: "@@ -0,0 +1 @@\n" + line + "\n" for p, line in witnesses.items()},
            _REPLY,
            immutable_evidence=True,
        )

        class Provider:
            name = "fixture"
            model = "fixture"

            def complete(inner, request):
                frame = json.loads(request.prompt.split("\n", 1)[1])
                self.assertEqual(
                    [it["required_paths"] for it in frame["pending_findings"]],
                    [["a", "b"], ["c"]],
                )
                return ProviderResponse(
                    provider="fixture",
                    text=json.dumps(
                        {
                            "group_sha256": frame["group_sha256"],
                            "reply_body": "Checked the three exact inputs together.",
                            "assessments": [
                                {
                                    "fingerprint": f.fingerprint,
                                    "disposition": "addressed",
                                    "rationale": _REPLY,
                                    "reply_excerpt": _REPLY,
                                    "diff_excerpt": witnesses[f.path],
                                    "path_witnesses": {
                                        p: witnesses[p] for p in f.evidence_paths
                                    },
                                }
                                for f in (f1, f2)
                            ],
                        }
                    ),
                )

        result = reassess_v6_human_reply(provider=Provider(), context=context)
        self.assertEqual(result.cleared_fingerprints, (f1.fingerprint, f2.fingerprint))
        self.assertEqual(result.provider_calls, 1)

    def test_call_and_aggregate_prompt_limits_preflight_before_any_part(self):
        data = {
            _A: "+changing a substantive line\n" * 3000,
            _B: "-removing a different long row\n" * 3010,
        }
        for n, b, reason in (
            (1, 10**7, "provider_call_limit"),
            (20, 1000, "prompt_budget"),
        ):
            with (
                self.subTest(reason=reason),
                self.assertRaises(ReviewInputError) as error,
            ):
                assess_group(
                    head=HEAD_A,
                    base="b" * 40,
                    findings=[],
                    reply=_REPLY,
                    patches=data,
                    limit=48000,
                    available_calls=n,
                    available_bytes=b,
                    dispatch=lambda *_: self.fail("preflight spent provider capacity"),
                )
            self.assertEqual(error.exception.diagnostic, reason)

    def test_path_headers_and_unchanged_context_are_not_change_witnesses(self):
        patch = "--- a/src/producer.py\n+++ b/src/producer.py\n@@ -1,2 +1,2 @@\n context line\n-old exact value\n+new exact value\n"
        self.assertFalse(quotes_changed_code("+++ b/src/producer.py", patch))
        self.assertFalse(quotes_changed_code(" context line", patch))
        self.assertFalse(
            quotes_changed_code(
                "+++ b/src/producer.py\n@@ -1,2 +1,2 @@\n context line\n-o", patch
            )
        )
        self.assertFalse(
            quotes_changed_code("      +x      ", "@@ -1 +1 @@\n+      +x      \n")
        )
        self.assertTrue(quotes_changed_code("new exact value", patch))
        self.assertTrue(quotes_changed_code("old exact value\n+new exact value", patch))

    def test_invalid_or_sensitive_scope_cannot_degrade_into_anchor_only(self):
        for field in (
            "{}",
            "[]",
            '["../outside"]',
            '[".env"]',
            '["a", "a"]',
            '["dist/x.js"]',
            '["src/b"]\nEvidence paths: ["src/a"]',
        ):
            with self.subTest(field=field), self.assertRaises(ReviewInputError):
                extra_target_paths("Explanation\nEvidence paths: " + field)


class JointReassessmentCLI(_Wave2BHarness):
    def _http_get(self, method, path, *, token, body=None, timeout_seconds=None):
        self.assertIsNone(body)
        return super()._http_get(method, path, token=token)

    def setUp(self):
        super().setUp()
        self.enterContext(
            patch("socket.socket.connect", side_effect=AssertionError("offline"))
        )
        self.reassessment_base = {
            p: ("old " + "δ" * 92 + "\n") * 318 + "return record\n" for p in (_A, _B)
        }
        self.reassessment_head = {
            p: ("new " + "ϐ" * 91 + "\n") * 318 + _WITNESS[p][1:] + "\n"
            for p in (_A, _B)
        }
        self.files = [
            {"filename": p, "status": "modified", "patch": "+untrusted REST prefix"}
            for p in (_A, _B)
        ]
        (self.fp,) = self._seed_review_envelope_and_thread(
            comments=(ReviewComment(_A, 2, _BODY, needs_human=True),)
        )
        self.source_comment.update(
            id=729,
            body=f'@sensei reassess finding {self.fp} commit {HEAD_A}\n{_REPLY}\nEvidence paths: ["{_B}"]',
        )
        self.fragments: dict[str, list[str]] = {}
        self.modified = None
        self.joint = None
        self.provider.complete.side_effect = self._reply
        self.registry.return_value.create.return_value = OllamaProvider(
            model="fixture", opener=ollama_recording_opener(self.provider.complete)
        )

    def _reply(self, request: ProviderRequest):
        self.assertLessEqual(len(request.prompt.encode()), request.max_prompt_bytes)
        ref = json.loads(request.prompt.split("\n", 1)[1])
        self.assertEqual(ref["head_sha"], HEAD_A)
        self.assertEqual(ref["base_sha"], self.pull["base"]["sha"])
        self.assertEqual(ref["human_reply"], _REPLY)
        self.assertEqual(ref["pending_findings"][0]["required_paths"], [_A, _B])
        if "piece_sha256" in ref:
            chunks = self.fragments.setdefault(ref["path"], [])
            self.assertEqual(ref["offset_bytes"], len("".join(chunks).encode()))
            chunks.append(ref["exact_patch_part"])
            body = {
                "piece_sha256": ref["piece_sha256"],
                "coverage": "checked",
                "read_excerpt": ref["exact_patch_part"][:80],
                "observation": "needs_joint",
            }
            if self.modified == "piece" and ref["path"] == _B:
                body["coverage"] = "incomplete"
            if self.modified == "contrary" and ref["path"] == _B:
                body["observation"] = "contradiction"
            if self.modified == "wrong_piece_witness" and ref["path"] == _B:
                body["read_excerpt"] = "not an authentic part of any patch"
        else:
            self.joint = ref["group_sha256"]
            patches = _decode(ref["dictionary_patches"])
            self.assertEqual(
                patches, {p: "".join(d) for p, d in self.fragments.items()}
            )
            for path in (_A, _B):
                self.assertIn(_WITNESS[path], patches[path])
            witnesses = dict(_WITNESS)
            if self.modified == "witness":
                witnesses.pop(_B)
            if self.modified == "foreign_witness":
                witnesses[_B] = _WITNESS[_A]
            body = {
                "group_sha256": self.joint if self.modified != "identity" else "f" * 64,
                "reply_body": "Checked the joint producer-consumer validation contract.",
                "assessments": [
                    {
                        "fingerprint": self.fp,
                        "disposition": "addressed",
                        "rationale": _REPLY,
                        "reply_excerpt": _REPLY,
                        "diff_excerpt": _WITNESS[_A],
                        "path_witnesses": witnesses,
                    }
                ],
            }
        return ProviderResponse(text=json.dumps(body), provider="fixture")

    def _held(self):
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertNotIn("APPROVED", [r["state"] for r in self.pr.reviews])

    def test_full_immutable_group_survives_restart_and_can_clear_the_finding(self):
        app = self.pr.handle_app

        class Interrupt(BaseException):
            pass

        def interrupt(call):
            response = app(call)
            body = (call.get("body") or {}).get("body", "")
            if call["method"] == "POST" and any(
                isinstance(r, UnresolvedResultRecord)
                and r.operation_id.endswith("issue_reply:729")
                for r in extract_v6_record_markers(body)
            ):
                raise Interrupt()
            return response

        with (
            patch.object(self.pr, "handle_app", side_effect=interrupt),
            self.assertRaises(Interrupt),
        ):
            self._invoke_cli("issue_comment")
        calls = self.provider.complete.call_count
        self.assertGreaterEqual(calls, 5)
        self.assertIsNotNone(self.joint)
        self._held()
        self.provider.complete.side_effect = AssertionError(
            "restart repeated inference"
        )
        self.reassessment_reads.clear()
        resumed = self.tmp / "restart"
        resumed.mkdir()
        (resumed / ".reviewsensei.yml").write_bytes(
            (self.tmp / ".reviewsensei.yml").read_bytes()
        )
        with (
            patch.object(self, "tmp", resumed),
            patch.object(self.pr, "run_id", 5003),
            patch.dict(os.environ, {"GITHUB_RUN_ID": "5003"}),
        ):
            rc, result = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, result)
        self.assertEqual(result["model_calls_started"], 0)
        self.assertFalse(self.reassessment_reads)
        self.assertEqual(self.provider.complete.call_count, calls)
        self.assertTrue(self.pr.review_threads[0]["isResolved"])
        records = [
            r.findings_payload[0]["reassessment"]
            for comment in self.pr.comments
            for r in extract_v6_record_markers(comment["body"], strict=False)
            if isinstance(r, UnresolvedResultRecord)
            and r.operation_id.endswith("issue_reply:729")
        ]
        self.assertEqual(records[0]["joint_evidence_sha256"], self.joint)
        self.assertEqual(
            records[0]["target"]["file_evidence_sha256"],
            canonical_sha256([_A, "".join(self.fragments[_A])]),
        )
        self.assertEqual(dict(records[0]["assessments"][0]["path_witnesses"]), _WITNESS)

    def test_unchecked_last_part_cannot_reach_joint_or_clear(self):
        self.modified = "piece"
        rc, result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, result)
        self.assertEqual(result["diagnostic"], "v6_reassessment_piece_unverified")
        self.assertIsNone(self.joint)
        self._held()

    def test_contrary_code_in_later_file_vetoes_the_joint_verdict(self):
        self.modified = "contrary"
        _, result = self._invoke_cli("issue_comment")
        self.assertEqual(result["diagnostic"], "v6_reassessment_piece_conflict")
        self.assertIsNone(self.joint)
        self._held()

    def test_a_piece_readback_must_quote_that_actual_piece(self):
        self.modified = "wrong_piece_witness"
        _, result = self._invoke_cli("issue_comment")
        self.assertEqual(result["diagnostic"], "v6_reassessment_piece_unverified")
        self.assertIsNone(self.joint)
        self._held()

    def test_final_does_not_clear_without_second_path_witness(self):
        self.modified = "witness"
        _, result = self._invoke_cli("issue_comment")
        self.assertIsNotNone(self.joint, result)
        self._held()

    def test_literal_witness_cannot_be_borrowed_from_the_other_file(self):
        self.modified = "foreign_witness"
        _, result = self._invoke_cli("issue_comment")
        self.assertIsNotNone(self.joint, result)
        self._held()

    def test_joint_for_a_different_group_is_rejected(self):
        self.modified = "identity"
        rc, result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, result)
        self.assertEqual(result["diagnostic"], "v6_reassessment_joint_unverified")
        self._held()

    def test_missing_immutable_secondary_file_with_rest_prefix_withholds_without_call(
        self,
    ):
        self.reassessment_base.pop(_B)
        self.reassessment_head.pop(_B)
        rc, result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, result)
        self.assertEqual(result["diagnostic"], "v6_reassessment_diff_unverified")
        self.provider.complete.assert_not_called()
        self._held()

    def test_quoted_scope_alone_cannot_supply_a_factual_explanation(self):
        self.source_comment["body"] = (
            f'@sensei reassess finding {self.fp} commit {HEAD_A}\n  EVIDENCE PATHS: ["{_B}"]'
        )
        rc, result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, result)
        self.assertEqual(result["diagnostic"], "v6_reassessment_human_reply_missing")
        self.provider.complete.assert_not_called()
        self._held()

    def test_pure_rename_with_no_changed_text_is_not_invented_support(self):
        self.reassessment_head.pop(_B)
        self.reassessment_head[_B + ".new"] = self.reassessment_base[_B]
        self.files[1].update(
            filename=_B + ".new", status="renamed", previous_filename=_B
        )
        rc, result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, result)
        self.assertEqual(result["diagnostic"], "v6_reassessment_diff_unverified")
        self.provider.complete.assert_not_called()
        self._held()

    def test_deleted_file_only_supplies_its_exact_removed_lines(self):
        self.reassessment_head.pop(_B)
        self.files[1].update(status="removed", patch=_WITNESS[_B])
        seen = []

        def refuse_last(req):
            ref = json.loads(req.prompt.split("\n", 1)[1])
            if ref.get("path") == _B:
                seen.append(ref["exact_patch_part"])
            if "piece_sha256" in ref:
                return ProviderResponse(
                    text=json.dumps(
                        {
                            "coverage": "checked",
                            "piece_sha256": ref["piece_sha256"],
                            "read_excerpt": ref["exact_patch_part"][:64],
                            "observation": "needs_joint",
                        }
                    ),
                    provider="fixture",
                )
            return ProviderResponse(
                text=json.dumps(
                    {
                        "group_sha256": ref["group_sha256"],
                        "reply_body": "Cannot verify a removed consumer.",
                        "assessments": [
                            {
                                "fingerprint": self.fp,
                                "disposition": "unresolved",
                                "rationale": "The consumer was deleted.",
                            }
                        ],
                    }
                ),
                provider="fixture",
            )

        self.provider.complete.side_effect = refuse_last
        _, result = self._invoke_cli("issue_comment")
        exact = "".join(seen)
        self.assertIn("+++ /dev/null", exact, result)
        self.assertIn("-return record", exact)
        self.assertNotIn(_WITNESS[_B], exact)
        self._held()

    def test_indivisible_unique_group_fails_closed_without_spending_on_prefixes(self):
        self.reassessment_head[_B] = "".join(
            hashlib.sha256(str(i).encode()).hexdigest() + "\n" for i in range(4500)
        )
        rc, result = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, result)
        self.assertEqual(result["diagnostic"], "v6_reassessment_diff_does_not_fit")
        self.provider.complete.assert_not_called()
        self._held()
