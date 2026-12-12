"""V6 entry point, real aggregate decision adapter, synthetic GitHub/HTTP."""

import io
import json
import os
from functools import partial
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei_github import v6_pilot_runner
from review_sensei_github.v6_fresh_analysis import restore_v6_finding
from review_sensei_github.v6_recovery_ledger import (
    BatchPlanRecord,
    UnresolvedResultRecord,
    extract_v6_record_markers,
)

from review_sensei.decision_provider import canonical, digest
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.review_decision_contract import MAX_PACKET_BYTES
from tests.test_v6_wave2b_integration import HEAD_A, _Wave2BHarness


class V6DecisionRequestPackingTests(_Wave2BHarness):
    def test_large_three_candidate_group_publishes_complete_review_without_approval(
        self,
    ):
        paths = [f"src/item_{i}.py" for i in range(3)]
        self.reassessment_base = {}
        self.reassessment_head = {}
        self.files = []
        findings = []
        for i, path in enumerate(paths):
            old = f"field = {i}\n"
            # Preserve 5,800 UTF-8 evidence bytes per path and some escaping,
            # but keep the full primary wire request below its separate ceiling.
            evidence = "é" * 512 + "x" * 4_776
            new = f"field = {i} + '{evidence}'\n"
            self.reassessment_base[path] = old
            self.reassessment_head[path] = new
            self.files.append(
                {
                    "filename": path,
                    "status": "modified",
                    "patch": f"@@ -1 +1 @@\n-{old}+{new}",
                }
            )
            findings.append(
                {
                    "path": path,
                    "line": 1,
                    "body": f"The expression in file {i} adds a string to an integer and raises TypeError.",
                    "severity": "high",
                    "blocking": True,
                }
            )
        self.assertGreater(
            sum(len(text.encode("utf-8")) for text in self.reassessment_head.values()),
            MAX_PACKET_BYTES,
        )
        (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\n"
            "inference:\n  backend: cloud-ollama\n  model: fixture-review\n"
            "decision:\n  enabled: true\n  provider: cloud-ollama\n"
            "  model: clef\n  allow_remote: true\n  api_key_env: OLLAMA_API_KEY\n"
            "github:\n  writes: true\n  reviews: auto-approve\n"
            "advanced:\n  review_work:\n    mode: unified\n",
            encoding="utf-8",
        )

        def review_response(request, **kwargs):
            self.assertEqual(request.full_url, "https://ollama.com/api/generate")
            prompt = json.loads(request.data)["prompt"]
            diff = prompt.split("<pull-request-diff>", 1)[1]
            self.assertTrue(
                all(f"diff --git a/{path} b/{path}" in diff for path in paths)
            )
            return io.BytesIO(
                canonical(
                    {
                        "model": "fixture-review",
                        "done": True,
                        "done_reason": "stop",
                        "response": canonical(
                            {
                                "summary": "Synthetic typed expressions",
                                "comments": findings,
                            }
                        ),
                    }
                ).encode()
            )

        # The harness supplies provider input from exact synthetic blob IDs and
        # an independent fake PR surface for reads/writes. Pass through Git data.
        git = v6_pilot_runner.UrllibGitHubTransport()
        old_read = self.pr.handle_wf

        def workflow_read(call):
            if "/compare/" in call["path"] or "/git/" in call["path"]:
                return git.request(**call)
            return old_read(call)

        self.pr.handle_wf = workflow_read
        dispatched = []

        def respond(req, *, timeout):
            self.assertEqual(req.full_url, "https://ollama.com/v1/systemone")
            wire = json.loads(req.data)
            self.assertEqual(wire["model"], "clef")
            state = wire["state"]
            self.assertLessEqual(len(canonical(state).encode()), MAX_PACKET_BYTES)
            self.assertEqual(state["head_sha"], HEAD_A)
            for packet in state["candidates"]:
                (evidence,) = packet["evidence"]
                exact = self.reassessment_head[packet["original"]["path"]].rstrip("\n")
                self.assertIn("+" + exact, evidence["text"])
                self.assertEqual(evidence["sha256"], digest(evidence["text"]))
            dispatched.append((state, len(req.data)))
            picks = {
                "kind": "behavioral_defect",
                "evidence": "supported",
                "next": "continue",
                "duplicate": "different_concern",
            }
            answers = {}
            for name, question in wire["questions"].items():
                chosen = picks[name.rsplit("_", 1)[1]]
                answers[name] = {
                    "type": "choice",
                    "choice": chosen,
                    "confidence": 1.0,
                    "probabilities": {
                        choice: float(choice == chosen)
                        for choice in question["criteria"]
                    },
                }
            return io.BytesIO(
                canonical(
                    {
                        "model": "clef",
                        "answers": answers,
                        "usage": {"input_tokens": 10, "output_tokens": 1},
                    }
                ).encode()
            )

        with (
            patch.dict(os.environ, {"OLLAMA_API_KEY": "fixture"}),
            patch(
                "review_sensei.providers.registry.OllamaProvider",
                partial(OllamaProvider, opener=review_response),
            ),
            patch(
                "review_sensei.providers.decision.build_opener",
                return_value=SimpleNamespace(open=respond),
            ),
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network"),
            ),
        ):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(outcome["status"], "completed")
        [plan] = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, BatchPlanRecord)
        ]
        self.assertEqual(len(plan.batches), 1)
        self.assertEqual(len(dispatched), 2)
        ids = [[c["candidate_id"] for c in s["candidates"]] for s, _ in dispatched]
        self.assertEqual(ids, [["c0000", "c0001"], ["c0002"]])
        [result] = [
            rec
            for comment in self.pr.comments
            for rec in extract_v6_record_markers(comment["body"])
            if isinstance(rec, UnresolvedResultRecord) and rec.pr_head_sha == HEAD_A
        ]
        envelope = result.findings_payload[0]
        decision = envelope["decision_pass"]
        self.assertEqual(decision["status"], "complete")
        self.assertEqual(decision["calls"], 2)
        self.assertEqual(decision["input_bytes"], sum(size for _, size in dispatched))
        self.assertEqual(decision["unprocessed_reasons"], {})
        self.assertTrue(
            all(restore_v6_finding(c).blocks_approval for c in envelope["findings"])
        )
        self.assertEqual(outcome["check_conclusion"], "failure")
        self.assertNotIn("approval_review_id", outcome)
