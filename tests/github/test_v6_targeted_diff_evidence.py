"""Exercise discovery context requests through the automatic v6-run CLI."""

from __future__ import annotations

import difflib
import hashlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from functools import partial
from pathlib import Path
from unittest.mock import patch

from review_sensei_github import v6_fresh_analysis, v6_pilot_runner
from review_sensei_github.v6_finding_history import PriorFinding, PriorFindingHistory
from review_sensei_github.v6_fresh_analysis import (
    _targeted_diff_evidence,
    prepare_v6_fresh_analysis_context,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    UnresolvedResultRecord,
    extract_v6_record_markers,
)

from review_sensei.configuration import ReviewWorkBudgets
from review_sensei.diff import analyze_diff
from review_sensei.discovery_work import _targeted_work_fits
from review_sensei.errors import ReviewFormatError, ReviewInputError
from review_sensei.evidence import (
    EvidenceRecord,
    EvidenceSnapshot,
    TargetedDiffEvidence,
    evidence_digest,
    patch_diff,
)
from review_sensei.execution import classify_invalid_provider_output
from review_sensei.models import (
    ProviderResponse,
    ReviewDocument,
    ReviewLensContext,
    ReviewRequest,
)
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.review_decision_evidence import (
    PinnedEvidenceExcerpt,
    original_head_range,
)
from review_sensei.scope import (
    MAX_REQUESTED_HEAD_LINES,
    ContextRequest,
    RequestedHeadRange,
    ScopeRequestDenied,
    ScopeValueInvalid,
    TargetedScopeValidator,
    parse_context_requests,
)
from review_sensei.service import ReviewService
from review_sensei.validation import DEFAULT_TOTAL_WORK_BUDGET
from review_sensei.work_recovery import WorkRecoveryStore
from tests.core.test_service import FakeProvider
from tests.github.test_v6_wave2b_integration import BASE_SHA, HEAD_A, _Wave2BHarness
from tests.qualification.qualify_v6_installed_convergence import POLICY
from tests.qualification.v6_qualification_provider import install
from tests.support.provider_common_flow_contract import recording_ollama


def request_for(path: str, *, reference: str = "app.py") -> dict:
    return {
        "context_requests": [
            {
                "kind": "joint",
                "reference": reference,
                "required_paths": [path],
                "reason": "Check the units used by the caller.",
            }
        ]
    }


class V6TargetedDiffEvidenceTests(_Wave2BHarness):
    def setUp(self):
        super().setUp()
        self.prompts = []
        self.reads_at_dispatch = []
        self.decisions = []
        self.reassessment_base = {
            "app.py": "price = cents\n",
            "units.py": "cents = 1\n",
            "notes.txt": "other old\n",
            "unchanged.txt": "UNREQUESTED_UNCHANGED_BYTES\n",
        }
        self.reassessment_head = {
            **self.reassessment_base,
            "app.py": "price = cents * 100\n",
            "units.py": "cents = 100\n",
            "notes.txt": "UNRELATED_DIFF_BYTES\n",
        }
        self.materialize_changes()
        self.policy = self.tmp / ".reviewsensei.yml"
        self.policy.write_text(POLICY)
        original = self.pr.handle_wf

        def read(call):
            if "/compare/" in call["path"] or "/git/" in call["path"]:
                return self.git.request(**call)
            return original(call)

        self.pr.handle_wf = read
        # Force ordinary small files into separate outer batches with the real planner.
        self.sandbox.enter_context(
            patch.object(
                v6_pilot_runner,
                "prepare_v6_fresh_analysis_context",
                partial(prepare_v6_fresh_analysis_context, batch_max_files=1),
            )
        )
        install(self.sandbox, {}, self.decisions)

    def materialize_changes(self):
        self.files = []
        for path, head in self.reassessment_head.items():
            base = self.reassessment_base[path]
            if head != base:
                patch_lines = list(
                    difflib.unified_diff(base.splitlines(True), head.splitlines(True))
                )[2:]
                self.files.append(
                    {
                        "filename": path,
                        "status": "modified",
                        "patch": "".join(patch_lines),
                    }
                )

        self.git = v6_pilot_runner.UrllibGitHubTransport()

    def run_review(self, replies, *, fenced=False):
        responses = iter(replies)
        attempts = 0

        def respond(request):
            nonlocal attempts
            self.prompts.append(request.prompt)
            self.reads_at_dispatch.append(tuple(self.reassessment_reads))
            output = {"summary": "Reviewed.", "comments": []}
            if "+price = cents * 100" in request.prompt:
                attempts += 1
                reply = next(responses)
                if isinstance(reply, str):
                    return ProviderResponse(reply, "ollama")
                output.update(reply(request.prompt) if callable(reply) else reply)
            text = json.dumps(output)
            if fenced:
                text = f"```json\n{text}\n```"
            return ProviderResponse(text, "ollama")

        with recording_ollama(respond):
            rc, outcome = self._invoke_cli("pull_request")
        # An unexpected extra dispatch must not pass by exhausting the fixture.
        self.assertEqual(attempts, len(replies), outcome)
        return rc, outcome

    def test_wire_packed_hosted_plan_and_inventory_survive_cold_recovery(self):
        prepared = []
        dispatched = []
        primary_prompts = []

        def prepare(**kwargs):
            context = prepare_v6_fresh_analysis_context(batch_max_files=1, **kwargs)
            self.assertIsNotNone(context.primary_input_window_bytes)
            prepared.append(
                (
                    context.inventory_sha256,
                    tuple(
                        (item.batch_id, item.primary_hunk_ids, item.prompt_bytes)
                        for item in context.planned_batches
                    ),
                )
            )
            return context

        def opener(request, **kwargs):
            prompt = json.loads(request.data)["prompt"]
            bridge = "Targeted diff evidence for the final context wave." in prompt
            is_app = "+price = cents * 100" in prompt
            self.assertNotIn("UNREQUESTED_UNCHANGED_BYTES", prompt)
            self.assertLessEqual(len(request.data), 48 * 1024)
            dispatched.append((is_app, bridge))
            response = {"summary": "Inspected.", "comments": []}
            if is_app and not bridge:
                primary_prompts.append(prompt)
                correction = "<review-output-correction>" in prompt
                response.update(
                    request_for("units.py" if correction else "unchanged.txt")
                )
            elif is_app:
                self.assertIn("+cents = 100", prompt)
                self.assertNotIn("UNRELATED_DIFF_BYTES", prompt)
            return io.BytesIO(json.dumps({"response": json.dumps(response)}).encode())

        class InterruptedAfterOutput(BaseException):
            pass

        original = self.pr.handle_app

        def interrupt_after_output(call):
            response = original(call)
            body = (call.get("body") or {}).get("body", "")
            if call["method"] == "POST" and any(
                isinstance(record, BatchOutputRecord)
                for record in extract_v6_record_markers(body)
            ):
                raise InterruptedAfterOutput()
            return response

        with (
            patch.object(
                v6_pilot_runner,
                "prepare_v6_fresh_analysis_context",
                side_effect=prepare,
            ),
            patch(
                "review_sensei.providers.registry.OllamaProvider",
                partial(OllamaProvider, opener=opener),
            ),
        ):
            with (
                patch.object(self.pr, "handle_app", side_effect=interrupt_after_output),
                self.assertRaises(InterruptedAfterOutput),
            ):
                self._invoke_cli("pull_request")
            self.assertEqual(dispatched, [(True, False), (True, False), (True, True)])
            self.assertEqual(len(primary_prompts), 2)
            self.assertEqual(
                primary_prompts[1].split("<review-output-correction>")[0].rstrip(),
                primary_prompts[0].rstrip(),
            )
            self.assertIn("<pr-batch-inventory ", primary_prompts[0])
            self.assertNotIn("UNREQUESTED_UNCHANGED_BYTES", primary_prompts[1])
            self.assertFalse(self.pr.reviews)
            rc, resumed = self._invoke_cli("pull_request")

        self.assertEqual((rc, resumed["status"]), (0, "completed"), resumed)
        self.assertEqual(resumed["model_calls_started"], 2)
        self.assertEqual(resumed["operation_model_calls_total"], 5)
        self.assertEqual(
            dispatched,
            [
                (True, False),
                (True, False),
                (True, True),
                (False, False),
                (False, False),
            ],
        )
        self.assertGreaterEqual(len(prepared), 2)
        self.assertTrue(all(value == prepared[0] for value in prepared[1:]))
        [plan] = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, BatchPlanRecord)
        ]
        self.assertEqual(plan.inventory_sha256, prepared[0][0])
        self.assertEqual(
            tuple(item["batch_id"] for item in plan.batches),
            tuple(value[0] for value in prepared[0][1]),
        )

    def _exercise_final_primary_wire_admission(self, *, mandatory: bool):
        self.policy.write_text(POLICY + "    batch_prompt_bytes: 16384\n")
        dispatched = []
        inventory_sizes = []
        original_builder = v6_fresh_analysis.build_v6_batch_instructions
        late_instructions = "Required guidance: " + "🧭" * 1600

        def late_builder(**kwargs):
            size = kwargs["max_inventory_bytes"]
            inventory_sizes.append(size)
            instructions = original_builder(**kwargs)
            if mandatory or size:
                return "\n\n".join(filter(None, (instructions, late_instructions)))
            return instructions

        def opener(request, **kwargs):
            prompt = json.loads(request.data)["prompt"]
            self.assertNotIn(late_instructions, prompt)
            dispatched.append(len(request.data))
            response = json.dumps({"summary": "Inspected.", "comments": []})
            return io.BytesIO(json.dumps({"response": response}).encode())

        with (
            patch.object(
                v6_fresh_analysis,
                "build_v6_batch_instructions",
                side_effect=late_builder,
            ),
            patch(
                "review_sensei.providers.registry.OllamaProvider",
                partial(OllamaProvider, opener=opener),
            ),
        ):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertIn(0, inventory_sizes)
        plans = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, BatchPlanRecord)
        ]
        if mandatory:
            self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
            self.assertEqual(outcome["blocker"], "v6_primary_wire_plan_unfit")
            self.assertEqual(outcome["model_calls_started"], 0)
            self.assertEqual(dispatched, [])
            self.assertEqual(plans, [])
            self.assertEqual(self.pr.reviews, [])
        else:
            self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
            self.assertEqual(len(dispatched), 3)
            self.assertTrue(all(size <= 16384 for size in dispatched))
            [plan] = plans
            self.assertEqual(len(plan.batches), 3)
            self.assertFalse(plan.non_text_changes)

    def test_final_wire_admission_drops_only_the_oversized_optional_display(self):
        self._exercise_final_primary_wire_admission(mandatory=False)

    def test_final_wire_admission_holds_when_mandatory_bytes_still_do_not_fit(self):
        self._exercise_final_primary_wire_admission(mandatory=True)

    def test_wire_plan_scopes_prior_instructions_without_losing_any_obligation(self):
        self.policy.write_text(POLICY + "    batch_prompt_bytes: 16384\n")
        prior_head = "e" * 40
        change_required = "FIX_REQUIRED before using the new input."
        human_required = "HUMAN_REQUIRED confirm the units used by the caller."
        promoted = "PROMOTED_REQUIRED the inherited issue blocks approval."
        history_rows = []
        for idx, (path, body, blocking, needs_human) in enumerate(
            [
                ("old_app.py", change_required, True, False),
                ("old_app.py", human_required, False, True),
                ("old_app.py", promoted, False, False),
                *[
                    (
                        "old_app.py" if idx < 12 else "other_prior.py",
                        f"OPTIONAL_HISTORY_{idx:02d} " + "🧭" * 230,
                        False,
                        False,
                    )
                    for idx in range(22)
                ],
            ]
        ):
            history_rows.append(
                PriorFinding(
                    fingerprint=hashlib.sha256(str(idx).encode()).hexdigest(),
                    path=path,
                    line=None,
                    side="FILE",
                    body=body,
                    blocking=blocking,
                    effective_blocking=True if body == promoted else None,
                    needs_human=needs_human,
                    prior_head_sha=prior_head,
                )
            )
        history = PriorFindingHistory(
            prior_head_sha=prior_head,
            prior_findings=tuple(history_rows),
            incremental_renames={"old_app.py": "app.py"},
            source="ledger",
        )
        prompts = []
        requests = []
        verification_inventories = []
        original_run = ReviewService.run

        def no_current_proof(context, **kwargs):
            verification_inventories.append(context.prior_findings)
            return {}, 0

        def record_run(service, request, **kwargs):
            requests.append(request)
            return original_run(service, request, **kwargs)

        def opener(request, **kwargs):
            self.assertLessEqual(len(request.data), 16384)
            prompts.append(json.loads(request.data)["prompt"])
            return io.BytesIO(
                b'{"response":"{\\"summary\\":\\"Inspected.\\",\\"comments\\":[]}"}'
            )

        with (
            patch.object(
                v6_fresh_analysis, "load_prior_finding_history", return_value=history
            ),
            patch.object(
                v6_fresh_analysis,
                "verify_context_carried_forward_fixes",
                side_effect=no_current_proof,
            ),
            patch(
                "review_sensei_github.v6_recovery_engine.verify_context_carried_forward_fixes",
                side_effect=no_current_proof,
            ),
            patch(
                "review_sensei.providers.registry.OllamaProvider",
                partial(OllamaProvider, opener=opener),
            ),
            patch.object(ReviewService, "run", record_run),
        ):
            rc, outcome = self._invoke_cli("pull_request")
            replay_rc, replay = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["check_conclusion"]), (0, "failure"), outcome)
        self.assertNotIn("approval_review_id", outcome)
        self.assertEqual((replay_rc, replay["model_calls_started"]), (0, 0), replay)
        self.assertNotIn("approval_review_id", replay)
        self.assertEqual(len(prompts), 3)
        self.assertEqual(verification_inventories, [tuple(history_rows)])
        [app_request] = [r for r in requests if "+price = cents" in r.diff]
        self.assertEqual(
            app_request.metadata["prior_finding_fingerprints"].split(","),
            [row.fingerprint for row in history_rows if row.path == "old_app.py"],
        )
        [app_prompt] = [p for p in prompts if "+price = cents" in p]
        self.assertIn(change_required, app_prompt)
        self.assertIn(human_required, app_prompt)
        self.assertIn(promoted, app_prompt)
        self.assertTrue(all("OPTIONAL_HISTORY_" not in p for p in prompts))
        for prompt in prompts:
            if prompt != app_prompt:
                self.assertNotIn(change_required, prompt)
                self.assertNotIn(human_required, prompt)
                self.assertNotIn(promoted, prompt)
        [plan] = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, BatchPlanRecord)
        ]
        self.assertEqual(len(plan.batches), 3)
        self.assertFalse(plan.non_text_changes)
        [envelope] = [
            record.findings_payload[0]
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, UnresolvedResultRecord)
        ]
        self.assertEqual(
            [row["body"] for row in envelope["carried_forward_findings"]],
            [row.body for row in history_rows],
        )
        self.assertEqual(
            {row["status"] for row in envelope["prior_finding_dispositions"]},
            {"uncertain"},
        )
        self.assertEqual(len(envelope["prior_finding_dispositions"]), len(history_rows))

    def exercise_caller_range(
        self, *, guarded, lines=(2, 3), budget=None, drop_range=False
    ):
        self.reassessment_base = {
            "a_helper.py": "def fee(units):\n    return max(0, units) * 2\n",
            "b_caller.py": "def bill(units):\n    existing_check(units)\n    return fee(units)\n\noutside = 'old caller marker'\n",
        }
        caller = (
            "    if units < 0: raise ValueError('negative units')\n"
            if guarded
            else "    record_units(units)\n"
        )
        self.reassessment_head = {
            "a_helper.py": "def fee(units):\n    return units * 2\n",
            "b_caller.py": "def bill(units):\n"
            + caller
            + "    return fee(units)\n\noutside = 'new caller marker'\n",
        }
        self.materialize_changes()
        self.policy.write_text(
            POLICY
            + "  context:\n    symbol_context:\n      enabled: false\n"
            + (f"  resources:\n    max_provider_calls: {budget}\n" if budget else "")
        )
        requests = 0
        excerpt = None

        def respond(req):
            nonlocal requests, excerpt
            prompt = req.prompt
            self.prompts.append(prompt)
            self.reads_at_dispatch.append(tuple(self.reassessment_reads))
            reply = {"summary": "Reviewed.", "comments": []}
            if "+++ b/a_helper.py" in prompt:
                if "Targeted diff evidence for the final context wave." in prompt:
                    evidence = json.loads(
                        next(
                            row
                            for row in prompt.splitlines()
                            if row.startswith('{"base_sha":')
                        )
                    )
                    [excerpt] = evidence["head_excerpts"]
                    if "if units < 0:" not in excerpt["text"]:
                        reply["comments"].append(
                            {
                                "path": "a_helper.py",
                                "line": 2,
                                "severity": "high",
                                "blocking": True,
                                "body": "Negative units now produce a negative fee through the caller.",
                            }
                        )
                else:
                    scope = request_for("b_caller.py", reference="a_helper.py")
                    if not drop_range or requests == 0:
                        scope["context_requests"][0]["head_ranges"] = {
                            "b_caller.py": list(lines)
                        }
                    requests += 1
                    reply.update(scope)
            return ProviderResponse(json.dumps(reply), "ollama")

        with (
            recording_ollama(respond),
            patch(
                "review_sensei.discovery_work.original_head_range",
                wraps=original_head_range,
            ) as extract,
        ):
            rc, outcome = self._invoke_cli("pull_request")
        if budget or lines != (2, 3):
            extract.assert_not_called()
            self.assertNotEqual(outcome["status"], "completed")
            self.assertEqual(len(self.prompts), 1 if budget else 4)
            self.assertTrue(
                all(
                    caller.strip() not in p and "new caller marker" not in p
                    for p in self.prompts
                )
            )
            self.assertIsNone(excerpt)
            self.assertIsNone(outcome.get("approval_review_id"))
            self.assertFalse(self.decisions)
            return
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        extract.assert_called_once()
        self.assertEqual(len(self.prompts), 3)
        first, followup, independent = self.prompts
        self.assertIn("b_caller.py", first)  # The hosted inventory names the sibling.
        self.assertNotIn(caller.strip(), first)
        self.assertNotIn("+++ b/b_caller.py", followup)
        self.assertNotIn("old caller marker", followup)
        self.assertNotIn("new caller marker", followup)
        self.assertIn("new caller marker", independent)
        self.assertEqual(self.reads_at_dispatch[0], self.reads_at_dispatch[1])
        text = caller + "    return fee(units)\n"
        self.assertEqual(
            (
                excerpt["path"],
                excerpt["head_sha"],
                excerpt["start_line"],
                excerpt["end_line"],
            ),
            ("b_caller.py", HEAD_A, 2, 3),
        )
        self.assertEqual(
            (excerpt["text"], excerpt["sha256"]),
            (text, hashlib.sha256(text.encode()).hexdigest()),
        )
        records = [
            r
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, BatchOutputRecord)
        ]
        self.assertCountEqual(
            [r.review_status for r in records], ["complete", "complete"]
        )
        self.assertEqual(
            {h.split("#h")[0] for r in records for h in r.hunk_ids_reviewed},
            {"a_helper.py", "b_caller.py"},
        )
        self.assertEqual(
            self.pr.check_runs[-1]["conclusion"], "success" if guarded else "failure"
        )
        self.assertEqual(outcome.get("approval_review_id") is not None, guarded)
        self.assertEqual(len(self.decisions), 0 if guarded else 1)

    def test_caller_validation_resolves_the_helper_concern(self):
        self.exercise_caller_range(guarded=True)

    def test_unvalidated_caller_makes_the_helper_a_blocker(self):
        self.exercise_caller_range(guarded=False)

    def test_unavailable_range_never_discloses_caller_bytes(self):
        self.exercise_caller_range(guarded=False, lines=(45, 46))

    def test_denied_range_cannot_be_replaced_with_the_whole_file(self):
        self.exercise_caller_range(guarded=False, lines=(45, 46), drop_range=True)

    def test_unfunded_range_never_discloses_caller_bytes(self):
        self.exercise_caller_range(guarded=False, budget=1)

    def test_sibling_diff_informs_a_blocker_without_credit_for_the_sibling(self):
        finding = {
            "path": "app.py",
            "line": 1,
            "blocking": True,
            "severity": "high",
            "body": "The caller multiplies cents twice.",
        }
        rc, outcome = self.run_review(
            [request_for("units.py"), {"comments": [finding]}]
        )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertEqual([e["kind"] for e in self.decisions], ["infer_decision"])
        self.assertEqual(
            len(self.prompts), 4
        )  # Three primary batches plus one evidence wave.
        first, bridge = self.prompts[:2]
        self.assertNotIn("+cents = 100", first)
        self.assertIn("+cents = 100", bridge)
        self.assertNotIn("UNRELATED_DIFF_BYTES", bridge)
        self.assertNotIn("UNREQUESTED_UNCHANGED_BYTES", bridge)
        self.assertIn(HEAD_A, bridge)
        self.assertIn(BASE_SHA, bridge)
        unit_diff = "diff --git a/units.py b/units.py\n--- a/units.py\n+++ b/units.py\n@@ -1 +1 @@\n-cents = 1\n+cents = 100\n"
        self.assertIn(hashlib.sha256(unit_diff.encode()).hexdigest(), bridge)
        self.assertEqual(self.reads_at_dispatch[0], self.reads_at_dispatch[1])
        self.assertTrue(
            any("multiplies cents twice" in r["body"] for r in self.pr.reviews)
        )
        self.assertEqual(self.pr.check_runs[-1]["conclusion"], "failure")
        outputs = [
            r
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, BatchOutputRecord)
        ]
        self.assertEqual(len(outputs), 3)
        self.assertTrue(all(len(r.hunk_ids_reviewed) == 1 for r in outputs))
        self.assertEqual(len({r.hunk_ids_reviewed[0] for r in outputs}), 3)
        self.assertEqual(
            sum(r.provider_calls for r in outputs),
            len(self.prompts) + len(self.decisions),
        )

    def test_final_evidence_wave_reports_a_hold_without_another_call(self):
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review(
                [request_for("units.py"), request_for("notes.txt")]
            )
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual((len(self.prompts), outcome["model_calls_started"]), (2, 2))
        self.assertIn("This is the final context wave", self.prompts[1])
        self.assertIn(
            "If more evidence is necessary, return a context request to keep this review incomplete.",
            self.prompts[1],
        )
        self.assertNotIn("omit context_requests", self.prompts[1])
        self.assertNotIn("UNRELATED_DIFF_BYTES", self.prompts[1])
        self.assertIn('"reason":"scope_expansion_exhausted"', str(logs.output))
        self.assertIn('"retrying":false', str(logs.output))
        self.assertFalse(self.decisions)
        self.assertFalse(self.pr.reviews)
        self.assertIsNone(outcome.get("approval_review_id"))

    def test_denied_request_can_recover_with_a_literal_approved_alternative(self):
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review(
                [request_for("unchanged.txt"), request_for("units.py"), {}]
            )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertIn("replace each request", self.prompts[1])
        self.assertIn("app.py, notes.txt, units.py", self.prompts[1])
        self.assertNotIn("unchanged.txt", self.prompts[1])
        self.assertNotIn("Check the units used by the caller.", self.prompts[1])
        self.assertIn("+cents = 100", self.prompts[2])
        self.assertEqual(len(set(self.reads_at_dispatch[:3])), 1)
        self.assertTrue(
            all("UNREQUESTED_UNCHANGED_BYTES" not in p for p in self.prompts)
        )
        raw = self.reassessment_head["unchanged.txt"].encode()
        oid = hashlib.sha1(
            f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
        ).hexdigest()
        self.assertFalse(
            any(path.endswith("/" + oid) for _, path in self.reassessment_reads)
        )
        self.assertNotIn("unchanged.txt", str(logs.output))
        self.assertEqual(len(self.pr.reviews), 2)
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")
        self.assertEqual(self.pr.reviews[-1]["commit_id"], HEAD_A)
        ids = (
            [r["id"] for r in self.pr.reviews],
            [c["id"] for c in self.pr.check_runs],
        )
        rc, replay = self.run_review([])
        self.assertEqual((rc, replay["model_calls_started"]), (0, 0), replay)
        self.assertEqual(
            ids,
            ([r["id"] for r in self.pr.reviews], [c["id"] for c in self.pr.check_runs]),
        )

    def check_mixed_repair(self, failures):
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([*failures, request_for("units.py"), {}])
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")
        self.assertEqual(self.pr.reviews[-1]["commit_id"], HEAD_A)
        # The second repair may retain validated scope, but must not stack
        # the generic correction or replace the original evidence.
        for prompt in self.prompts[1:3]:
            self.assertEqual(prompt.count("<review-output-correction>"), 1)
        marker = "\n\nKeep at least the stated number"
        self.assertEqual(
            self.prompts[1].split(marker)[0], self.prompts[2].split(marker)[0]
        )
        self.assertIn("without Markdown fences or prose", self.prompts[1])
        self.assertEqual(len(set(self.reads_at_dispatch[:3])), 1)
        self.assertIn("+cents = 100", self.prompts[3])
        for secret in ["PRIVATE_MALFORMED_OUTPUT", "UNREQUESTED_UNCHANGED_BYTES"]:
            self.assertNotIn(secret, str(self.prompts) + str(logs.output))

    def test_scope_then_invalid_json_can_recover_on_one_format_repair(self):
        self.check_mixed_repair(
            [request_for("unchanged.txt"), "PRIVATE_MALFORMED_OUTPUT"]
        )

    def test_invalid_json_then_scope_can_recover_on_one_scope_correction(self):
        self.check_mixed_repair(
            ["PRIVATE_MALFORMED_OUTPUT", request_for("unchanged.txt")]
        )

    def test_fenced_invalid_json_then_scope_reuses_the_format_guidance(self):
        self.check_mixed_repair(
            ["```json\n{PRIVATE_MALFORMED_OUTPUT\n```", request_for("unchanged.txt")]
        )

    @staticmethod
    def invalid_file_comment():
        return {
            "comments": [
                {
                    "path": "app.py",
                    "line": 1,
                    "side": "FILE",
                    "body": "Check the caller's units.",
                    "blocking": False,
                }
            ]
        }

    def test_file_comment_format_then_denied_scope_can_recover(self):
        self.check_mixed_repair(
            [self.invalid_file_comment(), request_for("unchanged.txt")]
        )

    def test_denied_scope_then_file_comment_format_can_recover(self):
        self.check_mixed_repair(
            [
                request_for("unchanged.txt"),
                {**self.invalid_file_comment(), **request_for("units.py")},
            ]
        )

    def test_file_comment_format_and_json_share_three_primary_retries(self):
        self.check_failed_repairs(
            [self.invalid_file_comment(), "PRIVATE_MALFORMED_OUTPUT"] * 2,
            ["comment_file_has_line", "json_decode_error"] * 2,
            "structural_retry_limit",
        )

    def test_file_comment_then_scope_cannot_drop_a_validated_path(self):
        bad_format = {**self.invalid_file_comment(), **request_for("units.py")}
        denied = request_for("unchanged.txt")
        denied["context_requests"][0]["required_paths"].append("units.py")
        self.check_failed_repairs(
            [bad_format, denied, request_for("notes.txt"), {}],
            [
                "comment_file_has_line",
                "scope_request_out_of_scope",
                "scope_request_obligations_not_preserved",
                "scope_request_obligations_not_preserved",
            ],
            "structural_retry_limit",
        )
        self.assertTrue(all("+cents = 100" not in p for p in self.prompts))

    def test_file_comment_then_scope_cannot_spend_unfunded_third_call(self):
        self.policy.write_text(POLICY + "  resources:\n    max_provider_calls: 2\n")
        self.check_failed_repairs(
            [self.invalid_file_comment(), request_for("unchanged.txt")],
            ["comment_file_has_line", "scope_request_out_of_scope"],
            "provider_call_limit",
        )

    def test_validated_finding_still_blocks_after_mixed_repairs(self):
        finding = {
            "path": "app.py",
            "line": 1,
            "blocking": True,
            "severity": "high",
            "body": "The caller multiplies cents twice.",
        }
        with self.assertLogs("review_sensei.execution"):
            rc, outcome = self.run_review(
                [
                    request_for("unchanged.txt"),
                    "{",
                    request_for("units.py"),
                    {"comments": [finding]},
                ]
            )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertTrue(any(finding["body"] in r["body"] for r in self.pr.reviews))
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertEqual(self.pr.check_runs[-1]["conclusion"], "failure")

    def check_failed_repairs(self, replies, validation_reasons, stopped_by):
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review(replies)
        self.assertEqual((rc, outcome["status"]), (1, "hold"))
        blocker = (
            "v6_batch_unverified:provider_call_limit"
            if stopped_by == "provider_call_limit"
            else "v6_batch_unverified:invalid_provider_output"
        )
        self.assertEqual(outcome["blocker"], blocker)
        self.assertEqual(outcome["diagnostic"], blocker)
        self.assertEqual(outcome["model_calls_started"], len(replies))
        self.assertFalse(self.decisions)
        self.assertFalse(self.pr.reviews)
        self.assertEqual(len(self.prompts), len(replies))
        stops = [
            json.loads(line.split("targeted_repair_stopped ", 1)[1])
            for line in logs.output
            if "targeted_repair_stopped " in line
        ]
        self.assertEqual(len(stops), 1, logs.output)
        self.assertEqual(stops[0]["validation_reasons"], validation_reasons)
        self.assertEqual(stops[0]["stopped_by"], stopped_by)
        for marker in (
            "PRIVATE_MALFORMED_OUTPUT",
            "unchanged.txt",
            "UNREQUESTED_UNCHANGED_BYTES",
        ):
            self.assertNotIn(marker, str(self.prompts))
            self.assertNotIn(marker, str(logs.output))
        return logs.output

    def test_scope_denial_details_preserve_retry_accounting_and_hold(self):
        self.policy.write_text(
            POLICY + "  context:\n    symbol_context:\n"
            "      enabled: false\n      allowed_paths:\n"
            "        - app.py\n        - units.py\n"
        )
        invalid_reference = "other-batch-fixture.py"
        invalid_path = "../invalid-scope-path-fixture.py"
        ineligible_path = "notes.txt"
        invalid_range = request_for("units.py")
        invalid_range["context_requests"][0]["head_ranges"] = {
            "units.py": [987654321, 987654322]
        }
        replies = [
            request_for("units.py", reference=invalid_reference),
            request_for(invalid_path),
            request_for(ineligible_path),
            invalid_range,
        ]
        for reply in replies:
            reply["summary"] = "UNTRUSTED_REVIEW_SUMMARY_FIXTURE"
            reply["context_requests"][0]["reason"] = "UNTRUSTED_SCOPE_REASON_FIXTURE"

        logs = self.check_failed_repairs(
            replies,
            ["scope_request_out_of_scope"] * 3
            + ["scope_request_head_range_out_of_scope"],
            "structural_retry_limit",
        )
        details = [
            "reference_out_of_batch",
            "invalid_required_path",
            "required_path_ineligible",
            None,
        ]
        validations = [
            json.loads(line.split("invalid_provider_output ", 1)[1])
            for line in logs
            if "invalid_provider_output " in line
        ]
        self.assertEqual([item.get("scope_denial") for item in validations], details)
        self.assertEqual([item["call"] for item in validations], [1, 2, 3, 4])
        self.assertEqual(
            [item["retrying"] for item in validations], [True] * 3 + [False]
        )
        self.assertTrue(all(item["repairable"] for item in validations))
        stop = next(
            json.loads(line.split("targeted_repair_stopped ", 1)[1])
            for line in logs
            if "targeted_repair_stopped " in line
        )
        self.assertEqual(stop["scope_denials"], details)

        attempts = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, BatchAttemptRecord)
        ]
        self.assertEqual(
            [(item.status, item.provider_calls, item.diagnostic) for item in attempts],
            [("partial", 4, "v6_batch_unverified:invalid_provider_output")],
        )
        for marker in (
            invalid_reference,
            invalid_path,
            ineligible_path,
            "units.py",
            "987654321",
            "UNTRUSTED_REVIEW_SUMMARY_FIXTURE",
            "UNTRUSTED_SCOPE_REASON_FIXTURE",
        ):
            self.assertNotIn(marker, str(logs))
            self.assertNotIn(marker, str(attempts))

    def test_non_repairable_scope_shape_cannot_spend_first_correction(self):
        self.check_failed_repairs(
            [{"context_requests": {"not": "an array"}}],
            ["scope_request_array_invalid"],
            "validation_not_repairable",
        )

    def test_non_repairable_scope_shape_stops_after_format_repair(self):
        logs = self.check_failed_repairs(
            ["PRIVATE_MALFORMED_OUTPUT", {"context_requests": {"not": "an array"}}],
            ["json_decode_error", "scope_request_array_invalid"],
            "validation_not_repairable",
        )
        validation = [
            json.loads(line.split("invalid_provider_output ", 1)[1])
            for line in logs
            if "invalid_provider_output " in line
        ]
        self.assertEqual(
            [
                (item["call"], item["repairable"], item["retrying"])
                for item in validation
            ],
            [(1, True, True), (2, False, False)],
        )

    def test_mixed_correction_may_not_drop_previously_approved_evidence(self):
        original = request_for("unchanged.txt")
        original["context_requests"][0]["required_paths"].append("units.py")
        self.check_failed_repairs(
            [original, "PRIVATE_MALFORMED_OUTPUT", {}, {}],
            [
                "scope_request_out_of_scope",
                "json_decode_error",
                "scope_request_obligations_not_preserved",
                "scope_request_obligations_not_preserved",
            ],
            "structural_retry_limit",
        )
        self.assertTrue(all("+cents = 100" not in p for p in self.prompts))

    def test_repeated_malformed_json_stops_after_four_attempts(self):
        self.check_failed_repairs(
            ["PRIVATE_MALFORMED_OUTPUT"] * 4,
            ["json_decode_error"] * 4,
            "structural_retry_limit",
        )

    def test_unrelated_schema_errors_share_the_primary_retry_limit(self):
        self.check_failed_repairs(
            [{"unexpected_field": 1}, "PRIVATE_MALFORMED_OUTPUT"] * 2,
            ["unexpected_top_level_fields", "json_decode_error"] * 2,
            "structural_retry_limit",
        )

    def test_second_correction_cannot_exceed_provider_call_budget(self):
        self.policy.write_text(POLICY + "  resources:\n    max_provider_calls: 2\n")
        self.check_failed_repairs(
            [request_for("unchanged.txt"), "PRIVATE_MALFORMED_OUTPUT"],
            ["scope_request_out_of_scope", "json_decode_error"],
            "provider_call_limit",
        )

    def check_denial(self, last_reply):
        with self.assertLogs("review_sensei.execution") as logs:
            _, outcome = self.run_review(
                [request_for("unchanged.txt")] + [last_reply] * 3
            )
        self.assertEqual(len(self.prompts), 4, outcome)
        self.assertEqual(self.reads_at_dispatch[0], self.reads_at_dispatch[1])
        self.assertTrue(
            all("UNREQUESTED_UNCHANGED_BYTES" not in p for p in self.prompts)
        )
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertNotEqual(outcome["status"], "completed")
        self.assertFalse(any(r.get("state") == "APPROVED" for r in self.pr.reviews))
        self.assertFalse(self.decisions)
        self.assertIn('"reason":"scope_request_out_of_scope"', str(logs.output))
        self.assertNotIn("unchanged.txt", str(logs.output))

    def test_repeated_denial_stays_incomplete(self):
        self.check_denial(request_for("unchanged.txt"))

    def test_dropping_denied_request_stays_incomplete(self):
        self.check_denial({})

    def test_correction_retains_already_approved_parts_of_the_request(self):
        mixed = request_for("unchanged.txt")
        mixed["context_requests"][0]["required_paths"].append("units.py")
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([mixed] + [request_for("app.py")] * 3)
        self.assertNotEqual(outcome["status"], "completed")
        self.assertEqual(len(self.prompts), 4)
        self.assertNotIn("+cents = 100", self.prompts[-1])

    def test_stateless_correction_receives_only_exact_approved_scope(self):
        first = request_for("units.py")
        first["context_requests"][0].update(
            required_paths=["units.py", "notes.txt", "unchanged.txt"],
            head_ranges={"units.py": [1, 1], "unchanged.txt": [703, 703]},
            reason="Original untrusted explanation.",
        )
        tag = "<scope-repair-obligations>"

        def answer(prompt):
            if tag not in prompt:
                return {}
            payload = json.loads(prompt.split(tag, 1)[1].split("</", 1)[0])
            self.assertEqual(
                payload,
                {
                    "minimum_requests": 1,
                    "references": {
                        "app.py": {
                            "full_paths": ["notes.txt"],
                            "head_ranges": {"units.py": [1, 1]},
                        }
                    },
                },
            )
            self.assertNotIn("unchanged.txt", prompt)
            self.assertNotIn("703,703", prompt)
            self.assertNotIn("Original untrusted explanation.", prompt)
            self.assertNotIn("+cents = 100", prompt)
            reply = request_for("units.py")
            reply["context_requests"][0].update(
                required_paths=["units.py", "notes.txt"],
                head_ranges={"units.py": [1, 1]},
            )
            return reply

        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([first, answer, {}])
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(len(self.prompts), 5, outcome)
        self.assertEqual(self.reads_at_dispatch[0], self.reads_at_dispatch[1])
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")
        self.assertIn(
            "Targeted diff evidence for the final context wave.", self.prompts[2]
        )
        self.assertNotIn("unchanged.txt", str(logs.output))
        self.assertNotIn(tag, str(logs.output))

    def test_stage_format_correction_cannot_omit_a_validated_scope_request(self):
        first = request_for("units.py")
        first["comments"] = [None]
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([first, {}, {}, {}])
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual(len(self.prompts), 4, outcome)
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertFalse(self.pr.reviews)
        self.assertFalse(self.decisions)
        self.assertIn('"reason":"comment_not_object"', str(logs.output))
        self.assertIn(
            '"reason":"scope_request_obligations_not_preserved"', str(logs.output)
        )
        self.assertIn("<scope-repair-obligations>", self.prompts[-1])
        self.assertNotIn("+cents = 100", self.prompts[-1])

    def test_stage_format_correction_can_keep_original_validated_scope(self):
        first = request_for("units.py")
        first["comments"] = [None]
        with self.assertLogs("review_sensei.execution"):
            rc, outcome = self.run_review([first, request_for("units.py"), {}])
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(len(self.prompts), 5, outcome)
        self.assertIn("<scope-repair-obligations>", self.prompts[1])
        self.assertIn("+cents = 100", self.prompts[2])
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")

    def test_unexpected_output_field_cannot_hide_an_authenticated_scope(self):
        first = request_for("units.py")
        first["unexpected_field"] = "Untrusted extra field."
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([first, {}, {}, {}])
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual((len(self.prompts), outcome["model_calls_started"]), (4, 4))
        self.assertFalse(self.pr.reviews)
        self.assertFalse(self.decisions)
        self.assertIn("<scope-repair-obligations>", self.prompts[1])
        self.assertNotIn("Untrusted extra field.", self.prompts[1])
        self.assertIn('"reason":"unexpected_top_level_fields"', str(logs.output))
        self.assertIn(
            '"reason":"scope_request_obligations_not_preserved"', str(logs.output)
        )

    def test_format_correction_without_scope_does_not_add_a_witness(self):
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([{"comments": [None]}, {}])
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertIn("<review-output-correction>", self.prompts[1])
        self.assertNotIn("<scope-repair-obligations>", self.prompts[1])
        self.assertIn('"retrying":true', str(logs.output))

    def test_initial_scope_field_error_never_uses_a_correction(self):
        malformed = request_for("units.py")
        malformed["context_requests"][0]["unexpected"] = "Unrecognized scope field."
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([malformed])
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual(len(self.prompts), 1, outcome)
        self.assertIn("Use exact keys only: reference", self.prompts[0])
        self.assertIn("one per unique reference", self.prompts[0])
        self.assertFalse(self.pr.reviews)
        self.assertFalse(self.decisions)
        self.assertIn('"reason":"scope_request_fields_invalid"', str(logs.output))
        self.assertIn('"retrying":false', str(logs.output))
        self.assertNotIn("Unrecognized scope field.", str(logs.output))

    def test_scope_field_error_after_a_denied_path_is_still_nonrepairable(self):
        first = request_for("unchanged.txt")
        first["context_requests"].append(
            {"reference": "app.py", "required_paths": ["units.py"]}
        )
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([first])
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual((len(self.prompts), outcome["model_calls_started"]), (1, 1))
        self.assertFalse(self.pr.reviews)
        self.assertIn('"reason":"scope_request_fields_invalid"', str(logs.output))

    def test_scope_value_error_after_a_denied_path_is_still_nonrepairable(self):
        first = request_for("unchanged.txt")
        malformed = request_for("units.py")["context_requests"][0]
        malformed["kind"] = "invalid"
        first["context_requests"].append(malformed)
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([first])
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual((len(self.prompts), outcome["model_calls_started"]), (1, 1))
        self.assertFalse(self.pr.reviews)
        self.assertFalse(self.decisions)
        self.assertIn('"reason":"scope_request_invalid"', str(logs.output))
        self.assertIn('"retrying":false', str(logs.output))

    def test_invalid_scope_value_recovers_on_fourth_attempt_before_lookup(self):
        valid = request_for("units.py")
        item = valid["context_requests"][0]
        item["head_ranges"] = {"units.py": [1, 1]}
        bad_kind = {"context_requests": [{**item, "kind": "PRIVATE_BAD_KIND"}]}
        bad_reason = {"context_requests": [{**item, "reason": "PRIVATE" * 100}]}
        extracted_after = []

        def extract(*args):
            extracted_after.append(len(self.prompts))
            return original_head_range(*args)

        with (
            patch("review_sensei.discovery_work.original_head_range", extract),
            self.assertLogs("review_sensei.execution") as logs,
        ):
            rc, outcome = self.run_review(
                [bad_kind, bad_reason, "PRIVATE_MALFORMED_OUTPUT", valid, {}]
            )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(extracted_after, [4])
        self.assertEqual(len(set(self.reads_at_dispatch[:4])), 1)
        self.assertEqual(str(logs.output).count('"reason":"scope_request_invalid"'), 2)
        self.assertNotIn("PRIVATE", str(self.prompts) + str(logs.output))
        for prompt in self.prompts[1:4]:
            self.assertEqual(prompt.count("<review-output-correction>"), 1)
            self.assertIn('"head_ranges":{"units.py":[1,1]}', prompt)
            self.assertNotIn("cents = 100", prompt)
            self.assertNotIn("Check the units used by the caller.", prompt)
        self.assertIn("cents = 100", self.prompts[4])

    def test_invalid_scope_cannot_add_or_shift_evidence_through_retries(self):
        self.reassessment_head["units.py"] = "cents = 100\nscale = 2\n"
        self.materialize_changes()
        item = request_for("units.py")["context_requests"][0]
        item["head_ranges"] = {"units.py": [1, 1]}
        replies = [
            {"context_requests": [{**item, "kind": "PRIVATE_MALFORMED_OUTPUT"}]},
            {
                "context_requests": [
                    {**item, "required_paths": ["units.py", "notes.txt"]}
                ]
            },
            {"context_requests": [{**item, "head_ranges": {"units.py": [2, 2]}}]},
            request_for("units.py"),
        ]
        with patch("review_sensei.discovery_work.original_head_range") as extract:
            self.check_failed_repairs(
                replies,
                ["scope_request_invalid"]
                + ["scope_request_obligations_not_preserved"] * 3,
                "structural_retry_limit",
            )
        extract.assert_not_called()
        self.assertEqual(len(set(self.reads_at_dispatch)), 1)
        for prompt in self.prompts[1:]:
            self.assertIn('"head_ranges":{"units.py":[1,1]}', prompt)
            self.assertNotIn("cents = 100", prompt)
            self.assertNotIn("UNRELATED_DIFF_BYTES", prompt)

    def test_oversized_scope_witness_does_not_send_a_partial_correction(self):
        paths = [f"fixture/{'a' * 220}/{'b' * 180}{i}.py" for i in range(7)]
        self.reassessment_base.update(dict.fromkeys(paths, "value = 1\n"))
        self.reassessment_head.update(dict.fromkeys(paths, "value = 2\n"))
        self.materialize_changes()
        first = request_for("unchanged.txt")
        first["context_requests"][0]["required_paths"].extend(paths)
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([first])
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual(outcome["diagnostic"], "v6_batch_unverified:prompt_budget")
        self.assertEqual((len(self.prompts), outcome["model_calls_started"]), (1, 1))
        self.assertFalse(self.pr.reviews)
        self.assertFalse(self.decisions)
        self.assertIn('"retrying":false', str(logs.output))
        self.assertNotIn("<scope-repair-obligations>", self.prompts[0])

    def test_deadline_expiring_during_scope_correction_never_dispatches(self):
        from review_sensei import discovery_work

        first = request_for("unchanged.txt")
        first["context_requests"][0]["required_paths"].append("units.py")
        original_scope_context = discovery_work._scope_repair_context
        original_elapsed_ms = ResourceBudgetTracker.elapsed_ms
        expired = False

        def prepare_witness_and_expire(validator, batch_id):
            nonlocal expired
            context = original_scope_context(validator, batch_id)
            expired = True
            return context

        def elapsed_ms(tracker):
            return (
                tracker.budget.timeout_ms if expired else original_elapsed_ms(tracker)
            )

        with (
            patch.object(
                discovery_work, "_scope_repair_context", prepare_witness_and_expire
            ),
            patch.object(ResourceBudgetTracker, "elapsed_ms", elapsed_ms),
            self.assertLogs("review_sensei.execution"),
        ):
            rc, outcome = self.run_review([first])
        self.assertTrue(expired)
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual(outcome["diagnostic"], "v6_batch_unverified:deadline_exceeded")
        self.assertEqual((len(self.prompts), outcome["model_calls_started"]), (1, 1))
        self.assertFalse(self.pr.reviews)
        self.assertFalse(self.decisions)

    def test_correction_cannot_shift_an_approved_line_range(self):
        # A different field in the first request is denied. The original
        # permitted range remains an obligation through the retry.
        self.reassessment_head["units.py"] = "cents = 100\nscale = 2\n"
        self.materialize_changes()
        original = request_for("units.py")
        original["context_requests"][0].update(
            required_paths=["units.py", "unchanged.txt"],
            head_ranges={"units.py": [1, 1]},
        )
        replaced = request_for("units.py")
        replaced["context_requests"][0]["head_ranges"] = {"units.py": [2, 2]}
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([original] + [replaced] * 3)
        self.assertNotEqual(outcome["status"], "completed")
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertTrue(all("+cents = 100" not in prompt for prompt in self.prompts))

    def test_correction_cannot_replace_an_approved_whole_diff_with_a_range(self):
        self.reassessment_head["units.py"] = "cents = 100\nscale = 2\n"
        self.materialize_changes()
        original = request_for("units.py")
        original["context_requests"][0]["required_paths"].append("unchanged.txt")
        narrowed = request_for("units.py")
        narrowed["context_requests"][0]["head_ranges"] = {"units.py": [1, 1]}
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([original] + [narrowed] * 3)
        self.assertNotEqual(outcome["status"], "completed")
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertEqual(len(self.prompts), 4)
        self.assertTrue(all("+cents = 100" not in prompt for prompt in self.prompts))

    def test_configured_path_filter_applies_even_with_symbol_crawl_off(self):
        self.policy.write_text(
            POLICY + "  context:\n    symbol_context:\n"
            "      enabled: false\n      allowed_paths:\n        - app.py\n"
        )
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([request_for("units.py")] * 4)
        self.assertNotEqual(outcome["status"], "completed")
        self.assertEqual(len(self.prompts), 4)
        self.assertTrue(all("+cents = 100" not in p for p in self.prompts))

    def test_scope_repair_distinguishes_the_reference_from_a_sibling_path(self):
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review(
                [
                    request_for("units.py", reference="units.py"),
                    request_for("units.py", reference="app.py"),
                    {},
                ]
            )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertIn("reference_out_of_batch", str(logs.output))
        first, corrected, evidence = self.prompts[:3]
        for prompt in (first, corrected):
            self.assertIn("Files in this batch (1): app.py", prompt)
            self.assertIn("exact path in this batch's diff for discovery", prompt)
            self.assertIn(
                "Paths listed only for siblings belong in required_paths", prompt
            )
            self.assertNotIn("+cents = 100", prompt)
        self.assertIn("Copy reference from the current diff", corrected)
        self.assertIn("Permitted required_paths", corrected)
        self.assertIn("app.py, notes.txt, units.py", corrected)
        self.assertIn(
            "Last rejection: `reference` was outside this batch's assigned diff.",
            corrected,
        )
        self.assertIn("<permitted-batch-references>", corrected)
        permitted_refs = json.loads(
            corrected.split("<permitted-batch-references>\n", 1)[1].split(
                "\n</permitted-batch-references>", 1
            )[0]
        )
        self.assertEqual(permitted_refs, ["app.py"])
        self.assertNotIn("Check the units used by the caller.", corrected)
        self.assertIn("+cents = 100", evidence)
        self.assertNotIn("UNRELATED_DIFF_BYTES", evidence)

    def test_scope_repair_context_bounds_denial_guidance_and_clears_stale_detail(self):
        from review_sensei import discovery_work
        from review_sensei.scope import ScopeRequestDenied

        long_refs = {f"pkg/{'x' * 120}_{i}.py" for i in range(30)}
        validator = TargetedScopeValidator(long_refs, lambda _r: False)
        with self.assertRaises(ScopeRequestDenied):
            validator.parse(
                [
                    {
                        "reference": "UNTRUSTED_OUT_OF_BATCH.py",
                        "kind": "discovery",
                        "required_paths": [next(iter(long_refs))],
                        "reason": "UNTRUSTED_REASON_TEXT",
                    }
                ],
                "b1",
                long_refs,
            )
        ctx = discovery_work._scope_repair_context(validator, "b1")
        assert ctx is not None
        self.assertLessEqual(
            len(ctx.encode("utf-8")), discovery_work._MAX_SCOPE_REPAIR_CONTEXT_BYTES
        )
        self.assertIn("<scope-repair-obligations>", ctx)
        self.assertIn(
            "Last rejection: `reference` was outside this batch's assigned diff.", ctx
        )
        self.assertIn("<permitted-batch-references>", ctx)
        self.assertNotIn("UNTRUSTED_OUT_OF_BATCH.py", ctx)
        self.assertNotIn("UNTRUSTED_REASON_TEXT", ctx)
        # Preserve exact JSON witness schema with empty references map.
        witness_payload = json.loads(
            ctx.split("<scope-repair-obligations>", 1)[1].split("</", 1)[0]
        )
        self.assertEqual(witness_payload, {"minimum_requests": 1, "references": {}})
        self.assertIn("truncated, non-exhaustive", ctx)
        self.assertNotIn("strictly from", ctx)

        # Retained witness reference sorting past the byte cutoff is prioritized in the data block.
        retained_ref = "pkg/zzz_retained_ref.py"
        refs_with_retained = long_refs | {retained_ref}
        retained_validator = TargetedScopeValidator(
            refs_with_retained, lambda _r: False
        )
        with self.assertRaises(ScopeRequestDenied):
            retained_validator.parse(
                [
                    {
                        "reference": retained_ref,
                        "kind": "discovery",
                        "required_paths": [retained_ref],
                        "reason": "valid retained",
                    },
                    {
                        "reference": "UNTRUSTED_OUT_OF_BATCH.py",
                        "kind": "discovery",
                        "required_paths": [retained_ref],
                        "reason": "out of batch",
                    },
                ],
                "b-retained",
                refs_with_retained,
            )
        retained_ctx = discovery_work._scope_repair_context(
            retained_validator, "b-retained"
        )
        assert retained_ctx is not None
        self.assertLessEqual(
            len(retained_ctx.encode("utf-8")),
            discovery_work._MAX_SCOPE_REPAIR_CONTEXT_BYTES,
        )
        self.assertIn("truncated, non-exhaustive", retained_ctx)
        self.assertNotIn("strictly from", retained_ctx)
        retained_refs_payload = json.loads(
            retained_ctx.split("<permitted-batch-references>\n", 1)[1].split(
                "\n</permitted-batch-references>", 1
            )[0]
        )
        self.assertIn(retained_ref, retained_refs_payload)

        # Filenames with angle brackets are JSON-escaped inside the data block, never raw prose.
        tag_ref = "pkg/<tag>.py"
        tag_validator = TargetedScopeValidator({tag_ref}, lambda _r: False)
        with self.assertRaises(ScopeRequestDenied):
            tag_validator.parse(
                [
                    {
                        "reference": "other.py",
                        "kind": "discovery",
                        "required_paths": [tag_ref],
                        "reason": "check",
                    }
                ],
                "b-tag",
                {tag_ref},
            )
        tag_ctx = discovery_work._scope_repair_context(tag_validator, "b-tag")
        assert tag_ctx is not None
        self.assertNotIn("<tag>", tag_ctx)
        self.assertIn(r"\u003ctag\u003e", tag_ctx)
        self.assertLessEqual(
            len(tag_ctx.encode("utf-8")),
            discovery_work._MAX_SCOPE_REPAIR_CONTEXT_BYTES,
        )
        tag_refs_payload = json.loads(
            tag_ctx.split("<permitted-batch-references>\n", 1)[1].split(
                "\n</permitted-batch-references>", 1
            )[0]
        )
        self.assertEqual(tag_refs_payload, [tag_ref])

        # A subsequent non-denial invalid-metadata error clears the stale denial detail.
        valid_ref = next(iter(sorted(long_refs)))
        with self.assertRaises(Exception):
            validator.parse(
                [
                    {
                        "reference": valid_ref,
                        "kind": "invalid-kind",
                        "required_paths": [valid_ref],
                        "reason": "bad kind",
                    }
                ],
                "b1",
                long_refs,
            )
        self.assertIsNone(validator.last_denial_detail("b1"))
        cleared_ctx = discovery_work._scope_repair_context(validator, "b1")
        assert cleared_ctx is not None
        self.assertNotIn("Last rejection:", cleared_ctx)
        self.assertNotIn("UNTRUSTED_OUT_OF_BATCH.py", cleared_ctx)
        self.assertLessEqual(
            len(cleared_ctx.encode("utf-8")),
            discovery_work._MAX_SCOPE_REPAIR_CONTEXT_BYTES,
        )

    def test_sibling_cannot_be_the_reference_for_another_batch(self):
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review(
                [request_for("units.py", reference="units.py")] * 4
            )
        self.assertNotEqual(outcome["status"], "completed")
        self.assertTrue(all("+cents = 100" not in p for p in self.prompts))

    def test_wildcard_cannot_select_changed_files(self):
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([request_for("*.py")] * 4)
        self.assertNotEqual(outcome["status"], "completed")
        self.assertTrue(all("+cents = 100" not in p for p in self.prompts))

    def test_fenced_discovery_and_evidence_wave_preserve_blocking_findings(self):
        finding = {
            "path": "app.py",
            "line": 1,
            "body": "Wrong units.",
            "blocking": True,
            "severity": "high",
        }
        rc, outcome = self.run_review(
            [request_for("units.py"), {"comments": [finding]}], fenced=True
        )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(len(self.prompts), 4)  # Three primary, one evidence wave.
        self.assertIn("+cents = 100", self.prompts[1])
        self.assertEqual(self.pr.check_runs[-1]["conclusion"], "failure")
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertTrue(any(finding["body"] in r["body"] for r in self.pr.reviews))

    def test_borrowed_evidence_cannot_publish_a_finding_on_the_sibling(self):
        finding = {"path": "units.py", "line": 1, "body": "A sibling-only finding."}
        with self.assertLogs("review_sensei.execution") as logs:
            _, outcome = self.run_review(
                [request_for("units.py")] + [{"comments": [finding]}] * 4
            )
        self.assertEqual((len(self.prompts), outcome["model_calls_started"]), (5, 5))
        self.assertIn('"reason":"targeted_finding_out_of_scope"', str(logs.output))
        self.assertNotIn(finding["body"], str(logs.output))
        self.assertNotIn(finding["path"], str(logs.output))
        self.assertNotEqual(outcome["status"], "completed")
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertFalse(self.decisions)

    def test_sibling_finding_can_recover_only_on_assigned_evidence(self):
        rejected = {"path": "units.py", "line": 1, "body": "PRIVATE_FINDING"}
        corrected = {
            "path": "app.py",
            "line": 1,
            "body": "The caller multiplies cents twice.",
            "blocking": True,
            "severity": "high",
        }
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review(
                [request_for("units.py")]
                + [{"comments": [rejected]}] * 3
                + [{"comments": [corrected]}]
            )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertEqual(len(set(self.reads_at_dispatch[1:5])), 1)
        self.assertEqual(len(set(self.prompts[2:5])), 1)
        self.assertEqual(
            str(logs.output).count('"reason":"targeted_finding_out_of_scope"'), 3
        )
        self.assertNotIn(
            "PRIVATE_FINDING",
            str(self.prompts) + str(logs.output) + str(self.pr.reviews),
        )
        for prompt in self.prompts[2:5]:
            original, correction = prompt.split("<review-output-correction>")
            self.assertEqual(original.rstrip(), self.prompts[1].rstrip())
            self.assertIn("originally assigned reference locations", correction)
            self.assertNotIn("units.py", correction)
            self.assertNotIn("UNRELATED_DIFF_BYTES", prompt)
        self.assertTrue(
            any(corrected["body"] in review["body"] for review in self.pr.reviews)
        )
        self.assertIsNone(outcome.get("approval_review_id"))

    def test_sibling_finding_may_be_unrelated_after_revalidation(self):
        with self.assertLogs("review_sensei.execution"):
            rc, outcome = self.run_review(
                [
                    request_for("units.py"),
                    {
                        "comments": [
                            {"path": "units.py", "line": 1, "body": "Unrelated."}
                        ]
                    },
                    {},
                ]
            )
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertNotIn("Unrelated.", str(self.pr.reviews))
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")

    def test_sibling_correction_cannot_request_another_scope_wave(self):
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review(
                [
                    request_for("units.py"),
                    {"comments": [{"path": "units.py", "line": 1, "body": "Sibling."}]},
                    request_for("notes.txt"),
                ]
            )
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual(len(self.prompts), 3)
        self.assertIn('"reason":"scope_expansion_exhausted"', str(logs.output))
        self.assertNotIn("UNRELATED_DIFF_BYTES", str(self.prompts))
        self.assertFalse(self.pr.reviews)

    def test_final_scope_wave_exhaustion_cannot_spend_a_format_retry(self):
        initial = request_for("units.py")
        final = request_for("units.py")
        final["comments"] = [None]
        with self.assertLogs("review_sensei.execution") as logs:
            rc, outcome = self.run_review([initial, final])
        self.assertEqual((rc, outcome["status"]), (1, "hold"), outcome)
        self.assertEqual((len(self.prompts), outcome["model_calls_started"]), (2, 2))
        self.assertIn(
            "Targeted diff evidence for the final context wave.", self.prompts[-1]
        )
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertFalse(self.pr.reviews)
        self.assertFalse(self.decisions)
        self.assertIn('"reason":"scope_expansion_exhausted"', str(logs.output))
        self.assertIn('"retrying":false', str(logs.output))

    def test_unfunded_correction_withholds_approval(self):
        self.policy.write_text(POLICY + "  resources:\n    max_provider_calls: 1\n")
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([request_for("unchanged.txt")])
        self.assertNotEqual(outcome["status"], "completed")
        self.assertEqual(len(self.prompts), 1)
        self.assertFalse(self.decisions)

    def test_explicit_opt_out_preserves_batch_scope(self):
        self.policy.write_text(
            POLICY + "  context:\n    targeted_diff_evidence: false\n"
        )
        with self.assertLogs("review_sensei.execution"):
            _, outcome = self.run_review([request_for("units.py")])
        self.assertNotEqual(outcome["status"], "completed")
        self.assertEqual(len(self.prompts), 1)
        self.assertNotIn("+cents = 100", self.prompts[0])
        self.assertFalse(self.decisions)

    def test_assigned_dotfile_can_reference_safe_sibling(self):
        self.reassessment_base[".github/workflows/ci.yml"] = "on: pull_request\n"
        self.reassessment_head[".github/workflows/ci.yml"] = (
            "on:\n  workflow_dispatch:\n"
        )
        self.materialize_changes()

        def respond(request):
            self.prompts.append(request.prompt)
            output = {"summary": "Reviewed.", "comments": []}
            if (
                "+  workflow_dispatch:" in request.prompt
                and "Targeted diff evidence for the final context wave."
                not in request.prompt
            ):
                output.update(
                    request_for("units.py", reference=".github/workflows/ci.yml")
                )
            return ProviderResponse(json.dumps(output), "ollama")

        with recording_ollama(respond):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertIsNotNone(outcome.get("approval_review_id"))
        self.assertTrue(
            any(
                "Targeted diff evidence for the final context wave." in p
                and "+cents = 100" in p
                and ".github/workflows/ci.yml" in p
                for p in self.prompts
            )
        )

    def test_sibling_cannot_request_assigned_dotfile(self):
        self.reassessment_base[".github/workflows/ci.yml"] = "on: pull_request\n"
        self.reassessment_head[".github/workflows/ci.yml"] = (
            "on:\n  workflow_dispatch:\n"
        )
        self.materialize_changes()

        with self.assertLogs("review_sensei.execution") as logs:
            _, denied_outcome = self.run_review(
                [request_for(".github/workflows/ci.yml")] * 4
            )
        self.assertNotEqual(denied_outcome["status"], "completed")
        self.assertIsNone(denied_outcome.get("approval_review_id"))
        self.assertIn('"reason":"scope_request_out_of_scope"', str(logs.output))
        app_prompts = [p for p in self.prompts if "+price = cents * 100" in p]
        self.assertEqual(len(app_prompts), 4)
        self.assertTrue(
            all(
                "Targeted diff evidence for the final context wave." not in p
                and "workflow_dispatch" not in p
                for p in app_prompts
            )
        )

    def test_assigned_dotfile_self_correction_completes_after_denial(self):
        self.reassessment_base[".github/workflows/ci.yml"] = "on: pull_request\n"
        self.reassessment_head[".github/workflows/ci.yml"] = (
            "on:\n  workflow_dispatch:\n"
        )
        self.materialize_changes()
        replies = iter(
            [
                request_for("unchanged.txt", reference=".github/workflows/ci.yml"),
                request_for(
                    ".github/workflows/ci.yml", reference=".github/workflows/ci.yml"
                ),
            ]
        )

        def respond(request):
            self.prompts.append(request.prompt)
            output = {"summary": "Reviewed.", "comments": []}
            if "+  workflow_dispatch:" in request.prompt and (
                "Targeted diff evidence for the final context wave."
                not in request.prompt
            ):
                output.update(next(replies))
            return ProviderResponse(json.dumps(output), "ollama")

        with (
            self.assertLogs("review_sensei.execution"),
            recording_ollama(respond),
        ):
            rc, outcome = self._invoke_cli("pull_request")
        self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
        self.assertIsNotNone(outcome.get("approval_review_id"))
        self.assertIsNone(next(replies, None))


class TargetedInventoryTests(unittest.TestCase):
    def test_head_range_uses_exact_hunk_coordinates_and_inclusive_bounds(self):
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        diff = patch_diff(
            "src/a.py",
            "@@ -40,2 +40,3 @@\n same\n-old\n+one\n+two\n\\ No newline at end of file\n",
        )
        record = EvidenceRecord.from_diff_record(
            analyze_diff(diff).file_records[0], snapshot
        )
        excerpt = original_head_range(record, 41, 42)
        self.assertIsNotNone(excerpt)
        self.assertEqual(excerpt.text, "one\ntwo")
        self.assertIsNone(original_head_range(record, 39, 42))
        self.assertIsNotNone(RequestedHeadRange.from_pair("src/a.py", [40, 71]))
        self.assertIsNone(RequestedHeadRange.from_pair("src/a.py", [40, 72]))

    def test_continuation_identity_binds_every_authorized_patch(self):
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)

        def record(path, line):
            diff = patch_diff(path, f"@@ -1 +1 @@\n-old\n+{line}\n")
            return EvidenceRecord.from_diff_record(
                analyze_diff(diff).file_records[0], snapshot
            )

        primary, sibling = record("a.py", "new"), record("b.py", "other")
        request = ReviewRequest(
            diff=primary.diff,
            repository="org/repo",
            pull_request_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
        )
        provider = FakeProvider('{"summary":"reviewed","comments":[]}')
        service = ReviewService(provider)

        def key(*records):
            index = (
                TargetedDiffEvidence(snapshot, {r.path: r for r in records})
                if records
                else None
            )
            return service._continuation_scope_digest(
                replace(request, targeted_diff_evidence=index),
                provider=provider,
                profile="default",
                budget=service.budget,
                incremental=None,
            )

        self.assertEqual(key(primary, sibling), key(sibling, primary))
        self.assertNotEqual(
            key(primary, sibling), key(primary, record("b.py", "different"))
        )
        self.assertNotEqual(key(primary, sibling), key())

    def test_primary_and_supplemental_diffs_share_one_aggregate_budget(self):
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        primary = analyze_diff(patch_diff("a.py", "@@ -1 +1 @@\n-old\n+new\n"))
        sibling = analyze_diff(patch_diff("b.py", "@@ -1 +1 @@\n-old\n+new\n"))
        records = tuple(
            EvidenceRecord.from_diff_record(item.file_records[0], snapshot)
            for item in (primary, sibling)
        )
        for field, limit in (
            ("max_total_diff_bytes", primary.diff_bytes),
            ("max_total_diff_lines", primary.diff_lines),
            ("max_total_files", 1),
            ("max_total_hunks", 1),
        ):
            with self.subTest(field=field):
                bounded = replace(DEFAULT_TOTAL_WORK_BUDGET, **{field: limit})
                self.assertTrue(_targeted_work_fits(primary, records[:1], bounded))
                self.assertFalse(_targeted_work_fits(primary, records, bounded))

    def test_paths_content_snapshot_and_both_sides_of_renames(self):
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        changes = (
            ("src/ok.py", None, "text", "safe"),
            ("src/renamed_ok.py", "src/before.py", "text", "safe rename"),
            ("src/.env", None, "text", "private"),
            ("src/code.py", None, "text", "Bearer " + "synthetic_fixture"),
            ("src/renamed.py", "src/credentials.json", "text", "private"),
            ("src/moved.py", "outside/moved.py", "text", "outside"),
            ("src/partial.py", None, "partial_text", "partial"),
            ("src/unverified.py", None, "unsupported", "unsupported"),
            ("src/ambiguous.py", "src/old.py", "text", "old alias"),
            ("src/ambiguous.py", None, "text", "second candidate"),
        )
        inventory = []
        records = []
        for path, old, disposition, line in changes:
            row = {"path": path, "disposition": disposition, "previous_path": old}
            inventory.append(row)
            diff = patch_diff(path, f"@@ -1 +1 @@\n-old\n+{line}\n", old_path=old)
            records.append((analyze_diff(diff).file_records[0], ()))
        index = _targeted_diff_evidence(
            snapshot,
            inventory,
            records,
            allowed_paths=("src/**",),
            max_diff_bytes=4096,
            verified_mirrors=(),
        )
        self.assertEqual(set(index.by_path), {"src/ok.py", "src/renamed_ok.py"})
        for changed in (
            {"repository": "other/repo"},
            {"pull_request_number": 2},
            {"base_sha": "1" * 40},
            {"head_sha": "2" * 40},
        ):
            fields = dict(
                repository=snapshot.repository,
                pull_request_number=1,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
            )
            with (
                self.subTest(changed=changed),
                self.assertRaisesRegex(ReviewInputError, "snapshot"),
            ):
                ReviewRequest(
                    diff=records[0][0].text,
                    targeted_diff_evidence=index,
                    **(fields | changed),
                )

    def test_targeted_work_fits_counts_distinct_paths_with_identical_diff_text(
        self,
    ) -> None:
        from types import SimpleNamespace

        primary_diff = patch_diff("a.py", "@@ -1 +1 @@\n-x\n+y\n")
        primary = analyze_diff(primary_diff)

        dup_rec = SimpleNamespace(
            path="b.py",
            diff=primary.file_records[0].text,
            analysis=primary,
        )
        bounded = replace(
            DEFAULT_TOTAL_WORK_BUDGET,
            max_total_diff_bytes=primary.diff_bytes,
            max_total_files=1,
        )
        self.assertFalse(_targeted_work_fits(primary, (dup_rec,), bounded))

    def test_original_head_range_returns_none_for_truncated_excerpt_slice(
        self,
    ) -> None:
        from types import SimpleNamespace

        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        diff = patch_diff(
            "src/a.py",
            "@@ -10,1 +10,3 @@\n keep\n+one\n+two\n",
        )
        record = EvidenceRecord.from_diff_record(
            analyze_diff(diff).file_records[0], snapshot
        )
        shifted_excerpt = PinnedEvidenceExcerpt(
            "src/a.py",
            HEAD_A,
            11,
            12,
            None,
            "related_diff_hunk",
            "one\ntwo",
            hashlib.sha256(b"one\ntwo").hexdigest(),
        )
        with patch(
            "review_sensei.review_decision_evidence.original_head_excerpts",
            return_value=(shifted_excerpt,),
        ):
            self.assertIsNone(original_head_range(record, 10, 12))

        truncated_stub = SimpleNamespace(start_line=10, end_line=12, text="keep\none\n")
        with patch(
            "review_sensei.review_decision_evidence.original_head_excerpts",
            return_value=(truncated_stub,),
        ):
            self.assertIsNone(original_head_range(record, 10, 12))

    def test_context_request_and_targeted_diff_evidence_invariants(self) -> None:
        # ContextRequest validates head_ranges bounds, uniqueness, membership, and redacts denied paths.
        with self.assertRaises(ScopeRequestDenied) as denied_ctx:
            ContextRequest("app.py", "joint", ("../secret.py",), "Check helper.")
        self.assertNotIn("secret.py", str(denied_ctx.exception))

        for bad_ranges in (
            (RequestedHeadRange("other.py", 1, 2),),
            (RequestedHeadRange("app.py", 1, 2),),
            (
                RequestedHeadRange("units.py", 1, 2),
                RequestedHeadRange("units.py", 3, 4),
            ),
            (RequestedHeadRange("units.py", 1, MAX_REQUESTED_HEAD_LINES + 5),),
        ):
            with self.subTest(bad_ranges=bad_ranges):
                with self.assertRaises(ReviewInputError):
                    ContextRequest(
                        "app.py",
                        "joint",
                        ("units.py",),
                        "Check units.",
                        head_ranges=bad_ranges,
                    )

        ok = ContextRequest(
            "app.py",
            "joint",
            ("units.py",),
            "Check units.",
            head_ranges=(RequestedHeadRange("units.py", 1, 1),),
        )
        self.assertEqual(len(ok.head_ranges), 1)

        # TargetedDiffEvidence rejects a record whose parsed analysis is None.
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        bad_diff = "not a valid diff"
        unparsed_record = EvidenceRecord(
            path="src/a.py",
            patch=bad_diff,
            snapshot=snapshot,
            supplied_complete=True,
            provenance="canonical-diff",
            original_diff=bad_diff,
        )
        self.assertIsNone(unparsed_record.analysis)
        with self.assertRaisesRegex(ReviewInputError, "targeted diff evidence"):
            TargetedDiffEvidence(snapshot, {"src/a.py": unparsed_record})

    def test_missing_range_drops_prior_bridge_keys_and_records(self) -> None:
        from review_sensei import discovery_work as dw

        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        app_diff = patch_diff("app.py", "@@ -1 +1 @@\n-a\n+b\n")
        units_diff = patch_diff("units.py", "@@ -1 +1 @@\n-c\n+d\n")
        targeted = TargetedDiffEvidence(
            snapshot,
            {
                "app.py": EvidenceRecord.from_diff_record(
                    analyze_diff(app_diff).file_records[0], snapshot
                ),
                "units.py": EvidenceRecord.from_diff_record(
                    analyze_diff(units_diff).file_records[0], snapshot
                ),
            },
        )
        req_payload = {
            "summary": "Reviewed.",
            "context_requests": [
                {
                    "kind": "discovery",
                    "reference": "app.py",
                    "required_paths": ["units.py"],
                    "reason": "Inspect line 1 in units.",
                    "head_ranges": {"units.py": [1, 1]},
                }
            ],
        }

        class _SeqProvider(FakeProvider):
            def __init__(self) -> None:
                super().__init__(json.dumps(req_payload))

            def complete(self, request):
                return ProviderResponse(json.dumps(req_payload), "fake")

        recorded_calls = []
        orig_plan_work = dw.plan_work

        def _spy_plan_work(stage_name, bundle, requirements, **kwargs):
            recorded_calls.append((bundle, tuple(requirements)))
            return orig_plan_work(stage_name, bundle, requirements, **kwargs)

        request = ReviewRequest(
            diff=app_diff,
            repository="org/repo",
            pull_request_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            targeted_diff_evidence=targeted,
            orchestrate_large_changes=True,
        )
        service = ReviewService(
            _SeqProvider(), work_budgets=ReviewWorkBudgets(mode="unified")
        )
        with (
            patch.object(dw, "plan_work", side_effect=_spy_plan_work),
            patch.object(dw, "original_head_range", return_value=None),
        ):
            service.run(request)

        bridge_calls = [
            call
            for call in recorded_calls
            if call[1] and call[1][0].identity.startswith("bridge:")
        ]
        self.assertEqual(len(bridge_calls), 1)
        bridge_bundle, bridge_reqs = bridge_calls[0]
        self.assertEqual(bridge_bundle.records, ())
        self.assertEqual(len(bridge_reqs), 1)
        expected_scope = {
            "reference": "app.py",
            "kind": "discovery",
            "required_paths": ["units.py"],
            "reason": "Inspect line 1 in units.",
            "head_ranges": {"units.py": [1, 1]},
        }
        self.assertEqual(
            bridge_reqs[0].evidence_ids,
            (evidence_digest({"missing_range": expected_scope}),),
        )

    def test_targeted_scope_validator_retains_self_reference_as_path_obligation(
        self,
    ) -> None:
        validator = TargetedScopeValidator(
            {"app.py", "units.py"},
            range_available=lambda selector: selector.path == "units.py",
        )
        denied_payload = [
            {
                "reference": "app.py",
                "kind": "discovery",
                "required_paths": ["app.py", "units.py"],
                "reason": "Inspect app and units.",
                "head_ranges": {"app.py": [1, 1], "units.py": [1, 1]},
            }
        ]
        with self.assertRaises(ScopeRequestDenied):
            validator.parse(denied_payload, "batch-1", {"app.py"})

        retained = validator.denied["batch-1"][1]["app.py"]
        self.assertEqual(retained.paths, {"app.py"})
        self.assertEqual(
            retained.ranges, {"units.py": RequestedHeadRange("units.py", 1, 1)}
        )

        accepted = validator.parse(
            [
                {
                    "reference": "app.py",
                    "kind": "discovery",
                    "required_paths": ["app.py", "units.py"],
                    "reason": "Inspect app and units.",
                    "head_ranges": {"units.py": [1, 1]},
                }
            ],
            "batch-1",
            {"app.py"},
        )
        self.assertEqual(len(accepted), 1)
        self.assertEqual(
            accepted[0].head_ranges, (RequestedHeadRange("units.py", 1, 1),)
        )

    def test_missing_targeted_path_range_returns_false_without_key_error(self) -> None:
        from review_sensei import discovery_work as dw

        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        app_diff = patch_diff("app.py", "@@ -1 +1 @@\n-a\n+b\n")
        targeted = TargetedDiffEvidence(
            snapshot,
            {
                "app.py": EvidenceRecord.from_diff_record(
                    analyze_diff(app_diff).file_records[0], snapshot
                )
            },
        )
        captured_validators = []
        orig_validator = dw.TargetedScopeValidator

        def _spy_validator(allowed_paths, range_available):
            validator = orig_validator(allowed_paths, range_available)
            captured_validators.append((validator, range_available))
            return validator

        request = ReviewRequest(
            diff=app_diff,
            repository="org/repo",
            pull_request_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            targeted_diff_evidence=targeted,
            orchestrate_large_changes=True,
        )
        service = ReviewService(
            FakeProvider(json.dumps({"summary": "Reviewed."})),
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        with patch.object(dw, "TargetedScopeValidator", side_effect=_spy_validator):
            service.run(request)

        self.assertTrue(captured_validators)
        for validator, range_available in captured_validators:
            self.assertFalse(range_available(RequestedHeadRange("missing.py", 1, 1)))
            self.assertTrue(range_available(RequestedHeadRange("app.py", 1, 1)))
            with self.assertRaises(ScopeRequestDenied):
                validator._ranges(
                    {"missing.py": [1, 1]},
                    ContextRequest("app.py", "discovery", ("missing.py",), "Check."),
                )

    def test_targeted_output_correction_manifest_scales_above_512_bytes(self) -> None:
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        paths = [
            f"packages/module_{idx:02d}/very_long_component_name_{idx:02d}.py"
            for idx in range(18)
        ]
        targeted_records = {}
        first_diff = ""
        for idx, path in enumerate(paths):
            diff = patch_diff(path, f"@@ -1 +1 @@\n-old_{idx}\n+new_{idx}\n")
            if idx == 0:
                first_diff = diff
            targeted_records[path] = EvidenceRecord.from_diff_record(
                analyze_diff(diff).file_records[0], snapshot
            )
        targeted = TargetedDiffEvidence(snapshot, targeted_records)
        denied = json.dumps(
            {
                "summary": "Reviewed.",
                "context_requests": [
                    {
                        "reference": paths[0],
                        "kind": "discovery",
                        "required_paths": ["unchanged.txt"],
                        "reason": "Need sibling.",
                    }
                ],
            }
        )
        prompts: list[str] = []

        class _CaptureProvider(FakeProvider):
            def __init__(self) -> None:
                super().__init__(denied)

            def complete(self, request):
                prompts.append(request.prompt)
                return ProviderResponse(denied, "fake")

        request = ReviewRequest(
            diff=first_diff,
            repository="org/repo",
            pull_request_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            targeted_diff_evidence=targeted,
            orchestrate_large_changes=True,
        )
        service = ReviewService(
            _CaptureProvider(),
            work_budgets=ReviewWorkBudgets(
                mode="unified", batch_prompt_bytes=32 * 1024
            ),
        )
        with self.assertLogs("review_sensei.execution"):
            service.run(request)
        self.assertEqual(len(prompts), 4)
        self.assertIn('Omit "head_ranges" unless exact inclusive', prompts[0])
        self.assertIn(paths[-1], prompts[1])

    def test_independent_relationships_pack_separately_and_retry_with_only_their_evidence(
        self,
    ):
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        refs = ("reference_a.py", "reference_b.py")
        siblings = ("evidence_a.py", "evidence_b.py")
        primary = {
            path: patch_diff(path, f"@@ -1 +1 @@\n-old\n+REFERENCE_{idx}\n")
            for idx, path in enumerate(refs)
        }
        companions = {
            path: patch_diff(
                path, f"@@ -1 +1 @@\n-old\n+COMPANION_{idx} " + "é" * 1800 + "\n"
            )
            for idx, path in enumerate(siblings)
        }
        supplied = TargetedDiffEvidence(
            snapshot,
            {
                path: EvidenceRecord.from_diff_record(
                    analyze_diff(diff).file_records[0], snapshot
                )
                for path, diff in {**primary, **companions}.items()
            },
        )
        # A complete UTF-8 body costs more than the rendered prompt because
        # Ollama serializes this input as a JSON string.
        requests = []
        byte_limit = 26 * 1024

        def opener(request, timeout, context):
            prompt = json.loads(request.data)["prompt"]
            requests.append((prompt, len(request.data)))
            answer = {"summary": "Inspected.", "comments": []}
            if len(requests) == 1:
                answer["context_requests"] = [
                    {
                        "reference": ref,
                        "kind": "discovery",
                        "required_paths": [sibling],
                        "reason": "Inspect the corresponding sibling.",
                    }
                    for ref, sibling in zip(refs, siblings, strict=True)
                ]
            raw = "malformed" if len(requests) == 2 else json.dumps(answer)
            return io.BytesIO(json.dumps({"response": raw}).encode())

        run = ReviewService(
            OllamaProvider(model="qwen3.5:4b", opener=opener),
            work_budgets=ReviewWorkBudgets(
                mode="unified", batch_prompt_bytes=byte_limit
            ),
        ).run(
            ReviewRequest(
                diff="".join(primary.values()),
                repository="org/repo",
                pull_request_number=1,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                targeted_diff_evidence=supplied,
                orchestrate_large_changes=True,
            )
        )
        self.assertEqual(run.outcome.status, "reviewed", run.pending_reasons)
        self.assertEqual(run.outcome.provider_calls, 4)
        self.assertTrue(all(size <= byte_limit for _, size in requests))
        bridged = [prompt for prompt, _ in requests[1:]]
        self.assertTrue(
            all(
                "Targeted diff evidence for the final context wave." in prompt
                for prompt in bridged
            )
        )
        self.assertTrue(
            all(
                sum(f"COMPANION_{n}" in prompt for n in range(2)) == 1
                for prompt in bridged
            )
        )
        self.assertEqual(
            bridged[1].split("<review-output-correction>")[0].rstrip(),
            bridged[0].rstrip(),
        )
        self.assertNotIn("Permitted required_paths", bridged[1])
        self.assertNotEqual("COMPANION_0" in bridged[0], "COMPANION_0" in bridged[2])

    def _exercise_independent_origin_scopes(
        self, *, whole_reference: bool, max_calls: int = 4
    ):
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        diff = patch_diff(
            "reference.py",
            '@@ -1 +1 @@\n-old a\n+ORIGIN_A="' + "a" * 5000 + '"\n'
            '@@ -100 +100 @@\n-old b\n+ORIGIN_B="' + "b" * 5000 + '"\n',
        )
        companion = patch_diff(
            "helper.py",
            '@@ -10 +10 @@\n-old first\n+COMPANION_FIRST="' + "s" * 500 + '"\n'
            '@@ -30 +30 @@\n-old second\n+COMPANION_SECOND="' + "v" * 500 + '"\n',
        )
        supplied = TargetedDiffEvidence(
            snapshot,
            {
                item.canonical_path: EvidenceRecord.from_diff_record(item, snapshot)
                for text in (diff, companion)
                for item in analyze_diff(text).file_records
                if item.canonical_path is not None
            },
        )
        requests = []
        capacity = 15_500

        def opener(raw_request, **kwargs):
            self.assertLessEqual(len(raw_request.data), capacity)
            prompt = json.loads(raw_request.data)["prompt"]
            self.assertNotEqual("+ORIGIN_A" in prompt, "+ORIGIN_B" in prompt)
            bridge = "Targeted diff evidence for the final context wave." in prompt
            requests.append((bridge, "+ORIGIN_A" in prompt))
            result = {"summary": "Reviewed the assigned origin.", "comments": []}
            if bridge:
                self.assertIn("+COMPANION_FIRST", prompt)
                self.assertIn("+COMPANION_SECOND", prompt)
            else:
                self.assertNotIn("+COMPANION_FIRST", prompt)
                result["context_requests"] = [
                    {
                        "reference": "reference.py",
                        "kind": "discovery",
                        "required_paths": (
                            ["reference.py", "helper.py"]
                            if whole_reference
                            else ["helper.py"]
                        ),
                        "reason": "Compare the assigned edit with the helper contract.",
                    }
                ]
            return io.BytesIO(json.dumps({"response": json.dumps(result)}).encode())

        request = ReviewRequest(
            diff=diff,
            repository="org/repo",
            pull_request_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            decision_whole_diff_paths=(),
            targeted_diff_evidence=supplied,
            orchestrate_large_changes=True,
        )
        with tempfile.TemporaryDirectory() as directory:

            def run():
                service = ReviewService(
                    OllamaProvider(model="qwen3.5:4b", opener=opener),
                    budget=ResourceBudget.create(max_provider_calls=max_calls),
                    work_budgets=ReviewWorkBudgets(
                        mode="unified", batch_prompt_bytes=capacity
                    ),
                )
                return service.run(
                    request,
                    work_recovery=WorkRecoveryStore(
                        Path(directory), key=b"k" * 32, artifacts="diagnostics"
                    ),
                )

            first = run()
            sent = list(requests)
            original_parse = TargetedScopeValidator.parse
            readback_modes = []

            def observe_readback(
                validator, value, batch_id, references, *, live_response=True
            ):
                readback_modes.append((bool(value), live_response))
                return original_parse(
                    validator, value, batch_id, references, live_response=live_response
                )

            with patch.object(TargetedScopeValidator, "parse", observe_readback):
                replay = run()
        self.assertEqual(requests, sent)
        self.assertEqual(first.result, replay.result)
        self.assertFalse(any(live for _, live in readback_modes), readback_modes)
        if not whole_reference and max_calls == 4:
            self.assertEqual(
                {requested for requested, _ in readback_modes}, {True, False}
            )
        self.assertEqual(sent[:2], [(False, True), (False, False)])
        if whole_reference:
            self.assertEqual((first.outcome.status, len(sent)), ("partial", 2))
            self.assertIn(
                "mandatory-context-and-evidence-oversized", first.pending_reasons
            )
            self.assertIn("scope-expansion-pending", first.pending_reasons)
        elif max_calls == 3:
            self.assertEqual((first.outcome.status, len(sent)), ("partial", 3))
            self.assertIn("provider_call_limit", first.pending_reasons)
            self.assertIn("scope-expansion-pending", first.pending_reasons)
            self.assertFalse(first.result.coverage.fully_reviewed)
        else:
            self.assertEqual((first.outcome.status, len(sent)), ("reviewed", 4))
            self.assertEqual(set(sent[2:]), {(True, True), (True, False)})
            self.assertTrue(first.result.coverage.fully_reviewed)

    def test_targeted_scopes_from_separate_owned_batches_stay_independent(self):
        self._exercise_independent_origin_scopes(whole_reference=False)

    def test_identical_whole_reference_scopes_never_shrink_to_assigned_hunks(self):
        self._exercise_independent_origin_scopes(whole_reference=True)

    def test_incomplete_independent_origin_never_earns_complete_coverage(self):
        self._exercise_independent_origin_scopes(whole_reference=False, max_calls=3)

    def test_oversized_joint_sibling_diff_holds_before_isolated_calls(self) -> None:
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        app_diff = patch_diff("app.py", "@@ -1 +1 @@\n-old\n+new\n")
        hunk_specs = [
            (idx * 100 + 10, f"MARKER_HUNK_{idx}_" + ("x" * 2400))
            for idx in range(1, 5)
        ]
        sib_hunks = "".join(
            f"@@ -{pos},1 +{pos},2 @@\n keep_{idx}\n+{marker}\n"
            for idx, (pos, marker) in enumerate(hunk_specs)
        )
        sib_diff = patch_diff("big_sibling.py", sib_hunks)
        targeted = TargetedDiffEvidence(
            snapshot,
            {
                "app.py": EvidenceRecord.from_diff_record(
                    analyze_diff(app_diff).file_records[0], snapshot
                ),
                "big_sibling.py": EvidenceRecord.from_diff_record(
                    analyze_diff(sib_diff).file_records[0], snapshot
                ),
            },
        )
        req_reply = json.dumps(
            {
                "summary": "Need sibling.",
                "context_requests": [
                    {
                        "reference": "app.py",
                        "kind": "joint",
                        "required_paths": ["big_sibling.py"],
                        "reason": "Inspect big sibling hunks.",
                    }
                ],
            }
        )
        prompts: list[str] = []

        class _BridgeProvider(FakeProvider):
            def complete(self, request):
                prompts.append(request.prompt)
                if len(prompts) == 1:
                    return ProviderResponse(req_reply, "fake")
                # A clean isolated answer cannot verify the requested relationship.
                return ProviderResponse(
                    '{"summary":"No conflict.","comments":[]}', "fake"
                )

        request = ReviewRequest(
            diff=app_diff,
            repository="org/repo",
            pull_request_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            targeted_diff_evidence=targeted,
            orchestrate_large_changes=True,
        )
        service = ReviewService(
            _BridgeProvider(req_reply),
            work_budgets=ReviewWorkBudgets(
                mode="unified", batch_prompt_bytes=12 * 1024
            ),
        )
        run = service.run(request)
        self.assertEqual(run.outcome.status, "partial")
        self.assertEqual(run.result.review_status, "partial")
        self.assertIn("scope-expansion-pending", run.pending_reasons)
        self.assertEqual(run.outcome.provider_calls, 1)
        self.assertEqual(len(prompts), 1)

    def test_oversized_single_sibling_hunk_keeps_joint_obligation_pending(self):
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        app_diff = patch_diff("app.py", "@@ -1 +1 @@\n-old\n+new\n")
        lines = [f"SEGMENT_LINE_{idx:02d}_" + "x" * 900 for idx in range(16)]
        body = "".join(f"+{line}\n" for line in lines)
        sibling_diff = patch_diff("new_sibling.py", f"@@ -0,0 +1,16 @@\n{body}")
        paths = {"app.py": app_diff, "new_sibling.py": sibling_diff}
        targeted = TargetedDiffEvidence(
            snapshot,
            {
                path: EvidenceRecord.from_diff_record(
                    analyze_diff(diff).file_records[0], snapshot
                )
                for path, diff in paths.items()
            },
        )
        required = "MANDATORY_ARCHITECTURE_CONTEXT " + "q" * 800
        document = ReviewDocument(
            "docs/required.md", required, hashlib.sha256(required.encode()).hexdigest()
        )
        prompts: list[str] = []

        class SegmentedProvider(FakeProvider):
            def complete(self, request):
                prompts.append(request.prompt)
                reply = {"summary": "Verified concrete relationship.", "comments": []}
                if len(prompts) == 1:
                    reply.update(request_for("new_sibling.py"))
                return ProviderResponse(json.dumps(reply), "fake")

        service = ReviewService(
            SegmentedProvider("unused"),
            work_budgets=ReviewWorkBudgets(
                mode="unified", batch_prompt_bytes=12 * 1024
            ),
        )
        run = service.run(
            ReviewRequest(
                diff=app_diff,
                repository="org/repo",
                pull_request_number=1,
                base_sha=BASE_SHA,
                head_sha=HEAD_A,
                targeted_diff_evidence=targeted,
                orchestrate_large_changes=True,
                lens_contexts=(
                    ReviewLensContext("architecture", documents=(document,)),
                ),
            )
        )
        self.assertEqual(run.outcome.status, "partial")
        self.assertEqual(run.result.review_status, "partial")
        self.assertEqual(run.outcome.provider_calls, 1)
        self.assertEqual(len(prompts), 1)
        self.assertIn(required, prompts[0])
        self.assertTrue(all(line not in prompts[0] for line in lines))

    def test_oversized_single_hunk_sibling_stays_fail_closed(self) -> None:
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        app_diff = patch_diff("app.py", "@@ -1 +1 @@\n-old\n+new\n")
        oversized_marker = "OVERSIZED_SINGLE_HUNK_" + ("y" * 9000)
        sib_diff = patch_diff(
            "huge_hunk.py", f"@@ -1,1 +1,2 @@\n keep\n+{oversized_marker}\n"
        )
        targeted = TargetedDiffEvidence(
            snapshot,
            {
                "app.py": EvidenceRecord.from_diff_record(
                    analyze_diff(app_diff).file_records[0], snapshot
                ),
                "huge_hunk.py": EvidenceRecord.from_diff_record(
                    analyze_diff(sib_diff).file_records[0], snapshot
                ),
            },
        )
        req_reply = json.dumps(
            {
                "summary": "Need sibling.",
                "context_requests": [
                    {
                        "reference": "app.py",
                        "kind": "discovery",
                        "required_paths": ["huge_hunk.py"],
                        "reason": "Inspect huge hunk.",
                    }
                ],
            }
        )
        prompts: list[str] = []

        class _SingleHunkProvider(FakeProvider):
            def __init__(self) -> None:
                super().__init__(req_reply)

            def complete(self, request):
                prompts.append(request.prompt)
                return ProviderResponse(req_reply, "fake")

        request = ReviewRequest(
            diff=app_diff,
            repository="org/repo",
            pull_request_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            targeted_diff_evidence=targeted,
            orchestrate_large_changes=True,
        )
        service = ReviewService(
            _SingleHunkProvider(),
            work_budgets=ReviewWorkBudgets(
                mode="unified", batch_prompt_bytes=12 * 1024
            ),
        )
        run = service.run(request)
        self.assertEqual(run.outcome.status, "partial")
        self.assertIsNotNone(run.result)
        self.assertEqual(run.result.review_status, "partial")
        self.assertIn("mandatory-context-and-evidence-oversized", run.pending_reasons)
        # Even a fitting prefix is not sent as a substitute for the requested
        # sibling when one source line cannot be admitted.
        self.assertEqual(len(prompts), 1)
        self.assertTrue(all(oversized_marker not in p for p in prompts))

    def test_split_reference_bridge_uses_assigned_hunks_instead_of_oversized_whole_file(
        self,
    ) -> None:
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        assigned_diff = patch_diff(
            "split_ref.py", "@@ -1,1 +1,2 @@\n base\n+assigned_hunk\n"
        )
        unassigned_marker = "UNASSIGNED_WHOLE_FILE_" + ("z" * 10000)
        full_split_diff = patch_diff(
            "split_ref.py",
            f"@@ -1,1 +1,2 @@\n base\n+assigned_hunk\n@@ -200,1 +201,2 @@\n tail\n+{unassigned_marker}\n",
        )
        helper_diff = patch_diff("helper.py", "@@ -1 +1 @@\n-old\n+helper_new\n")
        targeted = TargetedDiffEvidence(
            snapshot,
            {
                "split_ref.py": EvidenceRecord.from_diff_record(
                    analyze_diff(full_split_diff).file_records[0], snapshot
                ),
                "helper.py": EvidenceRecord.from_diff_record(
                    analyze_diff(helper_diff).file_records[0], snapshot
                ),
            },
        )
        req_reply = json.dumps(
            {
                "summary": "Need helper.",
                "context_requests": [
                    {
                        "reference": "split_ref.py",
                        "kind": "discovery",
                        "required_paths": ["helper.py"],
                        "reason": "Verify helper compatibility.",
                    }
                ],
            }
        )
        prompts: list[str] = []

        class _SplitRefProvider(FakeProvider):
            def __init__(self) -> None:
                super().__init__(req_reply)

            def complete(self, request):
                prompts.append(request.prompt)
                if (
                    "Targeted diff evidence for the final context wave."
                    in request.prompt
                ):
                    return ProviderResponse(
                        json.dumps(
                            {"summary": "Verified with helper.", "comments": []}
                        ),
                        "fake",
                    )
                return ProviderResponse(req_reply, "fake")

        request = ReviewRequest(
            diff=assigned_diff,
            repository="org/repo",
            pull_request_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            targeted_diff_evidence=targeted,
            orchestrate_large_changes=True,
        )
        service = ReviewService(
            _SplitRefProvider(),
            work_budgets=ReviewWorkBudgets(
                mode="unified", batch_prompt_bytes=12 * 1024
            ),
        )
        run = service.run(request)
        self.assertEqual(run.outcome.status, "reviewed")
        self.assertIsNotNone(run.result)
        self.assertEqual(run.result.review_status, "complete")
        self.assertGreaterEqual(len(prompts), 2)
        self.assertIn("never unchanged repository files", prompts[0])
        self.assertIn("never include reference itself in head_ranges", prompts[0])
        bridge_prompts = [
            p
            for p in prompts
            if "Targeted diff evidence for the final context wave." in p
        ]
        self.assertEqual(len(bridge_prompts), 1)
        self.assertIn("+assigned_hunk", bridge_prompts[0])
        self.assertIn("+helper_new", bridge_prompts[0])
        self.assertNotIn(unassigned_marker, bridge_prompts[0])

    def test_bridge_accepts_file_level_finding_on_assigned_split_reference_and_classifies_sibling_rejection(
        self,
    ) -> None:
        self.assertEqual(
            classify_invalid_provider_output(
                ReviewInputError("targeted finding exceeds its assigned paths"),
                stage="output_validation",
            ),
            "targeted_finding_out_of_scope",
        )
        snapshot = EvidenceSnapshot("org/repo", 1, BASE_SHA, HEAD_A)
        assigned_diff = patch_diff(
            "split_ref.py", "@@ -1,1 +1,2 @@\n base\n+assigned_hunk\n"
        )
        full_split_diff = patch_diff(
            "split_ref.py",
            "@@ -1,1 +1,2 @@\n base\n+assigned_hunk\n@@ -200,1 +201,2 @@\n tail\n+second_hunk\n",
        )
        helper_diff = patch_diff("helper.py", "@@ -1 +1 @@\n-old\n+helper_new\n")
        targeted = TargetedDiffEvidence(
            snapshot,
            {
                "split_ref.py": EvidenceRecord.from_diff_record(
                    analyze_diff(full_split_diff).file_records[0], snapshot
                ),
                "helper.py": EvidenceRecord.from_diff_record(
                    analyze_diff(helper_diff).file_records[0], snapshot
                ),
            },
        )
        req_reply = json.dumps(
            {
                "summary": "Need helper.",
                "context_requests": [
                    {
                        "reference": "split_ref.py",
                        "kind": "discovery",
                        "required_paths": ["helper.py"],
                        "reason": "Verify helper contract.",
                    }
                ],
            }
        )
        bridge_reply = json.dumps(
            {
                "summary": "Confirmed file-level defect on split_ref.py.",
                "comments": [
                    {
                        "path": "split_ref.py",
                        "line": 999,
                        "severity": "medium",
                        "blocking": True,
                        "body": "Mismatch with helper.",
                    }
                ],
            }
        )
        prompts: list[str] = []

        class _FileAnchorBridgeProvider(FakeProvider):
            def __init__(self) -> None:
                super().__init__(req_reply)

            def complete(self, request):
                prompts.append(request.prompt)
                if (
                    "Targeted diff evidence for the final context wave."
                    in request.prompt
                ):
                    return ProviderResponse(bridge_reply, "fake")
                return ProviderResponse(req_reply, "fake")

        patch_digest = EvidenceRecord.from_diff_record(
            analyze_diff(assigned_diff).file_records[0], snapshot
        ).patch_sha256
        request = ReviewRequest(
            diff=assigned_diff,
            repository="org/repo",
            pull_request_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_A,
            targeted_diff_evidence=targeted,
            orchestrate_large_changes=True,
            discovery_hunk_record_digests=(patch_digest,),
        )
        service = ReviewService(
            _FileAnchorBridgeProvider(),
            work_budgets=ReviewWorkBudgets(mode="unified"),
        )
        with self.assertLogs("review_sensei", level="INFO"):
            run = service.run(request)
        self.assertEqual(run.outcome.status, "reviewed")
        self.assertIsNotNone(run.result)
        self.assertEqual(run.result.review_status, "complete")
        bridge_prompts = [
            p
            for p in prompts
            if "Targeted diff evidence for the final context wave." in p
        ]
        self.assertEqual(len(bridge_prompts), 1)
        self.assertIn(
            "This is the final context wave: report findings only",
            bridge_prompts[0],
        )
        self.assertIn(
            "return a context request to keep this review incomplete.",
            bridge_prompts[0],
        )
        self.assertNotIn("omit context_requests", bridge_prompts[0])
        self.assertNotIn(
            "You may optionally return context_requests", bridge_prompts[0]
        )
        self.assertEqual(len(run.result.comments), 1)
        self.assertEqual(run.result.comments[0].path, "split_ref.py")
        self.assertEqual(run.result.comments[0].side, "FILE")

    def test_empty_and_null_head_ranges_normalize_without_poisoning_obligations(
        self,
    ) -> None:
        available = {RequestedHeadRange("units.py", 1, 1)}
        validator = TargetedScopeValidator(
            {"app.py", "units.py"}, lambda r: r in available
        )
        for empty_ranges in ({}, None):
            parsed = validator.parse(
                [
                    {
                        "reference": "app.py",
                        "kind": "discovery",
                        "required_paths": ["units.py"],
                        "reason": "Inspect sibling units.",
                        "head_ranges": empty_ranges,
                    }
                ],
                f"batch-{type(empty_ranges).__name__}",
                {"app.py"},
            )
            self.assertEqual(len(parsed), 1)
            self.assertEqual(parsed[0].head_ranges, ())

        with self.assertRaises(ScopeRequestDenied) as first_err:
            validator.parse(
                [
                    {
                        "reference": "app.py",
                        "kind": "discovery",
                        "required_paths": ["unchanged.txt"],
                        "reason": "Inspect sibling.",
                        "head_ranges": None,
                    }
                ],
                "batch-retry",
                {"app.py"},
            )
        self.assertEqual(
            classify_invalid_provider_output(
                first_err.exception, stage="output_validation"
            ),
            "scope_request_out_of_scope",
        )
        retried = validator.parse(
            [
                {
                    "reference": "app.py",
                    "kind": "discovery",
                    "required_paths": ["units.py"],
                    "reason": "Inspect sibling units instead.",
                }
            ],
            "batch-retry",
            {"app.py"},
        )
        self.assertEqual(len(retried), 1)
        self.assertEqual(retried[0].required_paths, ("units.py",))
        self.assertEqual(retried[0].head_ranges, ())

    def test_readback_cannot_seed_or_bypass_live_scope_repair_obligations(self):
        validator = TargetedScopeValidator(
            {"notes.txt", "units.py"},
            lambda item: item == RequestedHeadRange("units.py", 1, 1),
        )
        batch, references = "batch-1", {"app.py"}

        readback = request_for("unchanged.txt")["context_requests"]
        readback[0]["required_paths"].append("notes.txt")
        with self.assertRaisesRegex(ScopeRequestDenied, "host-approved evidence"):
            validator.parse(readback, batch, references, live_response=False)
        self.assertIsNone(validator.repair_witness(batch))

        live = request_for("unchanged.txt")["context_requests"]
        live[0].update(
            required_paths=["unchanged.txt", "notes.txt", "units.py"],
            head_ranges={"units.py": [1, 1]},
        )
        with self.assertRaisesRegex(ScopeRequestDenied, "host-approved evidence"):
            validator.parse(live, batch, references)
        witness = {
            "minimum_requests": 1,
            "references": {
                "app.py": {
                    "full_paths": ["notes.txt"],
                    "head_ranges": {"units.py": [1, 1]},
                }
            },
        }
        self.assertEqual(validator.repair_witness(batch), witness)

        with self.assertRaisesRegex(ScopeRequestDenied, "host-approved evidence"):
            validator.parse(readback, batch, references, live_response=False)
        allowed_but_incomplete = request_for("notes.txt")["context_requests"]
        with self.assertRaisesRegex(ScopeRequestDenied, "did not preserve obligations"):
            validator.parse(
                allowed_but_incomplete, batch, references, live_response=False
            )
        self.assertEqual(validator.repair_witness(batch), witness)

        corrected = request_for("units.py")["context_requests"]
        corrected[0].update(
            required_paths=["notes.txt", "units.py"],
            head_ranges={"units.py": [1, 1]},
        )
        [accepted] = validator.parse(corrected, batch, references)
        self.assertEqual(accepted.required_paths, ("notes.txt", "units.py"))
        self.assertEqual(accepted.head_ranges, (RequestedHeadRange("units.py", 1, 1),))

    def test_basic_scope_keeps_invalid_values_distinct_from_denied_paths(self):
        def parse(*values):
            return parse_context_requests(
                list(values),
                references={"app.py", "notes.txt"},
                allowed_paths={"units.py"},
            )

        legal = request_for("units.py")["context_requests"][0]
        malformed_reference = {**legal, "reference": ""}
        with self.assertRaises(ReviewInputError) as raised:
            parse(malformed_reference)
        self.assertNotIsInstance(raised.exception, ScopeRequestDenied)

        invalid_path = {**legal, "required_paths": [""]}
        with self.assertRaises(ScopeRequestDenied):
            parse(invalid_path)
        separate_legal = {**legal, "reference": "notes.txt"}
        with self.assertRaises(ScopeRequestDenied):
            parse(invalid_path, separate_legal)
        with self.assertRaisesRegex(ReviewInputError, "identities conflict"):
            parse(invalid_path, legal)
        self.assertEqual(len(parse(legal, separate_legal)), 2)

    def test_repairable_metadata_never_authenticates_unsupported_selectors(self):
        validator = TargetedScopeValidator({"units.py"}, lambda _r: False)
        ref, batch = {"app.py"}, "batch"
        valid = request_for("units.py")["context_requests"][0]
        invalid = {**valid, "kind": "invalid"}
        for item in (
            {**invalid, "required_paths": ["other.py"]},
            {**invalid, "required_paths": []},
            {**invalid, "reference": "sibling.py"},
            {**invalid, "head_ranges": {"units.py": [1, 1]}},
            {**invalid, "extra": True},
            {**invalid, "kind": []},
            {**invalid, "reason": None},
        ):
            with self.subTest(item=item), self.assertRaises(ReviewInputError) as err:
                validator.parse([item], batch, ref)
            self.assertNotIsInstance(err.exception, ScopeValueInvalid)
            self.assertNotIsInstance(err.exception, ScopeRequestDenied)
            self.assertIsNone(validator.repair_witness(batch))
        with self.assertRaises(ReviewInputError) as err:
            validator.parse([invalid], batch, ref, live_response=False)
        self.assertNotIsInstance(err.exception, ScopeValueInvalid)
        self.assertIsNone(validator.repair_witness(batch))

    def test_unknown_kind_never_pins_the_selector_probe_placeholder(self):
        validator = TargetedScopeValidator({"units.py"}, lambda _r: True)
        refs, batch = {"app.py"}, "batch"
        item = request_for("units.py")["context_requests"][0]
        invalid = {**item, "kind": "invalid"}
        with self.assertRaises(ScopeValueInvalid):
            validator.parse([invalid], batch, refs)
        witness = validator.repair_witness(batch)
        self.assertNotIn("kind", witness["references"]["app.py"])

        discovery = {**item, "kind": "discovery"}
        for rejected in ({**discovery, "reason": ""}, invalid):
            with self.assertRaises(ScopeValueInvalid):
                validator.parse([rejected], batch, refs)
            witness = validator.repair_witness(batch)
            self.assertEqual(witness["references"]["app.py"]["kind"], "discovery")
        with self.assertRaises(ScopeRequestDenied):
            validator.parse([item], batch, refs)
        (accepted,) = validator.parse([discovery], batch, refs)
        self.assertEqual(accepted.kind, "discovery")

    def test_invalid_scope_value_pins_count_kind_and_selectors_across_readback(self):
        validator = TargetedScopeValidator({"units.py", "notes.txt"}, lambda _r: True)
        refs, batch = {"app.py", "other.py"}, "batch"
        item = request_for("units.py")["context_requests"][0]
        for invalid in ({**item, "reason": ""}, {**item, "kind": "invalid"}):
            with self.assertRaises(ScopeValueInvalid):
                validator.parse([invalid], batch, refs)
        witness = validator.repair_witness(batch)
        self.assertEqual(witness["references"]["app.py"]["kind"], "joint")
        for replacement in (
            [],
            [item, {**item, "reference": "other.py"}],
            [{**item, "reference": "other.py"}],
            [{**item, "kind": "discovery"}],
            [{**item, "required_paths": ["units.py", "notes.txt"]}],
            [{**item, "head_ranges": {"units.py": [1, 1]}}],
        ):
            for live in (True, False):
                with (
                    self.subTest(replacement=replacement, live=live),
                    self.assertRaisesRegex(
                        ScopeRequestDenied, "did not preserve obligations"
                    ),
                ):
                    validator.parse(replacement, batch, refs, live_response=live)
                self.assertEqual(validator.repair_witness(batch), witness)
        # A subsequent denial must not poison the next approved correction.
        with self.assertRaises(ScopeRequestDenied):
            validator.parse(
                [{**item, "required_paths": ["notes.txt", "outside.txt"]}],
                batch,
                refs,
            )
        self.assertEqual(validator.repair_witness(batch), witness)
        self.assertEqual(len(validator.parse([item], batch, refs)), 1)

    def test_scope_correction_preserves_denied_and_validated_obligations(self):
        validator = TargetedScopeValidator(
            {"notes.txt", "units.py"},
            lambda item: item == RequestedHeadRange("units.py", 1, 1),
        )
        batch, references = "batch-1", {"app.py"}
        denied = request_for("notes.txt")["context_requests"]
        denied[0]["required_paths"].append("outside.txt")
        with self.assertRaises(ScopeRequestDenied):
            validator.parse(denied, batch, references)
        accepted = request_for("units.py")["context_requests"]
        accepted[0].update(
            required_paths=["notes.txt", "units.py"],
            head_ranges={"units.py": [1, 1]},
        )

        def invalid_output(_scope):
            raise ReviewFormatError("Unrelated invalid finding fields")

        with self.assertRaises(ReviewFormatError):
            validator.parse_with_output_validation(
                accepted, batch, references, invalid_output
            )
        self.assertEqual(
            validator.repair_witness(batch),
            {
                "minimum_requests": 1,
                "references": {
                    "app.py": {
                        "full_paths": ["notes.txt"],
                        "head_ranges": {"units.py": [1, 1]},
                        "kind": "joint",
                    }
                },
            },
        )
        intersection = request_for("notes.txt")["context_requests"]
        changed_kind = [{**accepted[0], "kind": "discovery"}]
        for replacement in (intersection, changed_kind):
            with (
                self.subTest(replacement=replacement),
                self.assertRaisesRegex(
                    ScopeRequestDenied, "did not preserve obligations"
                ),
            ):
                validator.parse(replacement, batch, references)
        self.assertEqual(len(validator.parse(accepted, batch, references)), 1)

    def test_only_authenticated_live_scope_can_survive_format_rejection(self):
        allowed_range = RequestedHeadRange("units.py", 1, 1)
        current_ranges = {allowed_range}
        validator = TargetedScopeValidator(
            {"notes.txt", "units.py"}, current_ranges.__contains__
        )
        references = {"app.py"}
        raw = request_for("units.py")["context_requests"]
        raw[0].update(
            required_paths=["notes.txt", "units.py"],
            head_ranges={"units.py": [1, 1]},
            reason="Provider text must not enter the witness.",
        )
        validation_calls = 0

        def invalid_fields(_scope):
            nonlocal validation_calls
            validation_calls += 1
            raise ReviewFormatError("Unrelated invalid finding fields")

        denied = request_for("outside.txt", reference="unassigned.py")
        with self.assertRaises(ScopeRequestDenied):
            validator.parse_with_output_validation(
                denied["context_requests"], "denied", references, invalid_fields
            )
        self.assertEqual(validation_calls, 0)
        self.assertEqual(
            validator.repair_witness("denied"),
            {"minimum_requests": 1, "references": {}},
        )

        with self.assertRaises(ReviewFormatError):
            validator.parse_with_output_validation(
                raw, "readback", references, invalid_fields, live_response=False
            )
        self.assertIsNone(validator.repair_witness("readback"))
        with self.assertRaises(ReviewFormatError):
            validator.parse_with_output_validation(
                raw, "live", references, invalid_fields
            )
        self.assertEqual(validation_calls, 2)
        self.assertEqual(
            validator.repair_witness("live"),
            {
                "minimum_requests": 1,
                "references": {
                    "app.py": {
                        "full_paths": ["notes.txt"],
                        "head_ranges": {"units.py": [1, 1]},
                        "kind": "joint",
                    }
                },
            },
        )
        current_ranges.clear()
        self.assertEqual(
            validator.repair_witness("live"),
            {
                "minimum_requests": 1,
                "references": {
                    "app.py": {
                        "full_paths": ["notes.txt"],
                        "head_ranges": {},
                        "kind": "joint",
                    }
                },
            },
        )

    def test_scope_validator_distinguishes_range_and_obligation_denials(self) -> None:
        validator = TargetedScopeValidator({"app.py", "units.py"}, lambda r: False)
        with self.assertRaises(ScopeRequestDenied) as range_err:
            validator.parse(
                [
                    {
                        "reference": "app.py",
                        "kind": "discovery",
                        "required_paths": ["units.py"],
                        "reason": "Guess line 99.",
                        "head_ranges": {"units.py": [99, 100]},
                    }
                ],
                "batch-range",
                {"app.py"},
            )
        self.assertNotIn("units.py", str(range_err.exception))
        self.assertNotIn("99", str(range_err.exception))
        self.assertEqual(
            classify_invalid_provider_output(
                range_err.exception, stage="output_validation"
            ),
            "scope_request_head_range_out_of_scope",
        )
        with self.assertRaises(ScopeRequestDenied) as retry_err:
            validator.parse(
                [
                    {
                        "reference": "app.py",
                        "kind": "discovery",
                        "required_paths": ["units.py"],
                        "reason": "Widen denied range to full diff.",
                    }
                ],
                "batch-range",
                {"app.py"},
            )
        self.assertEqual(
            classify_invalid_provider_output(
                retry_err.exception, stage="output_validation"
            ),
            "scope_request_obligations_not_preserved",
        )
