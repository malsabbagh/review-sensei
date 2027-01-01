"""Hosted-shaped evidence requests using the real UTF-8 encoder and no network."""

import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.context import admit_prompt_context
from review_sensei.diff import analyze_diff
from review_sensei.discovery_work import _BRIDGE_OUTPUT_CORRECTION
from review_sensei.errors import ReviewInputError
from review_sensei.evidence import (
    EvidenceRecord,
    EvidenceSnapshot,
    TargetedDiffEvidence,
    patch_diff,
)
from review_sensei.models import ReviewDocument, ReviewLensContext, ReviewRequest
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_packing import probe_primary_wire
from review_sensei.service import ReviewService
from review_sensei.stages import ReviewCategory, Stage
from review_sensei.work_recovery import WorkRecoveryStore

WINDOW = 49_152
MARKER = "Targeted diff evidence for the final context wave."


class FinalEvidenceAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.probes = []
        self.stage = Stage(
            "review",
            "Categories:{review_categories}\nContext:{review_context}\nDiff:{diff}",
            ("summary", "comments"),
            categories=(
                ReviewCategory("architecture", "Architecture", ("Check boundaries.",)),
            ),
        )
        self.docs = []
        for i in range(8):
            text = f'private instruction {i}: "á🧭"\n  preserve   {{diff}} and spaces'
            self.docs.append(
                ReviewDocument(
                    f"rules/{i}.md", text, hashlib.sha256(text.encode()).hexdigest()
                )
            )
        # Calibrate the two wire overages without baking in a particular
        # provider's formatting overhead or a copy of a user's diff.
        self.exercise(1)
        self.boundary = 1 + WINDOW - len(self.probes[0])

    def exercise(
        self, size, *, recovery=None, malformed=False, units_size=0, independent=False
    ):
        self.sent.clear()
        self.probes.clear()
        snapshot = EvidenceSnapshot("org/repo", 1, "a" * 40, "b" * 40)
        anchor = patch_diff("app.py", "@@ -1 +1 @@\n-old\n+caller()\n")
        if units_size:
            anchor += patch_diff("reader.py", "@@ -1 +1 @@\n-old\n+units()\n")
        sibling = patch_diff(
            "caller.py", '@@ -1 +1 @@\n-old\n+v = "é  {diff} ' + "x" * size + '"\n'
        )
        other = patch_diff(
            "units.py", "@@ -1 +1 @@\n-old\n+100" + "y" * units_size + "\n"
        )
        targeted = TargetedDiffEvidence(
            snapshot,
            {
                rec.canonical_path: EvidenceRecord.from_diff_record(rec, snapshot)
                for text in (anchor, sibling, other)
                for rec in analyze_diff(text).file_records
            },
        )
        req = ReviewRequest(
            diff=anchor,
            active_category_ids=("architecture",),
            lens_contexts=(
                ReviewLensContext("architecture", documents=tuple(self.docs)),
            ),
            repository="org/repo",
            pull_request_number=1,
            base_sha="a" * 40,
            head_sha="b" * 40,
            targeted_diff_evidence=targeted,
            orchestrate_large_changes=True,
        )

        def opener(request, **kwargs):
            self.assertLessEqual(len(request.data), WINDOW)
            self.sent.append(request.data)
            payload = {"summary": "Reviewed.", "comments": []}
            if MARKER not in json.loads(request.data)["prompt"]:
                payload["context_requests"] = [
                    {
                        "kind": "joint",
                        "reference": "reader.py" if paths == ["units.py"] else "app.py",
                        "required_paths": paths,
                        "reason": (
                            "Check this relationship."
                            if independent
                            else "Check the caller and units together."
                        ),
                    }
                    for paths in (
                        [["caller.py"], ["units.py"]]
                        if independent
                        else [["caller.py", "units.py"]]
                    )
                ]
            response = (
                "malformed"
                if malformed and len(self.sent) == 2
                else json.dumps(payload)
            )
            return io.BytesIO(json.dumps({"response": response}).encode())

        provider = OllamaProvider(model="qwen3.5:4b", opener=opener)
        encode = provider.encode_request

        def capture(request):
            encoded = encode(request)
            if MARKER in request.prompt and request.prompt.endswith(
                _BRIDGE_OUTPUT_CORRECTION
            ):
                self.probes.append(encoded.body)
            return encoded

        service = ReviewService(
            provider,
            stages=(self.stage,),
            work_budgets=ReviewWorkBudgets(mode="unified", batch_prompt_bytes=WINDOW),
        )
        with patch.object(provider, "encode_request", side_effect=capture):
            return service.run(req, work_recovery=recovery)

    def test_independent_relationships_split_but_same_bytes_joint_remain_pending(self):
        # Reconstruct the measured prompt pressure, not any live selector.
        target = 78_342
        size = 35_000
        with self.assertLogs("review_sensei.discovery_work"):
            initial = self.exercise(size, units_size=size)
        units = (
            size
            + target
            - initial.context_admission["overflow_diagnostics"][0][
                "rendered_prompt_bytes"
            ]
        )
        with self.assertLogs("review_sensei.discovery_work") as logs:
            joint = self.exercise(size, units_size=units)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(joint.result.review_status, "partial")
        self.assertIn("scope-expansion-pending", joint.pending_reasons)
        [message] = logs.output
        self.assertEqual(
            json.loads(message.split("evidence_overflow ")[1]),
            {
                "limit_bytes": WINDOW,
                "over_budget_bytes": target - WINDOW,
                "prompt_bytes": target,
                "wire_bytes": None,
            },
        )
        split = self.exercise(size, units_size=units, independent=True)
        self.assertEqual(split.result.review_status, "complete")
        self.assertEqual(len(self.sent), 3)
        followups = [json.loads(body)["prompt"] for body in self.sent[1:]]
        for prompt in followups:
            self.assertIn(MARKER, prompt)
        for evidence, anchor in (
            ("x" * size, "+caller()\n"),
            ("y" * units, "+units()\n"),
        ):
            [owner] = [prompt for prompt in followups if evidence in prompt]
            self.assertIn(anchor, owner)
        self.assertEqual(split.outcome.provider_calls, 3)

    def test_exact_normal_and_wire_only_overages_keep_the_same_joint_evidence(self):
        for extra in (0, 27, 165):
            with self.subTest(extra=extra):
                with patch(
                    "review_sensei.service.dependency_review_note", return_value=""
                ) as notes:
                    run = self.exercise(self.boundary + extra)
                allowances = {
                    call.kwargs["max_bytes"]
                    for call in notes.call_args_list
                    if len(call.args[0].changed_paths) == 3
                }
                self.assertEqual(len(allowances), 1)
                self.assertEqual(run.outcome.provider_calls, 2)
                self.assertEqual(run.result.review_status, "complete")
                self.assertEqual(len(self.probes[0]), WINDOW + extra)
                pretty = json.loads(self.probes[0])["prompt"]
                self.assertLess(len(pretty.encode()), WINDOW)
                selected = json.loads(self.sent[1])["prompt"]
                corrected = selected + "\n\n" + _BRIDGE_OUTPUT_CORRECTION
                self.assertEqual(corrected, json.loads(self.probes[-1])["prompt"])
                self.assertLessEqual(len(self.probes[-1]), WINDOW)
                if not extra:
                    self.assertEqual(corrected, pretty)
                else:
                    self.assertNotEqual(corrected, pretty)
                    self.assertEqual(self.parts(pretty), self.parts(corrected))
                    self.assertIn('+v = "é  {diff} ', selected)
                    self.assertIn("+100\n", selected)
                    self.assertIn("+caller()\n", selected)

    def parts(self, prompt):
        cats, rest = prompt.removeprefix("Categories:").split("\nContext:", 1)
        context, tail = rest.split("\nDiff:", 1)
        return json.loads(cats), json.loads(context), tail

    def test_failed_encoding_is_not_treated_as_a_measured_overrun(self):
        def unavailable(provider, request, *, window):
            if MARKER in request.prompt:
                return False, None
            return probe_primary_wire(provider, request, window=window)

        with (
            patch("review_sensei.discovery_work.probe_primary_wire", unavailable),
            self.assertLogs("review_sensei.discovery_work") as logs,
        ):
            run = self.exercise(1)
        self.assertEqual(run.result.review_status, "partial")
        self.assertNotIn("Prompt budget overflow:", run.result.summary)
        self.assertEqual(len(self.sent), 1)
        self.assertIn('"over_budget_bytes":null', logs.output[0])

    def test_malformed_bridge_uses_exact_admitted_correction(self):
        run = self.exercise(self.boundary + 27, malformed=True)
        self.assertEqual(run.result.review_status, "complete")
        self.assertEqual(len(self.sent), 3)
        self.assertIn(self.sent[2], self.probes)
        self.assertEqual(len(self.sent[2]), min(map(len, self.probes)))

    def test_joint_scope_that_cannot_reserve_correction_is_not_sent(self):
        self.exercise(self.boundary + 27)
        savings = len(self.probes[0]) - len(self.probes[-1])
        for extra in (savings + 1, 20000):
            with (
                self.subTest(extra=extra),
                self.assertLogs("review_sensei.discovery_work") as logs,
            ):
                run = self.exercise(self.boundary + extra)
                self.assertEqual(len(self.sent), 1)
                self.assertEqual(run.result.review_status, "partial")
                self.assertIn("scope-expansion-pending", run.pending_reasons)
                detail = run.context_admission["overflow_diagnostics"][0]
                if extra == savings + 1:
                    self.assertEqual(min(map(len, self.probes)), WINDOW + 1)
                    self.assertEqual(detail["wire_bytes"], WINDOW + extra)
                    self.assertIn(f"wire {WINDOW + extra} bytes", run.result.summary)
                else:
                    self.assertGreater(detail["rendered_prompt_bytes"], WINDOW)
                [message] = logs.output
                stats = json.loads(message.split("evidence_overflow ")[1])
                self.assertEqual(
                    stats.keys(),
                    {"over_budget_bytes", "prompt_bytes", "wire_bytes", "limit_bytes"},
                )
                self.assertTrue(
                    all(v is None or type(v) is int for v in stats.values())
                )
                self.assertGreater(stats["over_budget_bytes"], 0)

    def test_recovery_preserves_compact_dispatch_and_pre_upgrade_terminal_hold(self):
        def original(*args, **kwargs):
            kwargs.pop("compact_render", None)
            return admit_prompt_context(*args, **kwargs)

        for legacy in (False, True):
            with (
                self.subTest(legacy=legacy),
                tempfile.TemporaryDirectory() as directory,
            ):

                def run():
                    return self.exercise(
                        self.boundary + 27,
                        recovery=WorkRecoveryStore(
                            Path(directory), key=b"k" * 32, artifacts="diagnostics"
                        ),
                    )

                with patch(
                    "review_sensei.discovery_work.admit_prompt_context",
                    original if legacy else admit_prompt_context,
                ):
                    first = run()
                self.assertEqual(len(self.sent), 1 if legacy else 2)
                self.assertEqual(
                    first.result.review_status, "partial" if legacy else "complete"
                )
                again = run()
                self.assertEqual(first.result, again.result)
                self.assertFalse(self.sent)
                if not legacy:
                    render = ReviewService._format_prompt

                    def different(*args, **kwargs):
                        prompt = render(*args, **kwargs)
                        return prompt + " " if kwargs.get("compact_context") else prompt

                    with patch.object(ReviewService, "_format_prompt", different):
                        with self.assertRaisesRegex(
                            ReviewInputError, "binding changed"
                        ):
                            run()
                    self.assertFalse(self.sent)
