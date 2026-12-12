"""Offline legacy stage admission with shared optional documents."""

import json
import unittest
from dataclasses import replace

from review_sensei.context import PromptContextOverflow
from review_sensei.models import ReviewRequest
from review_sensei.outcomes import ResourceBudget
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.service import ReviewService
from review_sensei.stages import ReviewCategory, Stage
from tests.test_prompt_context_admission import Provider, lens
from tests.test_v6_blob_evidence import _record_posts

WINDOW = 32 * 1024
DIFF = """diff --git a/package-lock.json b/package-lock.json
--- a/package-lock.json
+++ b/package-lock.json
@@ -1 +1 @@
-  "version": "1"
+  "version": "2"
"""
ACTIVE = ReviewCategory("documents", "Documents", ("Check references.",))
INACTIVE = ReviewCategory("inactive", "Do not include me", ("Skipped",))


def stage(name, remaining):
    return Stage(
        name,
        "p" * (WINDOW - remaining) + "{review_categories} {review_context} {diff}",
        ("summary", "comments"),
        categories=(ACTIVE, INACTIVE),
    )


class LegacyJointAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.bodies = []
        self.provider = OllamaProvider(opener=_record_posts(self.bodies))
        self.request = ReviewRequest(
            diff=DIFF,
            active_category_ids=(ACTIVE.id,),
            lens_contexts=(lens(size=400, count=1, omitted=0),),
        )
        self.first = stage("first", 2500)
        self.second = stage("second", 2000)

    def service(self, *stages, mixed=False):
        return ReviewService(
            self.provider,
            stages=stages,
            stage_providers={"second": Provider()} if mixed else {},
            budget=ResourceBudget.create(max_prompt_bytes=WINDOW),
        )

    def test_filtered_stage_measures_the_actual_post(self):
        service = self.service(self.first)
        selected, size = service.admit_legacy_batch(self.request, window=WINDOW)
        self.assertTrue(selected.lens_contexts[0].documents)
        self.assertEqual(service.run(selected).outcome.status, "reviewed")
        (body,) = self.bodies
        self.assertEqual(size, len(body))
        self.assertLessEqual(size, WINDOW)
        prompt = json.loads(body)["prompt"]
        self.assertIn(ACTIVE.title, prompt)
        self.assertNotIn(INACTIVE.title, prompt)

    def test_legacy_stages_report_the_largest_final_post_after_omission(self):
        # With no lockfile note, removing the document shrinks the first POST.
        # The earlier measurement must not survive as a stale maximum.
        request = replace(
            self.request, diff=DIFF.replace("package-lock.json", "app.json")
        )
        service = self.service(self.first, self.second)
        selected, size = service.admit_legacy_batch(request, window=WINDOW)
        self.assertFalse(selected.lens_contexts[0].documents)
        self.assertTrue(request.lens_contexts[0].documents)
        self.assertEqual(self.bodies, [])
        self.assertEqual(service.run(selected).outcome.status, "reviewed")
        self.assertEqual(len(self.bodies), 2)
        self.assertEqual(size, max(map(len, self.bodies)))

    def test_pinned_document_overflow_stops_before_dispatch(self):
        pinned = replace(
            self.request,
            lens_contexts=(lens(size=400, count=1, omitted=0, pinned=True),),
        )
        service = self.service(self.first, self.second)
        with self.assertRaises(PromptContextOverflow) as caught:
            service.admit_legacy_batch(pinned, window=WINDOW)
        self.assertEqual(caught.exception.mandatory_doc_paths, ("docs/000.md",))
        self.assertEqual(self.bodies, [])

    def test_final_selection_must_fit_every_stage_in_either_order(self):
        # The second stage drops the shared optional document. This gives
        # the first stage room for a larger, JSON-escaped dependency note.
        for mixed in (False, True):
            for stages in ((self.first, self.second), (self.second, self.first)):
                with self.subTest(mixed=mixed, first=stages[0].name):
                    service = self.service(*stages, mixed=mixed)
                    try:
                        _, size = service.admit_legacy_batch(
                            self.request, window=WINDOW
                        )
                    except PromptContextOverflow:
                        continue  # Mandatory context cannot fit. The caller must split.
                    self.assertGreater(size, WINDOW)
        self.assertFalse(self.bodies)

    def test_dispatch_holds_oversized_recomputed_body_before_sending(self):
        selected, size = self.service(self.second).admit_legacy_batch(
            self.request, window=WINDOW
        )
        self.assertLessEqual(size, WINDOW)
        self.assertFalse(selected.lens_contexts[0].documents)
        service = self.service(self.first)
        prompt = service._format_prompt(
            self.first, selected, active_categories=(ACTIVE,), max_prompt_bytes=WINDOW
        )
        self.assertIn('"visible_members"', prompt)
        self.assertLessEqual(len(prompt.encode()), WINDOW)
        request = service._provider_request(
            prompt, request=selected, max_prompt_bytes=WINDOW
        )
        self.assertGreater(len(self.provider.encode_request(request).body), WINDOW)
        outcome = service.run(selected).outcome
        self.assertEqual(outcome.diagnostic, "prompt_budget")
        self.assertEqual(outcome.provider_calls, 0)
        self.assertFalse(self.bodies)
