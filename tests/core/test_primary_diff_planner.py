"""Unit tests for the pure core primary diff planner and no-inference prompt sizing."""

from __future__ import annotations

import hashlib
import unittest
from typing import Any
from unittest import mock

from review_sensei.budgets import MIN_PROMPT_BYTES, ReviewWorkBudgets
from review_sensei.context import PromptContextOverflow, admit_prompt_context
from review_sensei.diff import analyze_materialized_file_diff
from review_sensei.errors import ReviewInputError
from review_sensei.models import (
    ReviewDocument,
    ReviewLensContext,
    ReviewRequest,
)
from review_sensei.primary_diff_planner import (
    DEFAULT_PRIMARY_BATCH_MAX_BYTES,
    PrimaryDiffUnit,
    build_group_keys,
    compute_hunk_id,
    detect_module_package_splits,
    pack_units_into_batches,
    plan_primary_diff,
)
from review_sensei.service import (
    DEFAULT_STAGES,
    ReviewService,
    measure_review_prompt_bytes,
)
from review_sensei.stages import ReviewCategory, Stage


class CorePrimaryDiffPlannerTests(unittest.TestCase):
    def test_local_plan_without_github_metadata_is_deterministic_and_grouped(
        self,
    ) -> None:
        text_diffs = [
            (
                "diff --git a/src/billing/ledger.py b/src/billing/ledger.py\n"
                "--- a/src/billing/ledger.py\n"
                "+++ b/src/billing/ledger.py\n"
                "@@ -1 +1,2 @@\n def total():\n+    return 1\n"
            ),
            (
                "diff --git a/tests/test_ledger.py b/tests/test_ledger.py\n"
                "--- a/tests/test_ledger.py\n"
                "+++ b/tests/test_ledger.py\n"
                "@@ -1 +1,2 @@\n def test_total():\n+    assert total() == 1\n"
            ),
            (
                "diff --git a/src/café_модуль.py b/src/café_модуль.py\n"
                "--- a/src/café_модуль.py\n"
                "+++ b/src/café_модуль.py\n"
                "@@ -1 +1,2 @@\n def greet():\n+    return 'привет café 🚀'\n"
            ),
            (
                "diff --git a/src/old_name.py b/src/new_name.py\n"
                "similarity index 80%\n"
                "rename from src/old_name.py\n"
                "rename to src/new_name.py\n"
                "--- a/src/old_name.py\n"
                "+++ b/src/new_name.py\n"
                "@@ -1 +1 @@\n-OLD = 1\n+NEW = 2\n"
            ),
            (
                "diff --git a/src/legacy_pure.py b/src/pure_renamed.py\n"
                "similarity index 100%\n"
                "rename from src/legacy_pure.py\n"
                "rename to src/pure_renamed.py\n"
            ),
        ]
        measure = lambda d: len(d.encode("utf-8")) + 40  # noqa: E731
        plan1 = plan_primary_diff(
            text_diffs,
            snapshot=None,
            batch_max_bytes=1024,
            batch_max_files=3,
            batch_max_hunks=10,
            prompt_ceiling_bytes=4096,
            measure_prompt_fn=measure,
        )
        plan2 = plan_primary_diff(
            text_diffs,
            snapshot=None,
            batch_max_bytes=1024,
            batch_max_files=3,
            batch_max_hunks=10,
            prompt_ceiling_bytes=4096,
            measure_prompt_fn=measure,
        )
        self.assertEqual(plan1, plan2)
        self.assertFalse(plan1.unsupported_by_path)
        self.assertEqual(
            [id_ for b in plan1.batches for id_ in b.primary_hunk_ids],
            list(plan1.all_expected_hunk_ids),
        )
        # Cross-directory source + test pair are ordered adjacently and packed together.
        ordered_files = [u.file_path for u in plan1.units]
        ledger_idx = ordered_files.index("src/billing/ledger.py")
        self.assertEqual(ordered_files[ledger_idx + 1], "tests/test_ledger.py")
        ledger_batch = next(
            b for b in plan1.batches if "src/billing/ledger.py" in b.paths
        )
        self.assertIn("tests/test_ledger.py", ledger_batch.paths)
        # Modified rename and pure rename expose their old paths via alias_paths.
        all_aliases = {alias for b in plan1.batches for alias in b.alias_paths}
        self.assertEqual(all_aliases, {"src/old_name.py", "src/legacy_pure.py"})

    def test_unicode_compute_hunk_id_matches_utf8_canonical_digest(self) -> None:
        diff_text = (
            "diff --git a/src/café.py b/src/café.py\n"
            "--- a/src/café.py\n"
            "+++ b/src/café.py\n"
            "@@ -1 +1 @@\n-x = 'α'\n+x = 'β 🚀'\n"
        )
        rec = analyze_materialized_file_diff(diff_text).file_records[0]
        hunk_id = compute_hunk_id("src/café.py", rec.hunks[0])
        self.assertTrue(hunk_id.startswith("src/café.py#h1:1,1+1,1:"))
        self.assertEqual(len(hunk_id.rsplit(":", 1)[1]), 16)

    def test_hunkless_oversized_and_subdivision_gap_semantics(self) -> None:
        long_path = (
            "src/" + "/".join(f"nested_{i:02d}" for i in range(30)) + "/empty.py"
        )
        big_clean_lines = "\n".join(f"+row_{i:02d} = {'x' * 60}" for i in range(1, 25))
        text_diffs = [
            (
                f"diff --git a/{long_path} b/{long_path}\n"
                "new file mode 100644\n"
                "index 0000000..e69de29\n"
            ),
            (
                "diff --git a/src/mixed.py b/src/mixed.py\n"
                "--- a/src/mixed.py\n"
                "+++ b/src/mixed.py\n"
                "@@ -1 +1 @@\n-old\n+new\n"
                "@@ -50,2 +50,2 @@\n"
                f"-{'a' * 1400}\n-short old\n+short new\n+{'b' * 1400}\n"
                "@@ -100 +100 @@\n-before\n+after\n"
            ),
            (
                "diff --git a/src/big_clean.py b/src/big_clean.py\n"
                "--- a/src/big_clean.py\n"
                "+++ b/src/big_clean.py\n"
                "@@ -1,2 +1,26 @@\n def big():\n"
                f"{big_clean_lines}\n"
                "     return 0\n"
            ),
            (
                "diff --git a/src/zeta.py b/src/zeta.py\n"
                "--- a/src/zeta.py\n"
                "+++ b/src/zeta.py\n"
                "@@ -1 +1 @@\n-z = 1\n+z = 2\n"
            ),
        ]
        plan = plan_primary_diff(
            text_diffs,
            snapshot=None,
            batch_max_bytes=500,
            batch_max_files=4,
            batch_max_hunks=50,
            prompt_ceiling_bytes=4000,
            measure_prompt_fn=lambda d: len(d.encode("utf-8")) + 40,
        )
        # Hunkless oversized file recorded with empty parent/gap lists.
        self.assertIn(long_path, plan.unsupported_by_path)
        self.assertEqual(plan.unsupported_by_path[long_path].parent_hunk_ids, ())
        self.assertEqual(plan.unsupported_by_path[long_path].unsupported_hunks, ())

        # src/mixed.py middle parent had unsplittable lines -> omitted from sub_hunks_by_parent.
        mixed_gap = plan.unsupported_by_path["src/mixed.py"]
        self.assertEqual(len(mixed_gap.parent_hunk_ids), 3)
        self.assertNotIn(mixed_gap.parent_hunk_ids[1], plan.sub_hunks_by_parent)
        self.assertEqual(
            [u.reason for u in mixed_gap.unsupported_hunks],
            ["single-line-oversized", "single-line-oversized"],
        )

        # src/big_clean.py parent partitioned completely -> present in sub_hunks_by_parent.
        big_parents = [
            p for p in plan.sub_hunks_by_parent if p.startswith("src/big_clean.py#")
        ]
        self.assertEqual(len(big_parents), 1)
        self.assertGreater(len(plan.sub_hunks_by_parent[big_parents[0]]), 1)

        # switching_from_fragment_group keeps src/zeta.py out of src/big_clean.py's fragment tail batch.
        for batch in plan.batches:
            if "src/big_clean.py" in batch.paths:
                self.assertEqual(batch.paths, ("src/big_clean.py",))

    def test_pack_units_raises_partition_diagnostic_on_invariant_mismatch(self) -> None:
        from dataclasses import replace

        from review_sensei import primary_diff_planner as pdp

        unit = PrimaryDiffUnit(
            file_path="src/a.py",
            hunk_id="src/a.py#h1:1,1+1,1:0000000000000000",
            parent_hunk_id="src/a.py#h1:1,1+1,1:0000000000000000",
            sub_hunk_index=0,
            sub_hunk_count=1,
            header="diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n",
            hunk_body="@@ -1 +1 @@\n-a\n+b\n",
            patch_text="diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n@@ -1 +1 @@\n-a\n+b\n",
            is_fragment=False,
            group_key=("src", "a", 0, "src/a.py", 1, 0),
        )
        real_cls = pdp.PlannedDiffBatch
        with (
            mock.patch.object(
                pdp,
                "PlannedDiffBatch",
                side_effect=lambda **kw: replace(real_cls(**kw), primary_hunk_ids=()),
            ),
            self.assertRaises(ReviewInputError) as exc_ctx,
        ):
            pack_units_into_batches(
                [unit],
                prompt_ceiling_bytes=4096,
                measure_prompt_fn=lambda d: len(d.encode("utf-8")),
            )
        self.assertEqual(exc_ctx.exception.diagnostic, "v6_batch_partition_invalid")

    def test_no_inference_prompt_measurement_matches_format_prompt_and_overflow(
        self,
    ) -> None:
        class _NeverCalledProvider:
            name = "never-called"
            model = "never-called"

            def complete(self, request: object) -> object:
                raise AssertionError(
                    "model provider must never be called during sizing"
                )

        cat_a = ReviewCategory(
            id="correctness",
            title="Correctness",
            focus=("Verify invariants.",),
        )
        cat_b = ReviewCategory(
            id="security",
            title="Security",
            focus=("Verify auth.",),
        )
        stage1 = Stage(
            "stage-1",
            "Inspect {diff}\n{instructions}\n{review_categories}\n{review_context}",
            ("summary", "comments"),
            categories=(cat_a,),
        )
        stage2 = Stage(
            "stage-2",
            "Sec {diff}\n{instructions}\n{review_categories}\n{review_context}\nEXTRA_TAG",
            ("summary", "comments"),
            categories=(cat_b,),
        )
        stages = (stage1, stage2)
        service = ReviewService(_NeverCalledProvider(), stages=stages)

        diff = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1 +1 @@\n-x = 1\n+x = 2\n"
        )
        doc_content = "Repository architecture notes.\n" * 40
        doc = ReviewDocument(
            path="docs/notes.md",
            content=doc_content,
            sha256=hashlib.sha256(doc_content.encode("utf-8")).hexdigest(),
        )
        req = ReviewRequest(
            diff=diff,
            instructions="Check edge cases.",
            active_category_ids=("security",),
            lens_contexts=(
                ReviewLensContext(category_id="security", documents=(doc,)),
            ),
        )

        # Standalone core measurement (no ReviewService or provider needed) matches service method.
        standalone_bytes = measure_review_prompt_bytes(
            req, stages=stages, max_prompt_bytes=32_000
        )
        service_bytes = service.measure_prompt_bytes(req, max_prompt_bytes=32_000)
        self.assertEqual(standalone_bytes, service_bytes)

        # Verify exact byte parity with ReviewService._format_prompt on the active stage.
        expected_rendered = service._format_prompt(
            stage2,
            req,
            active_categories=(cat_b,),
            max_prompt_bytes=32_000,
        )
        self.assertEqual(service_bytes, len(expected_rendered.encode("utf-8")))

        # Active category filtering skips stage1 when only "correctness" is active with custom ceiling.
        req_only_a = ReviewRequest(
            diff=diff,
            instructions="Check edge cases.",
            active_category_ids=("correctness",),
        )
        only_a_bytes = measure_review_prompt_bytes(
            req_only_a, stages=stages, max_prompt_bytes=32_000
        )
        self.assertLess(only_a_bytes, service_bytes)

        # PromptContextOverflow returns rendered_prompt_bytes (> ceiling) cleanly without calling model.
        tiny_ceiling = 200
        raised_overflow: list[PromptContextOverflow] = []

        def _tracking_admit(*args: Any, **kwargs: Any) -> Any:
            try:
                return admit_prompt_context(*args, **kwargs)
            except PromptContextOverflow as exc:
                raised_overflow.append(exc)
                raise

        with mock.patch(
            "review_sensei.service.admit_prompt_context",
            side_effect=_tracking_admit,
        ) as mock_admit:
            overflow_bytes = measure_review_prompt_bytes(
                req, stages=stages, max_prompt_bytes=tiny_ceiling
            )
        self.assertGreater(mock_admit.call_count, 0)
        self.assertTrue(raised_overflow)
        self.assertEqual(
            overflow_bytes,
            max(exc.rendered_prompt_bytes for exc in raised_overflow),
        )
        self.assertGreater(overflow_bytes, tiny_ceiling)

        # Default stages baseline check works standalone without any provider instance.
        default_req = ReviewRequest(diff=diff)
        self.assertGreater(
            measure_review_prompt_bytes(
                default_req, stages=DEFAULT_STAGES, max_prompt_bytes=32_000
            ),
            0,
        )

    def test_default_raw_diff_boundary_in_utf8_bytes(self) -> None:
        self.assertEqual(DEFAULT_PRIMARY_BATCH_MAX_BYTES, 262_144)
        self.assertEqual(ReviewWorkBudgets().batch_diff_bytes, 262_144)
        prefix = (
            "diff --git a/wide.py b/wide.py\n--- a/wide.py\n+++ b/wide.py\n"
            "@@ -1 +1 @@\n-old\n+" + "é" * (64 * 1024) + "\n"
            "@@ -3 +3 @@\n-old\n+"
        )
        for size, hunks in ((262_143, [2]), (262_144, [2]), (262_145, [1, 1])):
            with self.subTest(size=size):
                diff = prefix + "x" * (size - len(prefix.encode()) - 1) + "\n"
                self.assertEqual(len(diff.encode()), size)
                # Keep the prompt gate above all three cases to isolate the diff cap.
                plan = plan_primary_diff(
                    [diff],
                    prompt_ceiling_bytes=512 * 1024,
                    measure_prompt_fn=lambda text: len(text.encode()),
                )
                self.assertEqual(
                    [len(batch.primary_hunk_ids) for batch in plan.batches], hunks
                )

    def test_default_diff_cap_follows_the_prompt_floor(self) -> None:
        self.assertEqual(DEFAULT_PRIMARY_BATCH_MAX_BYTES, MIN_PROMPT_BYTES)
        hunks = []
        line = 1
        for number in range(1, 21):
            replacement = f"unit_{number:02} " + "x" * 3500
            hunks.append(f"@@ -{line} +{line} @@\n-old\n+{replacement}\n")
            line += 2
        diff = (
            "diff --git a/wide.py b/wide.py\n--- a/wide.py\n+++ b/wide.py\n"
            + "".join(hunks)
        )
        encoded = len(diff.encode())
        self.assertGreater(encoded, 64 * 1024)
        self.assertLess(encoded, MIN_PROMPT_BYTES)
        plan = plan_primary_diff(
            [diff],
            prompt_ceiling_bytes=MIN_PROMPT_BYTES,
            measure_prompt_fn=lambda text: len(text.encode()),
        )
        self.assertEqual([len(batch.primary_hunk_ids) for batch in plan.batches], [20])
        tighter = plan_primary_diff(
            [diff],
            batch_max_bytes=64 * 1024,
            prompt_ceiling_bytes=MIN_PROMPT_BYTES,
            measure_prompt_fn=lambda text: len(text.encode()),
        )
        self.assertGreater(len(tighter.batches), 1)
        self.assertTrue(
            all(len(b.diff_text.encode()) <= 64 * 1024 for b in tighter.batches)
        )

        oversized = []
        line = 1
        for _number in range(80):
            oversized.append(f"@@ -{line} +{line} @@\n-old\n+{'y' * 4000}\n")
            line += 2
        wide = (
            "diff --git a/wider.py b/wider.py\n--- a/wider.py\n+++ b/wider.py\n"
            + "".join(oversized)
        )
        self.assertGreater(len(wide.encode()), MIN_PROMPT_BYTES)
        split = plan_primary_diff(
            [wide],
            prompt_ceiling_bytes=MIN_PROMPT_BYTES,
            measure_prompt_fn=lambda text: len(text.encode()),
        )
        self.assertGreater(len(split.batches), 1)
        self.assertEqual(
            sum(len(batch.primary_hunk_ids) for batch in split.batches), 80
        )

    def test_detect_module_package_splits_and_clustering(self) -> None:
        # No split when __init__.py is absent.
        self.assertEqual(
            detect_module_package_splits(["src/foo.py", "src/foo/bar.py"]),
            {},
        )
        # Split detected when <dir>/<name>.py and <dir>/<name>/__init__.py coexist.
        splits = detect_module_package_splits(
            [
                "pkg/router.py",
                "pkg/router/__init__.py",
                "pkg/router/handlers.py",
                "pkg/other.py",
            ]
        )
        self.assertEqual(
            splits,
            {
                "pkg/router.py": ("pkg", "router"),
                "pkg/router/__init__.py": ("pkg", "router"),
                "pkg/router/handlers.py": ("pkg", "router"),
            },
        )
        keys = build_group_keys(
            [
                "pkg/router.py",
                "pkg/router/__init__.py",
                "pkg/router/handlers.py",
                "pkg/other.py",
            ]
        )
        self.assertEqual(keys["pkg/router.py"], keys["pkg/router/__init__.py"])
        self.assertEqual(keys["pkg/router.py"], keys["pkg/router/handlers.py"])
        self.assertNotEqual(keys["pkg/router.py"], keys["pkg/other.py"])

        # Generalized TS/JS and Rust splits pair monoliths with index.*/mod.rs directories.
        ts_splits = detect_module_package_splits(
            ["src/api.ts", "src/api/index.ts", "src/api/routes.tsx", "src/api/util.py"]
        )
        self.assertEqual(
            ts_splits,
            {
                "src/api.ts": ("src", "api"),
                "src/api/index.ts": ("src", "api"),
                "src/api/routes.tsx": ("src", "api"),
            },
        )
        rs_splits = detect_module_package_splits(
            [
                "crates/core/store.rs",
                "crates/core/store/mod.rs",
                "crates/core/store/pg.rs",
            ]
        )
        self.assertEqual(
            rs_splits,
            {
                "crates/core/store.rs": ("crates/core", "store"),
                "crates/core/store/mod.rs": ("crates/core", "store"),
                "crates/core/store/pg.rs": ("crates/core", "store"),
            },
        )


if __name__ == "__main__":
    unittest.main()
