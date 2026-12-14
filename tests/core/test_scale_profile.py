"""Tests for PR scale tier classification and policy resolution."""

from __future__ import annotations

import unittest

from review_sensei.errors import ReviewInputError
from review_sensei.scale_profile import (
    LARGE_MAX_STRUCTURAL_MANIFEST_ENTRIES,
    STANDARD_MAX_BATCHES,
    STANDARD_MAX_CANDIDATES,
    STANDARD_MAX_FILES,
    PRScaleTier,
    ScalePolicy,
    resolve_scale_policy,
)


class ScaleProfileTests(unittest.TestCase):
    def test_standard_tier_boundaries_disable_all_large_pr_features(self) -> None:
        for kwargs in (
            {"batch_count": 0, "total_files": 0, "candidate_count": 0},
            {
                "batch_count": STANDARD_MAX_BATCHES,
                "total_files": STANDARD_MAX_FILES,
                "candidate_count": STANDARD_MAX_CANDIDATES,
            },
        ):
            with self.subTest(kwargs=kwargs):
                policy = resolve_scale_policy(**kwargs)
                self.assertEqual(
                    policy,
                    ScalePolicy(
                        tier=PRScaleTier.STANDARD,
                        enable_cross_batch_structural_manifest=False,
                        enable_resumable_deferred_decision_pause=False,
                        enable_scoped_request_cache=False,
                        max_structural_manifest_entries=0,
                    ),
                )
                self.assertEqual(policy.tier.value, "standard")

    def test_large_tier_triggers_above_any_standard_threshold(self) -> None:
        for kwargs in (
            {"batch_count": STANDARD_MAX_BATCHES + 1, "total_files": 10},
            {
                "batch_count": STANDARD_MAX_BATCHES,
                "total_files": STANDARD_MAX_FILES + 1,
            },
            {
                "batch_count": STANDARD_MAX_BATCHES,
                "total_files": 10,
                "candidate_count": STANDARD_MAX_CANDIDATES + 1,
            },
        ):
            with self.subTest(kwargs=kwargs):
                policy = resolve_scale_policy(**kwargs)
                self.assertEqual(
                    policy,
                    ScalePolicy(
                        tier=PRScaleTier.LARGE,
                        enable_cross_batch_structural_manifest=True,
                        enable_resumable_deferred_decision_pause=True,
                        enable_scoped_request_cache=True,
                        max_structural_manifest_entries=LARGE_MAX_STRUCTURAL_MANIFEST_ENTRIES,
                    ),
                )
                self.assertEqual(policy.tier.value, "large")

    def test_invalid_negative_or_non_int_counts_fail_closed(self) -> None:
        for bad in (
            {"batch_count": -1, "total_files": 1},
            {"batch_count": 1, "total_files": -1},
            {"batch_count": 1, "total_files": 1, "candidate_count": -1},
            {"batch_count": True, "total_files": 1},
        ):
            with self.subTest(bad=bad), self.assertRaises(ReviewInputError):
                resolve_scale_policy(**bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
