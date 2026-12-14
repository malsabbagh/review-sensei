"""Explicit PR scale classification and policy flags."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from .errors import ReviewInputError

STANDARD_MAX_BATCHES = 1
STANDARD_MAX_FILES = 50
STANDARD_MAX_CANDIDATES = 16
LARGE_MAX_STRUCTURAL_MANIFEST_ENTRIES = 40


class PRScaleTier(StrEnum):
    """Explicit PR scale tier separating standard single-batch from large PRs."""

    STANDARD = "standard"
    LARGE = "large"


@dataclass(frozen=True)
class ScalePolicy:
    """Explicit scale-governed feature policy resolved for a PR."""

    tier: PRScaleTier
    enable_cross_batch_structural_manifest: bool
    enable_resumable_deferred_decision_pause: bool
    enable_scoped_request_cache: bool
    max_structural_manifest_entries: int


def resolve_scale_policy(
    *,
    batch_count: int,
    total_files: int,
    candidate_count: int = 0,
) -> ScalePolicy:
    """Resolve explicit PR scale policy from batch, file, and candidate counts."""
    if type(batch_count) is not int or batch_count < 0:
        raise ReviewInputError("batch_count must be a non-negative integer")
    if type(total_files) is not int or total_files < 0:
        raise ReviewInputError("total_files must be a non-negative integer")
    if type(candidate_count) is not int or candidate_count < 0:
        raise ReviewInputError("candidate_count must be a non-negative integer")

    if (
        batch_count <= STANDARD_MAX_BATCHES
        and total_files <= STANDARD_MAX_FILES
        and candidate_count <= STANDARD_MAX_CANDIDATES
    ):
        return ScalePolicy(
            tier=PRScaleTier.STANDARD,
            enable_cross_batch_structural_manifest=False,
            enable_resumable_deferred_decision_pause=False,
            enable_scoped_request_cache=False,
            max_structural_manifest_entries=0,
        )

    return ScalePolicy(
        tier=PRScaleTier.LARGE,
        enable_cross_batch_structural_manifest=True,
        enable_resumable_deferred_decision_pause=True,
        enable_scoped_request_cache=True,
        max_structural_manifest_entries=LARGE_MAX_STRUCTURAL_MANIFEST_ENTRIES,
    )
