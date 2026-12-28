"""Lazy fresh-PR ReviewSensei analysis subpackage module."""

from __future__ import annotations

import logging
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.errors import ReviewInputError
from review_sensei.evidence import (
    HunkFragment,
    TargetedDiffEvidence,
)
from review_sensei.generated_mirrors import (
    VerifiedMirrorAttestation,
)
from review_sensei.models import (
    LearningEntry,
    ReviewLensContext,
)
from review_sensei.primary_diff_planner import (
    DEFAULT_PRIMARY_BATCH_MAX_BYTES,
    DEFAULT_PRIMARY_BATCH_MAX_FILES,
    DEFAULT_PRIMARY_BATCH_MAX_HUNKS,
    PlannedDiffBatch,
    PrimaryDiffUnit,
)
from review_sensei.providers.base import ReviewProvider
from review_sensei.request_packing import PACKING_POLICY
from review_sensei.review_decision_contract import ReviewDecisionProvider
from review_sensei.service import (
    ReviewService,
)

from ..v6_batch_progress import (
    BatchProgress,
)
from ..v6_decision_evidence import (
    AuthenticatedFileDiffEvidence,
)
from ..v6_finding_history import (
    PriorFinding,
)
from ..v6_hosted_routing import ROUTE_INPUTS

V6ReadOnlyAnalysisStage = Literal[
    "event_verification",
    "maintainer_state",
    "coordinator_status",
    "head_verification",
    "mention_analysis",
    "context_preparation",
    "pr_metadata",
    "merge_base",
    "diff_inventory",
    "provider_setup",
    "review_context",
    "prior_findings",
    "batch_planning",
    "analysis_reservation",
    "batch_analysis",
    "summary",
]

_REAL_REVIEW_SERVICE = ReviewService
_LOGGER = logging.getLogger("review_sensei_github.v6_fresh_analysis")

_BACKEND_ADAPTERS: Mapping[str, str] = {
    "local-ollama": "ollama",
    "cloud-ollama": "ollama",
    "openrouter": "openrouter",
    "openai-compatible": "openai-compatible",
}
_ALLOWED_ENV_KEYS = (
    *ROUTE_INPUTS,
    "OLLAMA_API_KEY",
    "OPENROUTER_API_KEY",
    "OPENAI_API_KEY",
)
_COMPARE_MAX_FILES_THRESHOLD = 300
DEFAULT_BATCH_MAX_BYTES = DEFAULT_PRIMARY_BATCH_MAX_BYTES
DEFAULT_BATCH_MAX_FILES = DEFAULT_PRIMARY_BATCH_MAX_FILES
DEFAULT_BATCH_MAX_HUNKS = DEFAULT_PRIMARY_BATCH_MAX_HUNKS
_MAX_BATCH_INVENTORY_BYTES_SMALL = 4096
_MAX_BATCH_INVENTORY_BYTES_LARGE = 8192
_MIN_BATCH_INVENTORY_BYTES = 512
_MAX_INVENTORY_PATH_CHARS = 256
_PROBE_DIFF_TEXT = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-x\n+y\n"
_SPECIAL_GIT_MODES = frozenset({"120000", "160000"})
_HEX_CHARS = frozenset("0123456789abcdef")
_MAX_LCA_COMMIT_FETCHES = 256

_LCA_PARENT1 = 1
_LCA_PARENT2 = 2
_LCA_STALE = 4
_LCA_RESULT = 8


class V6FreshAnalysisError(ReviewInputError):
    """Fail-closed error raised during v6 fresh PR ancestry, diff, or batch planning."""

    def __init__(
        self,
        diagnostic: str,
        message: str = "",
        *,
        provider_calls: int | None = None,
    ) -> None:
        super().__init__(message or diagnostic, diagnostic=diagnostic)
        if provider_calls is not None and (
            type(provider_calls) is not int or provider_calls < 0
        ):
            raise ValueError("provider_calls must be None or a non-negative integer")
        self.provider_calls: int | None = provider_calls


class V6PartialBatchError(V6FreshAnalysisError):
    """A returned analysis result still has unfinished work."""

    progress: BatchProgress | None = None


def _is_40_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 40
        and all(ch in _HEX_CHARS for ch in value)
    )


class _ReadOnlyAppTransport:
    """Fail-closed placeholder ensuring fresh-PR reads never touch App credentials."""

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, Mapping[str, str], Any]:
        raise ReviewInputError(
            f"refusing App broker call {method} {path} during read-only PR diff fetch",
            diagnostic="v6_no_active_write_lease",
        )


@dataclass(frozen=True)
class _TreeEntry:
    path: str
    sha: str
    mode: str
    entry_type: str


V6DiffUnit = PrimaryDiffUnit


@dataclass(frozen=True)
class _FileCoverageGap:
    parent_hunk_ids: list[str]
    unsupported_hunks: list[dict[str, Any]]


@dataclass(frozen=True)
class V6PlannedBatch:
    """One deterministic, prompt-budgeted batch covering exact primary hunk IDs."""

    batch_id: str
    diff_text: str
    diff_sha256: str
    prompt_bytes: int
    paths: tuple[str, ...]
    primary_hunk_ids: tuple[str, ...]
    parent_hunk_ids: tuple[str, ...]
    alias_paths: tuple[str, ...] = ()
    hunk_checkpoints: bool = False
    input_window_bytes: int | None = None
    sized_request_bytes: int | None = None

    @classmethod
    def from_planned_batch(
        cls, batch: PlannedDiffBatch, *, hunk_checkpoints: bool = False
    ) -> V6PlannedBatch:
        """Adapt a core ``PlannedDiffBatch`` into a GitHub-ledger ``V6PlannedBatch``."""

        return cls(
            batch_id=batch.batch_id,
            diff_text=batch.diff_text,
            diff_sha256=batch.diff_sha256,
            prompt_bytes=batch.prompt_bytes,
            paths=batch.paths,
            primary_hunk_ids=batch.primary_hunk_ids,
            parent_hunk_ids=batch.parent_hunk_ids,
            alias_paths=batch.alias_paths,
            hunk_checkpoints=hunk_checkpoints,
        )

    def to_plan_dict(self) -> dict[str, Any]:
        """Compact JSON-compatible representation stored inside ``BatchPlanRecord``."""

        return {
            **({"checkpoint_format": "hunks-v1"} if self.hunk_checkpoints else {}),
            "batch_id": self.batch_id,
            "primary_hunk_ids": list(self.primary_hunk_ids),
            "parent_hunk_ids": list(self.parent_hunk_ids),
            "paths": list(self.paths),
            **({"alias_paths": list(self.alias_paths)} if self.alias_paths else {}),
            "diff_sha256": self.diff_sha256,
            "prompt_bytes": self.prompt_bytes,
            **(
                {
                    "request_packing": {
                        "policy": PACKING_POLICY,
                        "input_window_bytes": self.input_window_bytes,
                        "sized_request_bytes": self.sized_request_bytes,
                    }
                }
                if self.input_window_bytes is not None
                else {}
            ),
        }


class MeasureRetainedPriors(Protocol):
    """Pure local measurement of planned batches against historical priors."""

    def __call__(
        self,
        selected: tuple[PriorFinding, ...],
        partition: tuple[V6PlannedBatch, ...],
        *,
        prior_head_sha: str | None = None,
    ) -> tuple[V6PlannedBatch, ...]: ...


@dataclass(frozen=True)
class V6FreshAnalysisContext:
    """Complete immutable PR diff context and restartable batch execution plan."""

    owner: str
    repo: str
    pull_request: int
    pr_title: str | None
    base_sha: str
    merge_base_sha: str
    head_sha: str
    inventory_sha256: str
    inventory: tuple[dict[str, Any], ...]
    non_text_changes: tuple[dict[str, Any], ...]
    policy_digest: str
    configuration_digest: str
    max_provider_calls: int
    planned_batches: tuple[V6PlannedBatch, ...]
    all_expected_hunk_ids: tuple[str, ...]
    sub_hunks_by_parent: Mapping[str, tuple[str, ...]]
    combined_diff_sha256: str
    provider_name: str
    model_name: str | None
    service: Any
    repository_id: int | None = None
    instructions: str | None = None
    has_unsupported: bool = False
    review_deadline_seconds: int | None = None
    learnings: tuple[LearningEntry, ...] = ()
    propose_learnings: bool = False
    active_category_ids: tuple[str, ...] | None = None
    lens_contexts: tuple[ReviewLensContext, ...] = ()
    source_context: Any | None = None
    untrusted_head_sha: str | None = None
    verified_mirrors: tuple[VerifiedMirrorAttestation, ...] = ()
    review_quality: str = "current"
    review_mode: str = "merge-focused"
    changed_lines: Mapping[str, frozenset[int]] | None = None
    deleted_lines: Mapping[str, frozenset[int]] | None = None
    prior_head_sha: str | None = None
    prior_findings: tuple[PriorFinding, ...] = ()
    resolved_prior_findings: tuple[PriorFinding, ...] = ()
    incremental_changed_paths: tuple[str, ...] = ()
    incremental_changed_lines: Mapping[str, frozenset[int]] | None = None
    incremental_deleted_lines: Mapping[str, frozenset[int]] | None = None
    incremental_removed_paths: tuple[str, ...] = ()
    incremental_diff_text: str = ""
    incremental_diff_covered_paths: tuple[str, ...] | None = None
    incremental_renames: Mapping[str, str] | None = None
    batch_inventory_max_bytes: int | None = None
    request_window_bytes: int | None = None
    # Runtime-only originals for Decision. Inventory and recovery keep their published IDs.
    decision_file_hunk_ids: Mapping[str, tuple[str, ...]] | None = None
    # Runtime-only evidence derived from immutable Git inputs, keyed by the exact batch diff.
    discovery_hunk_records: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    discovery_hunk_fragments: Mapping[str, tuple[tuple[str, HunkFragment], ...]] = (
        field(default_factory=dict, repr=False)
    )
    # Runtime-only immutable inventory index for cross-batch authenticated Decision assembly.
    decision_file_evidence: Mapping[str, AuthenticatedFileDiffEvidence] = field(
        default_factory=dict
    )

    # Enforce-only acquisition; never attach to the real legacy/shadow service.
    evidence_session: Any = field(default=None, compare=False, repr=False)
    exception_eligible: bool = False
    targeted_diff_evidence: TargetedDiffEvidence | None = field(
        default=None, repr=False
    )

    # Pure local measurement of this exact partition; never executes a provider.
    measure_retained_priors: MeasureRetainedPriors | None = field(
        default=None, compare=False, repr=False
    )

    # Legacy dispatch has a byte ceiling without a unified recovery ledger.
    legacy_prompt_ceiling_bytes: int | None = None

    # Optional headroom for a packed, authenticated hosted review only.
    provider_call_reserve: int = 0
    # Runtime handles are never serialized. The configuration digest holds the
    # corresponding non-secret role identities across checkpoints.
    prior_verification: tuple[ReviewProvider, str] | None = field(
        default=None, compare=False, repr=False
    )
    equivalence: tuple[DecisionConfiguration, ReviewDecisionProvider] | None = field(
        default=None, compare=False, repr=False
    )

    @property
    def primary_input_window_bytes(self) -> int | None:
        """The hosted primary planner and Decision calls share the admitted window."""
        return self.request_window_bytes

    @property
    def budgeted_discovery(self) -> bool:
        return (
            isinstance(self.service, _REAL_REVIEW_SERVICE)
            and self.service.work_budgets.mode == "unified"
            and not self.service.decision_configuration.enabled
        )


def _facade() -> Any:
    assert __package__ is not None
    return sys.modules[__package__]
