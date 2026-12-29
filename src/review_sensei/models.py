from __future__ import annotations

import hashlib
import math
import re
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Mapping, Sequence, cast
from urllib.parse import urlsplit

from .coverage import CoverageManifest
from .errors import ReviewInputError, ReviewResultSizeError
from .evidence import EvidenceSnapshot, HunkFragment, TargetedDiffEvidence
from .generated_mirrors import VerifiedMirrorAttestation
from .review_verdict import ReviewVerdict, comment_admission, comment_selection_digest
from .stage_limits import valid_tokens
from .validation import (
    DEFAULT_REVIEW_LIMITS,
    DEFAULT_TOTAL_WORK_BUDGET,
    ReviewLimits,
    TotalWorkBudget,
    utf8_size,
    validate_bounded_text,
    validate_repository_path,
)

if TYPE_CHECKING:
    from .publication_selection import PublicationSelectionHandoff

_LEARNING_ID = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_GIT_SHA = re.compile(r"^[a-f0-9]{40}$")
FINDING_LIFECYCLE_STATES = frozenset(
    {"new", "still-present", "fixed", "outdated", "uncertain"}
)
COVERAGE_MODES = frozenset({"full", "incremental", "fallback-full"})
MAX_REVIEW_CONTEXT_FILES = 64
MAX_REVIEW_DOCUMENT_BYTES = 128 * 1024
MAX_REVIEW_CONTEXT_TOTAL_BYTES = 512 * 1024
MAX_CONVERSATION_MESSAGES = 20
MAX_CONVERSATION_FINDINGS = 20
MAX_CONVERSATION_CONTEXT_BYTES = 64 * 1024
MAX_CONVERSATION_REPLY_BYTES = 16 * 1024
MAX_CONVERSATION_PR_BODY_BYTES = 8 * 1024
MAX_CONVERSATION_DIFF_BYTES = 16 * 1024
TRANSACTION_PHASES = frozenset(
    {
        "analysis",
        "analysis_failed",
        "publication_pending",
        "publication_failed",
        "publication_succeeded",
        "publication_suppressed",
    }
)
_TRANSACTION_PHASE_TRANSITIONS = {
    "analysis": frozenset({"analysis", "analysis_failed", "publication_pending"}),
    "analysis_failed": frozenset({"analysis_failed"}),
    "publication_pending": frozenset(
        {
            "publication_pending",
            "publication_failed",
            "publication_succeeded",
            "publication_suppressed",
        }
    ),
    "publication_failed": frozenset(
        {
            "publication_failed",
            "publication_pending",
            "publication_succeeded",
            "publication_suppressed",
        }
    ),
    "publication_succeeded": frozenset({"publication_succeeded"}),
    "publication_suppressed": frozenset({"publication_suppressed"}),
}
_TRANSACTION_REPOSITORY = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$"
)
_TRANSACTION_CONFIGURATION_KEYS = frozenset(
    {
        "provider",
        "model",
        "stages",
        "category_policy",
        "orchestration",
        "publication_mode",
    }
)
_TRANSACTION_PROVIDER_KEYS = frozenset(
    {
        "name",
        "profile",
        "base_url",
        "timeout_seconds",
        "max_output_tokens",
        "allow_custom_endpoint",
        "openrouter_policy",
    }
)
_TRANSACTION_STAGE_KEYS = frozenset(
    {"name", "outputs", "categories", "provider_profile"}
)
_TRANSACTION_ORCHESTRATION_KEYS = frozenset({"enabled"})
_TRANSACTION_OPENROUTER_POLICY_KEYS = frozenset(
    {
        "schema_version",
        "order",
        "allow_fallbacks",
        "require_parameters",
        "data_collection",
        "zdr",
        "upstream_provider",
    }
)
_TRANSACTION_PUBLICATION_MODES = frozenset(
    {"legacy", "advisory", "merge-focused", "strict"}
)
_TRANSACTION_POLICY_KEYS = frozenset(
    {
        "schema_version",
        "mode",
        "enforcement",
        "max_failed_attempts",
        "automatic_github_review_events",
        "inline_advisory_threads",
    }
)
_TRANSACTION_POLICY_MODES = frozenset({"legacy", "advisory", "merge-focused", "strict"})
_TRANSACTION_POLICY_ENFORCEMENTS = frozenset({"display-only", "publication"})
_TRANSACTION_EVIDENCE_KEYS = frozenset({"evidence_policy", "snapshot_sha256"})
_TRANSACTION_EVIDENCE_POLICIES = frozenset({"legacy", "confirmed"})

# This is intentionally frozen separately from ``to_dict``.  A future runtime
# field must not silently become part of the durable result identity; adding a
# schema-governed result field requires an explicit update to this projection
# and the compatibility policy.
_CONTENT_DIGEST_FIELDS = (
    "summary",
    "comments",
    "provider",
    "model",
    "learning_proposals",
    "review_status",
    "source_context",
    "evidence_policy",
    "coverage_mode",
    "finding_lifecycles",
    "coverage",
    "persistence_status",
    "provider_completion",
)
_CONTENT_DIGEST_REQUIRED_FIELDS = (
    "summary",
    "comments",
    "provider",
    "model",
    "learning_proposals",
    "review_status",
    "evidence_policy",
)


def _configuration_text(value: object, *, label: str, allow_none: bool = False) -> None:
    if allow_none and value is None:
        return
    if not isinstance(value, str) or not value.strip():
        raise ReviewInputError(f"review transaction configuration {label} is invalid")


def _validate_configuration_context(value: Mapping[str, object]) -> None:
    """Validate the closed, secret-free shape used by transaction digests."""

    if set(value) != _TRANSACTION_CONFIGURATION_KEYS:
        raise ReviewInputError(
            "review transaction configuration must contain the documented effective fields"
        )
    provider = value.get("provider")
    if not isinstance(provider, Mapping) or set(provider) != _TRANSACTION_PROVIDER_KEYS:
        raise ReviewInputError("review transaction provider identity is invalid")
    _configuration_text(provider.get("name"), label="provider.name")
    _configuration_text(
        provider.get("profile"), label="provider.profile", allow_none=True
    )
    base_url = provider.get("base_url")
    _configuration_text(base_url, label="provider.base_url", allow_none=True)
    if base_url is not None:
        assert isinstance(base_url, str)
        try:
            parsed_url = urlsplit(base_url)
            has_userinfo = (
                parsed_url.username is not None or parsed_url.password is not None
            )
        except ValueError as exc:
            raise ReviewInputError(
                "review transaction provider.base_url is invalid"
            ) from exc
        if has_userinfo:
            raise ReviewInputError(
                "review transaction provider.base_url must not contain credentials"
            )
    timeout = provider.get("timeout_seconds")
    if timeout is not None and (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ReviewInputError("review transaction provider.timeout_seconds is invalid")
    max_output_tokens = provider.get("max_output_tokens")
    if max_output_tokens is not None and (
        isinstance(max_output_tokens, bool)
        or not isinstance(max_output_tokens, int)
        or max_output_tokens < 1
    ):
        raise ReviewInputError(
            "review transaction provider.max_output_tokens is invalid"
        )
    if not isinstance(provider.get("allow_custom_endpoint"), bool):
        raise ReviewInputError(
            "review transaction provider.allow_custom_endpoint is invalid"
        )
    routing_policy = provider.get("openrouter_policy")
    if routing_policy is not None:
        if not isinstance(routing_policy, Mapping) or set(routing_policy) != (
            _TRANSACTION_OPENROUTER_POLICY_KEYS
        ):
            raise ReviewInputError(
                "review transaction provider.openrouter_policy is invalid"
            )
        if routing_policy.get("schema_version") != 1:
            raise ReviewInputError(
                "review transaction provider.openrouter_policy schema is invalid"
            )
        order = routing_policy.get("order")
        if (
            not isinstance(order, list)
            or not order
            or any(not isinstance(item, str) or not item.strip() for item in order)
        ):
            raise ReviewInputError(
                "review transaction provider.openrouter_policy order is invalid"
            )
        for key in ("allow_fallbacks", "require_parameters", "zdr"):
            if not isinstance(routing_policy.get(key), bool):
                raise ReviewInputError(
                    f"review transaction provider.openrouter_policy {key} is invalid"
                )
        _configuration_text(
            routing_policy.get("data_collection"),
            label="provider.openrouter_policy.data_collection",
        )
        _configuration_text(
            routing_policy.get("upstream_provider"),
            label="provider.openrouter_policy.upstream_provider",
        )
    _configuration_text(value.get("model"), label="model", allow_none=True)
    stages = value.get("stages")
    if not isinstance(stages, list):
        raise ReviewInputError("review transaction stages are invalid")
    for stage in stages:
        if not isinstance(stage, Mapping) or set(stage) not in (
            _TRANSACTION_STAGE_KEYS,
            _TRANSACTION_STAGE_KEYS | {"id", "prompt_sha256"},
        ):
            raise ReviewInputError("review transaction stage identity is invalid")
        _configuration_text(stage.get("name"), label="stage.name")
        if "id" in stage:
            _configuration_text(stage.get("id"), label="stage.id")
        if "prompt_sha256" in stage and (
            not isinstance(stage.get("prompt_sha256"), str)
            or not _SHA256.fullmatch(stage["prompt_sha256"])
        ):
            raise ReviewInputError("review transaction stage prompt_sha256 is invalid")
        outputs = stage.get("outputs")
        categories = stage.get("categories")
        if not isinstance(outputs, list) or any(
            not isinstance(item, str) or not item.strip() for item in outputs
        ):
            raise ReviewInputError("review transaction stage.outputs is invalid")
        if not isinstance(categories, list) or any(
            not isinstance(item, str) or not item.strip() for item in categories
        ):
            raise ReviewInputError("review transaction stage.categories is invalid")
        _configuration_text(
            stage.get("provider_profile"),
            label="stage.provider_profile",
            allow_none=True,
        )
    category_policy = value.get("category_policy")
    if not isinstance(category_policy, list) or any(
        not isinstance(item, str) or not item.strip() for item in category_policy
    ):
        raise ReviewInputError("review transaction category_policy is invalid")
    orchestration = value.get("orchestration")
    if not isinstance(orchestration, Mapping) or set(orchestration) not in (
        _TRANSACTION_ORCHESTRATION_KEYS,
        _TRANSACTION_ORCHESTRATION_KEYS | {"work_policy_digest"},
    ):
        raise ReviewInputError("review transaction orchestration is invalid")
    if not isinstance(orchestration.get("enabled"), bool):
        raise ReviewInputError("review transaction orchestration.enabled is invalid")
    if "work_policy_digest" in orchestration and (
        not isinstance(orchestration["work_policy_digest"], str)
        or not _SHA256.fullmatch(orchestration["work_policy_digest"])
    ):
        raise ReviewInputError("review transaction work policy digest is invalid")
    publication_mode = value.get("publication_mode")
    if publication_mode not in _TRANSACTION_PUBLICATION_MODES:
        raise ReviewInputError("review transaction publication_mode is invalid")


def transaction_stage_identity(
    stages: Sequence[Any],
) -> tuple[list[dict[str, object]], list[str]]:
    """Stage and category identity used by the transaction configuration digest."""

    stage_identity: list[dict[str, object]] = []
    for stage in stages:
        entry: dict[str, object] = {
            "name": stage.name,
            "outputs": list(stage.outputs),
            "categories": [category.id for category in stage.categories],
            "provider_profile": stage.provider_profile,
        }
        stage_id = getattr(stage, "id", None)
        if stage_id is not None:
            entry["id"] = stage_id
            entry["prompt_sha256"] = hashlib.sha256(
                stage.prompt_template.encode("utf-8")
            ).hexdigest()
        stage_identity.append(entry)
    category_policy = sorted(
        {category.id for stage in stages for category in stage.categories}
    )
    return stage_identity, category_policy


def build_transaction_configuration_context(
    *,
    provider: Mapping[str, object],
    model: str | None,
    stages: Sequence[Mapping[str, object]],
    category_policy: Sequence[str],
    publication_mode: str,
    orchestration_enabled: bool,
    work_policy_digest: str | None = None,
) -> dict[str, object]:
    """Closed configuration identity shared by analysis and publication."""

    context: dict[str, object] = {
        "provider": dict(provider),
        "model": model,
        "stages": [dict(stage) for stage in stages],
        "category_policy": sorted(category_policy),
        "orchestration": {"enabled": orchestration_enabled},
        "publication_mode": publication_mode,
    }
    if work_policy_digest is not None:
        context["orchestration"] = {
            "enabled": orchestration_enabled,
            "work_policy_digest": work_policy_digest,
        }
    _validate_configuration_context(context)
    return context


def _validate_policy_context(value: Mapping[str, object]) -> None:
    """Validate the closed convergence-policy identity used for a digest."""

    if set(value) not in (
        _TRANSACTION_POLICY_KEYS,
        _TRANSACTION_POLICY_KEYS | {"quality"},
    ):
        raise ReviewInputError(
            "review transaction policy must contain the documented identity fields"
        )
    if "quality" in value:
        from .configuration import REVIEW_QUALITIES

        if value["quality"] not in REVIEW_QUALITIES:
            raise ReviewInputError("review transaction policy quality is invalid")
    if value.get("schema_version") != "1.0":
        raise ReviewInputError("review transaction policy schema_version is invalid")
    if value.get("mode") not in _TRANSACTION_POLICY_MODES:
        raise ReviewInputError("review transaction policy mode is invalid")
    if value.get("enforcement") not in _TRANSACTION_POLICY_ENFORCEMENTS:
        raise ReviewInputError("review transaction policy enforcement is invalid")
    for label, minimum, maximum in (("max_failed_attempts", 1, 32),):
        number = value.get(label)
        if (
            isinstance(number, bool)
            or not isinstance(number, int)
            or number < minimum
            or number > maximum
        ):
            raise ReviewInputError(f"review transaction policy {label} is invalid")
    for label in ("automatic_github_review_events", "inline_advisory_threads"):
        if not isinstance(value.get(label), bool):
            raise ReviewInputError(f"review transaction policy {label} is invalid")


def _validate_evidence_context(value: Mapping[str, object]) -> None:
    """Validate the closed evidence identity used for publication admission."""

    if set(value) != _TRANSACTION_EVIDENCE_KEYS:
        raise ReviewInputError(
            "review transaction evidence must contain evidence_policy and snapshot_sha256"
        )
    evidence_policy = value.get("evidence_policy")
    snapshot_sha256 = value.get("snapshot_sha256")
    if evidence_policy not in _TRANSACTION_EVIDENCE_POLICIES:
        raise ReviewInputError("review transaction evidence_policy is invalid")
    if snapshot_sha256 is not None and (
        not isinstance(snapshot_sha256, str) or not _SHA256.fullmatch(snapshot_sha256)
    ):
        raise ReviewInputError(
            "review transaction snapshot_sha256 must be a SHA-256 digest or null"
        )
    if evidence_policy == "legacy" and snapshot_sha256 is not None:
        raise ReviewInputError(
            "legacy review transaction evidence must not include a snapshot digest"
        )
    if evidence_policy == "confirmed" and snapshot_sha256 is None:
        raise ReviewInputError(
            "confirmed review transaction evidence requires a snapshot digest"
        )


def _validate_learning_scope(scope: tuple[str, ...]) -> None:
    if not scope:
        raise ReviewInputError("learning scope must contain at least one pattern")
    for pattern in scope:
        validate_repository_path(
            pattern,
            pattern=True,
            label="learning scope pattern",
        )


def _optional_learning_text(label: str, value: object) -> None:
    if value is not None and (not isinstance(value, str) or not value.strip()):
        raise ReviewInputError(f"learning {label} must be a non-empty string")
    if value is not None:
        utf8_size(value, label=f"learning {label}")


@dataclass(frozen=True)
class ReviewDocument:
    """A validated repository document supplied as review context."""

    path: str
    content: str
    sha256: str

    def __post_init__(self) -> None:
        validate_repository_path(self.path, label="review document path")
        if not isinstance(self.content, str) or not self.content.strip():
            raise ReviewInputError("review document content must be a non-empty string")
        validate_bounded_text(
            self.content,
            MAX_REVIEW_DOCUMENT_BYTES,
            label="review document content",
            allow_empty=False,
        )
        if not isinstance(self.sha256, str) or not _SHA256.fullmatch(self.sha256):
            raise ReviewInputError(
                "review document sha256 must be a lowercase SHA-256 digest"
            )
        if self.sha256 != hashlib.sha256(self.content.encode("utf-8")).hexdigest():
            raise ReviewInputError("review document sha256 must match its content")

    def to_prompt_dict(self) -> dict[str, str]:
        return {"path": self.path, "sha256": self.sha256, "content": self.content}


@dataclass(frozen=True)
class ReviewLensContext:
    """Validated learnings and documents selected for one review lens."""

    category_id: str
    learnings: tuple[LearningEntry, ...] = ()
    documents: tuple[ReviewDocument, ...] = ()
    document_selection: object | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.category_id, str) or not _LEARNING_ID.fullmatch(
            self.category_id
        ):
            raise ReviewInputError(
                "lens context category_id must be a lowercase safe identifier"
            )
        if not isinstance(self.learnings, tuple) or any(
            not isinstance(learning, LearningEntry) for learning in self.learnings
        ):
            raise ReviewInputError(
                "lens context learnings must be LearningEntry values"
            )
        if any(learning.status != "active" for learning in self.learnings):
            raise ReviewInputError("lens context learnings must be active")
        if not isinstance(self.documents, tuple) or any(
            not isinstance(document, ReviewDocument) for document in self.documents
        ):
            raise ReviewInputError(
                "lens context documents must be ReviewDocument values"
            )
        if self.document_selection is not None:
            from .document_context import DocumentSelectionReport

            if not isinstance(self.document_selection, DocumentSelectionReport):
                raise ReviewInputError("lens document selection report is invalid")
            self.document_selection.validate_documents(self.documents)

    def to_prompt_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "category_id": self.category_id,
            "learnings": [learning.to_prompt_dict() for learning in self.learnings],
            "documents": [document.to_prompt_dict() for document in self.documents],
        }
        if self.document_selection is not None:
            from .document_context import DocumentSelectionReport

            result["document_selection"] = cast(
                DocumentSelectionReport, self.document_selection
            ).to_prompt_dict()
        return result


@dataclass(frozen=True)
class ReviewRequest:
    """Provider-neutral input to a code review."""

    diff: str
    repository: str | None = None
    pull_request_number: int | None = None
    title: str | None = None
    instructions: str | None = None
    model: str | None = None
    metadata: Mapping[str, str] = field(default_factory=dict)
    learnings: tuple[LearningEntry, ...] = ()
    propose_learnings: bool = True
    active_category_ids: tuple[str, ...] | None = None
    lens_contexts: tuple[ReviewLensContext, ...] = ()
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS
    source_context: object | None = None
    untrusted_head_sha: str | None = None
    base_sha: str | None = None
    head_sha: str | None = None
    orchestrate_large_changes: bool = False
    work_budget: TotalWorkBudget = field(
        default_factory=lambda: DEFAULT_TOTAL_WORK_BUDGET
    )
    work_policy_digest: str | None = None
    verified_mirrors: tuple[VerifiedMirrorAttestation, ...] = ()

    # Trusted host restriction: None means that the request owns its full diff.
    # A batched host instead lists paths with all original hunks in this request.
    decision_whole_diff_paths: tuple[str, ...] | None = None
    # Exact file sections a trusted host derived from subdivided diff evidence.
    discovery_hunk_record_digests: tuple[str, ...] = ()
    discovery_hunk_fragments: tuple[tuple[str, HunkFragment], ...] = field(
        default=(), repr=False
    )
    # Private host input. Only requested records may enter an evidence follow-up.
    targeted_diff_evidence: TargetedDiffEvidence | None = field(
        default=None, repr=False
    )

    def __post_init__(self) -> None:
        if self.targeted_diff_evidence is not None and (
            not isinstance(self.targeted_diff_evidence, TargetedDiffEvidence)
            or self.targeted_diff_evidence.snapshot
            != EvidenceSnapshot(
                self.repository, self.pull_request_number, self.base_sha, self.head_sha
            )
        ):
            raise ReviewInputError(
                "targeted diff evidence does not match the review snapshot"
            )
        if not isinstance(self.discovery_hunk_record_digests, tuple) or any(
            not isinstance(digest, str) or not _SHA256.fullmatch(digest)
            for digest in self.discovery_hunk_record_digests
        ):
            raise ReviewInputError("discovery hunk record digests are invalid")
        if (
            not isinstance(self.discovery_hunk_fragments, tuple)
            or any(
                not isinstance(item, tuple)
                or len(item) != 2
                or not isinstance(item[0], str)
                or not _SHA256.fullmatch(item[0])
                or not isinstance(item[1], HunkFragment)
                for item in self.discovery_hunk_fragments
            )
            or len(dict(self.discovery_hunk_fragments))
            != len(self.discovery_hunk_fragments)
        ):
            raise ReviewInputError("discovery hunk fragment bindings are invalid")
        if not isinstance(self.diff, str) or not self.diff.strip():
            raise ReviewInputError("diff must be a non-empty string")
        # Encode once here so lone surrogates and other invalid Unicode fail
        # before prompt construction, while diff size/count limits remain the
        # responsibility of the bounded diff preflight.
        utf8_size(self.diff, label="diff")
        if not isinstance(self.limits, ReviewLimits):
            raise ReviewInputError("review limits must be a ReviewLimits value")
        if not isinstance(self.orchestrate_large_changes, bool):
            raise ReviewInputError("orchestrate_large_changes must be a boolean")
        if not isinstance(self.work_budget, TotalWorkBudget):
            raise ReviewInputError("work_budget must be a TotalWorkBudget value")
        if self.work_policy_digest is not None and (
            not isinstance(self.work_policy_digest, str)
            or not _SHA256.fullmatch(self.work_policy_digest)
        ):
            raise ReviewInputError("review work policy digest is invalid")
        if not isinstance(self.verified_mirrors, tuple) or any(
            not isinstance(item, VerifiedMirrorAttestation)
            for item in self.verified_mirrors
        ):
            raise ReviewInputError(
                "verified_mirrors must be a tuple of VerifiedMirrorAttestation values"
            )
        mirror_rule_names = [item.rule_name for item in self.verified_mirrors]
        if len(mirror_rule_names) != len(set(mirror_rule_names)):
            raise ReviewInputError("verified_mirrors rule names must be unique")
        for attestation in self.verified_mirrors:
            if self.base_sha and attestation.base_sha != self.base_sha:
                raise ReviewInputError(
                    "verified_mirrors base_sha does not match request base_sha"
                )
            if self.head_sha and attestation.head_sha != self.head_sha:
                raise ReviewInputError(
                    "verified_mirrors head_sha does not match request head_sha"
                )
        for label, value, maximum in (
            ("repository", self.repository, self.limits.max_repository_bytes),
            ("title", self.title, self.limits.max_title_bytes),
            ("instructions", self.instructions, self.limits.max_instructions_bytes),
            ("model", self.model, self.limits.max_model_bytes),
        ):
            if value is not None:
                validate_bounded_text(value, maximum, label=f"review {label}")
        if not isinstance(self.metadata, Mapping):
            raise ReviewInputError("review metadata must be a mapping")
        try:
            metadata_items = tuple(self.metadata.items())
        except (AttributeError, TypeError) as exc:
            raise ReviewInputError("review metadata must be a mapping") from exc
        if len(metadata_items) > self.limits.max_metadata_items:
            raise ReviewInputError("review metadata contains too many items")
        for key, value in metadata_items:
            validate_bounded_text(
                key,
                self.limits.max_metadata_key_bytes,
                label="review metadata key",
                allow_empty=False,
            )
            validate_bounded_text(
                value,
                self.limits.max_metadata_value_bytes,
                label="review metadata value",
            )
        if self.pull_request_number is not None and (
            isinstance(self.pull_request_number, bool)
            or not isinstance(self.pull_request_number, int)
            or self.pull_request_number < 1
        ):
            raise ReviewInputError("pull_request_number must be a positive integer")
        if not isinstance(self.propose_learnings, bool):
            raise ReviewInputError("propose_learnings must be a boolean")
        if not isinstance(self.learnings, tuple) or any(
            not isinstance(learning, LearningEntry) for learning in self.learnings
        ):
            raise ReviewInputError("learnings must be a tuple of LearningEntry values")
        if any(learning.status != "active" for learning in self.learnings):
            raise ReviewInputError("review learnings must be active")
        if self.active_category_ids is not None:
            if not isinstance(self.active_category_ids, tuple) or any(
                not isinstance(category_id, str)
                or not _LEARNING_ID.fullmatch(category_id)
                for category_id in self.active_category_ids
            ):
                raise ReviewInputError(
                    "active_category_ids must be a tuple of lowercase safe identifiers"
                )
            if len(self.active_category_ids) != len(set(self.active_category_ids)):
                raise ReviewInputError("active_category_ids must be unique")
            if len(self.active_category_ids) > self.limits.max_active_categories:
                raise ReviewInputError("review contains too many active categories")
        if not isinstance(self.lens_contexts, tuple) or any(
            not isinstance(context, ReviewLensContext) for context in self.lens_contexts
        ):
            raise ReviewInputError(
                "lens_contexts must be a tuple of ReviewLensContext values"
            )
        nested_learning_count = sum(
            len(context.learnings) for context in self.lens_contexts
        )
        if (
            len(self.learnings) + nested_learning_count
            > self.limits.max_learning_entries
        ):
            raise ReviewInputError("review contains too many learning entries")
        if len(self.lens_contexts) > self.limits.max_lens_contexts:
            raise ReviewInputError("review contains too many lens contexts")
        context_ids = [context.category_id for context in self.lens_contexts]
        if len(context_ids) != len(set(context_ids)):
            raise ReviewInputError("lens_contexts must have unique category ids")
        if self.active_category_ids is not None and not set(context_ids).issubset(
            self.active_category_ids
        ):
            raise ReviewInputError(
                "lens_contexts must belong to active review categories"
            )
        documents_by_path: dict[str, ReviewDocument] = {}
        for context in self.lens_contexts:
            for document in context.documents:
                existing = documents_by_path.setdefault(document.path, document)
                if existing != document:
                    raise ReviewInputError(
                        "review document paths must resolve to consistent content"
                    )
        if len(documents_by_path) > MAX_REVIEW_CONTEXT_FILES:
            raise ReviewInputError("review context contains too many documents")
        if (
            sum(
                len(document.content.encode("utf-8"))
                for document in documents_by_path.values()
            )
            > MAX_REVIEW_CONTEXT_TOTAL_BYTES
        ):
            raise ReviewInputError("review context exceeds the total size limit")
        if self.source_context is not None:
            from .context import SourceContextSelection

            if not isinstance(self.source_context, SourceContextSelection):
                raise ReviewInputError(
                    "review source_context must be a SourceContextSelection"
                )
        if self.untrusted_head_sha is not None:
            if not isinstance(self.untrusted_head_sha, str) or not _GIT_SHA.fullmatch(
                self.untrusted_head_sha
            ):
                raise ReviewInputError("untrusted_head_sha must be a commit SHA")
        if self.base_sha is not None and (
            not isinstance(self.base_sha, str) or not _GIT_SHA.fullmatch(self.base_sha)
        ):
            raise ReviewInputError("review base_sha must be a Git commit sha")
        if self.head_sha is not None and (
            not isinstance(self.head_sha, str) or not _GIT_SHA.fullmatch(self.head_sha)
        ):
            raise ReviewInputError("review head_sha must be a Git commit sha")


@dataclass(frozen=True)
class LearningEntry:
    """An approved repository fact used as context for future reviews."""

    id: str
    title: str
    rule: str
    scope: tuple[str, ...] = ("*",)
    rationale: str | None = None
    category: str | None = None
    source: str | None = None
    status: str = "active"
    owner: str | None = None
    provenance: str | None = None
    reviewed_at: str | None = None
    expires_at: str | None = None
    supersedes: tuple[str, ...] = ()
    superseded_by: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _LEARNING_ID.fullmatch(self.id):
            raise ReviewInputError(
                "learning id must be a lowercase repository-safe identifier"
            )
        for label, value in (("title", self.title), ("rule", self.rule)):
            if not isinstance(value, str) or not value.strip():
                raise ReviewInputError(f"learning {label} must be a non-empty string")
            utf8_size(value, label=f"learning {label}")
        if not isinstance(self.scope, tuple):
            raise ReviewInputError("learning scope must be a tuple of patterns")
        _validate_learning_scope(self.scope)
        optional_values: tuple[tuple[str, str | None], ...] = (
            ("rationale", self.rationale),
            ("category", self.category),
            ("source", self.source),
            ("owner", self.owner),
            ("provenance", self.provenance),
            ("reviewed_at", self.reviewed_at),
            ("expires_at", self.expires_at),
            ("superseded_by", self.superseded_by),
        )
        for optional_label, optional_content in optional_values:
            _optional_learning_text(optional_label, optional_content)
        if self.status not in {"active", "retired", "superseded"}:
            raise ReviewInputError(
                "learning status must be active, retired, or superseded"
            )
        if self.status == "superseded" and not self.superseded_by:
            raise ReviewInputError("learning superseded status requires superseded_by")
        if self.superseded_by is not None and not _LEARNING_ID.fullmatch(
            self.superseded_by
        ):
            raise ReviewInputError(
                "learning superseded_by must be a lowercase repository-safe identifier"
            )
        if self.superseded_by == self.id:
            raise ReviewInputError("learning superseded_by cannot reference itself")
        if not isinstance(self.supersedes, tuple) or any(
            not isinstance(identifier, str) or not _LEARNING_ID.fullmatch(identifier)
            for identifier in self.supersedes
        ):
            raise ReviewInputError("learning supersedes must contain safe identifiers")
        if len(self.supersedes) != len(set(self.supersedes)):
            raise ReviewInputError("learning supersedes must be unique")
        for label, timestamp in (
            ("reviewed_at", self.reviewed_at),
            ("expires_at", self.expires_at),
        ):
            if timestamp is not None:
                try:
                    datetime.fromisoformat(cast(str, timestamp).replace("Z", "+00:00"))
                except ValueError as exc:
                    raise ReviewInputError(
                        f"learning {label} must be ISO-8601"
                    ) from exc

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "LearningEntry":
        if not isinstance(value, Mapping):
            raise ReviewInputError("learning entry must be a JSON object")
        allowed = {
            "id",
            "title",
            "rule",
            "scope",
            "rationale",
            "category",
            "source",
            "status",
            "owner",
            "provenance",
            "reviewed_at",
            "expires_at",
            "supersedes",
            "superseded_by",
        }
        if any(key not in allowed for key in value):
            raise ReviewInputError("learning entry contains an unsupported field")
        raw_scope = value.get("scope", ["*"])
        if not isinstance(raw_scope, list) or not all(
            isinstance(pattern, str) for pattern in raw_scope
        ):
            raise ReviewInputError("learning scope must be a JSON array of strings")
        raw_supersedes = value.get("supersedes", [])
        if not isinstance(raw_supersedes, list) or not all(
            isinstance(identifier, str) for identifier in raw_supersedes
        ):
            raise ReviewInputError(
                "learning supersedes must be a JSON array of strings"
            )
        return cls(
            id=cast(str, value["id"]),
            title=cast(str, value["title"]),
            rule=cast(str, value["rule"]),
            scope=tuple(raw_scope),
            rationale=cast(str | None, value.get("rationale")),
            category=cast(str | None, value.get("category")),
            source=cast(str | None, value.get("source")),
            status=cast(str, value.get("status", "active")),
            owner=cast(str | None, value.get("owner")),
            provenance=cast(str | None, value.get("provenance")),
            reviewed_at=cast(str | None, value.get("reviewed_at")),
            expires_at=cast(str | None, value.get("expires_at")),
            supersedes=tuple(raw_supersedes),
            superseded_by=cast(str | None, value.get("superseded_by")),
        )

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "id": self.id,
            "title": self.title,
            "rule": self.rule,
            "scope": list(self.scope),
            "status": self.status,
        }
        for label, content in (
            ("rationale", self.rationale),
            ("category", self.category),
            ("source", self.source),
            ("owner", self.owner),
            ("provenance", self.provenance),
            ("reviewed_at", self.reviewed_at),
            ("expires_at", self.expires_at),
            ("superseded_by", self.superseded_by),
        ):
            if content is not None:
                value[label] = content
        if self.supersedes:
            value["supersedes"] = list(self.supersedes)
        return value

    def to_prompt_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "id": self.id,
            "title": self.title,
            "rule": self.rule,
            "scope": list(self.scope),
        }
        if self.rationale is not None:
            value["rationale"] = self.rationale
        if self.category is not None:
            value["category"] = self.category
        return value


@dataclass(frozen=True)
class LearningProposal:
    """Unapproved durable-review-context proposed by a provider."""

    title: str
    rule: str
    scope: tuple[str, ...] = ("*",)
    rationale: str | None = None
    category: str | None = None

    def __post_init__(self) -> None:
        for label, value in (("title", self.title), ("rule", self.rule)):
            if not isinstance(value, str) or not value.strip():
                raise ReviewInputError(
                    f"learning proposal {label} must be a non-empty string"
                )
            utf8_size(value, label=f"learning proposal {label}")
        if not isinstance(self.scope, tuple):
            raise ReviewInputError(
                "learning proposal scope must be a tuple of patterns"
            )
        _validate_learning_scope(self.scope)
        optional_values: tuple[tuple[str, str | None], ...] = (
            ("rationale", self.rationale),
            ("category", self.category),
        )
        for optional_label, optional_content in optional_values:
            _optional_learning_text(optional_label, optional_content)

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "LearningProposal":
        if not isinstance(value, Mapping):
            raise ReviewInputError("learning proposal must be a JSON object")
        raw_scope = value.get("scope", ["*"])
        if not isinstance(raw_scope, list) or not all(
            isinstance(pattern, str) for pattern in raw_scope
        ):
            raise ReviewInputError(
                "learning proposal scope must be a JSON array of strings"
            )
        return cls(
            title=cast(str, value["title"]),
            rule=cast(str, value["rule"]),
            scope=tuple(raw_scope),
            rationale=cast(str | None, value.get("rationale")),
            category=cast(str | None, value.get("category")),
        )

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "title": self.title,
            "rule": self.rule,
            "scope": list(self.scope),
        }
        for label, content in (
            ("rationale", self.rationale),
            ("category", self.category),
        ):
            if content is not None:
                value[label] = content
        return value

    def to_entry(self, *, id: str, source: str | None = None) -> LearningEntry:
        """Materialize a proposal after a publisher assigns identity and evidence."""

        return LearningEntry(
            id=id,
            title=self.title,
            rule=self.rule,
            scope=self.scope,
            rationale=self.rationale,
            category=self.category,
            source=source,
        )


COMMENT_SIDES = frozenset({"LEFT", "RIGHT", "FILE"})


@dataclass(frozen=True)
class ReviewComment:
    """A proposed review finding bound to a left, right, or file location.

    ``effective_blocking`` and ``needs_human`` are C2 runtime-only admission
    fields. They are omitted from ``to_dict`` / ``ReviewResult.from_dict`` and
    from the closed v1 ``review-comment`` / ``review-result`` schemas.
    Legacy JSON reconstruction drops them; ``blocks_approval`` then falls
    back to the model proposal or legacy severity rule. An optional host-derived
    review verdict separately binds and restores selected admission facts.
    """

    path: str
    line: int | None
    body: str
    blocking: bool | None = None
    severity: str | None = None
    category: str | None = None
    fix_effort: str | None = None
    symbol: str | None = None
    defect_kind: str | None = None
    evidence_id: str | None = None
    side: str = "RIGHT"
    effective_blocking: bool | None = None
    needs_human: bool = False

    @property
    def blocks_approval(self) -> bool:
        """Return the effective merge-impact classification for this finding.

        Trusted C2 admission sets ``effective_blocking`` and is authoritative.
        Until then an explicit model ``blocking`` value wins, and the legacy
        fallback only treats canonical severe labels as blocking.
        """

        if self.effective_blocking is not None:
            return self.effective_blocking
        if self.blocking is not None:
            return self.blocking
        return self.severity is not None and self.severity.lower() in {
            "critical",
            "high",
        }

    def __post_init__(self) -> None:
        validate_repository_path(self.path, label="comment path", allow_glob_chars=True)
        if self.side not in COMMENT_SIDES:
            raise ReviewInputError("comment side must be LEFT, RIGHT, or FILE")
        if self.side == "FILE":
            if self.line is not None:
                raise ReviewInputError("file-level comments must omit line")
        else:
            if (
                isinstance(self.line, bool)
                or not isinstance(self.line, int)
                or self.line < 1
            ):
                raise ReviewInputError("comment line must be a positive integer")
            if self.line > DEFAULT_REVIEW_LIMITS.max_line_number:
                raise ReviewInputError("comment line exceeds the configured limit")
        if not isinstance(self.body, str) or not self.body.strip():
            raise ReviewInputError("comment body must be a non-empty string")
        validate_bounded_text(
            self.body,
            DEFAULT_REVIEW_LIMITS.max_comment_body_bytes,
            label="comment body",
            allow_empty=False,
        )
        for label, value in (
            ("severity", self.severity),
            ("category", self.category),
            ("fix_effort", self.fix_effort),
            ("symbol", self.symbol),
            ("defect_kind", self.defect_kind),
            ("evidence_id", self.evidence_id),
        ):
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ReviewInputError(f"comment {label} must be a non-empty string")
            if value is not None:
                validate_bounded_text(
                    value,
                    DEFAULT_REVIEW_LIMITS.max_model_bytes,
                    label=f"comment {label}",
                    allow_empty=False,
                )
                if not value.isprintable():
                    raise ReviewInputError(
                        f"comment {label} contains a forbidden control character"
                    )
        if self.blocking is not None and not isinstance(self.blocking, bool):
            raise ReviewInputError("comment blocking must be a boolean")
        if self.effective_blocking is not None and not isinstance(
            self.effective_blocking, bool
        ):
            raise ReviewInputError("comment effective_blocking must be a boolean")
        if not isinstance(self.needs_human, bool):
            raise ReviewInputError("comment needs_human must be a boolean")

    def to_dict(self) -> dict[str, object]:
        """Serialize the publisher-facing v1 comment.

        Runtime admission state is intentionally omitted so the closed v1
        schema stays valid and trusted evaluator output is not persisted.
        """

        value: dict[str, object] = {
            "path": self.path,
            "body": self.body,
        }
        if self.side == "FILE":
            value["side"] = "FILE"
        else:
            value["line"] = self.line
            if self.side != "RIGHT":
                value["side"] = self.side
        if self.severity is not None:
            value["severity"] = self.severity
        if self.fix_effort is not None:
            value["fix_effort"] = self.fix_effort
        if self.category is not None:
            value["category"] = self.category
        if self.blocking is not None:
            value["blocking"] = self.blocking
        if self.symbol is not None:
            value["symbol"] = self.symbol
        if self.defect_kind is not None:
            value["defect_kind"] = self.defect_kind
        if self.evidence_id is not None:
            value["evidence_id"] = self.evidence_id
        return value


@dataclass(frozen=True)
class FindingLifecycleRecord:
    """Publisher-facing finding identity and lifecycle state."""

    fingerprint: str
    state: str

    def __post_init__(self) -> None:
        if not isinstance(self.fingerprint, str) or not _SHA256.fullmatch(
            self.fingerprint
        ):
            raise ReviewInputError(
                "finding lifecycle fingerprint must be a SHA-256 digest"
            )
        if self.state not in FINDING_LIFECYCLE_STATES:
            raise ReviewInputError("finding lifecycle state is invalid")

    def to_dict(self) -> dict[str, str]:
        return {"fingerprint": self.fingerprint, "state": self.state}


@dataclass(frozen=True)
class ReviewTransaction:
    """Identity-bound admission and publication state for one logical review.

    The transaction carries no review source, prompt, or finding data.  Its
    digest fields bind the validated analysis to the effective policy and
    configuration that the publication boundary independently recomputes.
    """

    transaction_id: str
    repository: str
    pull_request: int
    base_sha: str
    head_sha: str
    policy_digest: str
    configuration_digest: str
    evidence_digest: str
    reservation_id: str
    generation: int
    phase: str = "analysis"
    result_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.transaction_id, str) or not _SHA256.fullmatch(
            self.transaction_id
        ):
            raise ReviewInputError("review transaction id must be a SHA-256 digest")
        if not isinstance(
            self.repository, str
        ) or not _TRANSACTION_REPOSITORY.fullmatch(self.repository):
            raise ReviewInputError("review transaction repository is invalid")
        if (
            isinstance(self.pull_request, bool)
            or not isinstance(self.pull_request, int)
            or self.pull_request < 1
            or self.pull_request > 2_147_483_647
        ):
            raise ReviewInputError("review transaction pull_request is invalid")
        for label, value in (
            ("base_sha", self.base_sha),
            ("head_sha", self.head_sha),
        ):
            if not isinstance(value, str) or not _GIT_SHA.fullmatch(value):
                raise ReviewInputError(f"review transaction {label} is invalid")
        for label, value in (
            ("policy_digest", self.policy_digest),
            ("configuration_digest", self.configuration_digest),
            ("evidence_digest", self.evidence_digest),
            ("reservation_id", self.reservation_id),
        ):
            if not isinstance(value, str) or not _SHA256.fullmatch(value):
                raise ReviewInputError(
                    f"review transaction {label} must be a SHA-256 digest"
                )
        if (
            isinstance(self.generation, bool)
            or not isinstance(self.generation, int)
            or self.generation < 1
            or self.generation > 2_147_483_647
        ):
            raise ReviewInputError("review transaction generation is invalid")
        if self.phase not in TRANSACTION_PHASES:
            raise ReviewInputError("review transaction phase is invalid")
        if self.result_sha256 is not None and (
            not isinstance(self.result_sha256, str)
            or not _SHA256.fullmatch(self.result_sha256)
        ):
            raise ReviewInputError("review transaction result_sha256 is invalid")
        if self.phase == "analysis" and self.result_sha256 is not None:
            raise ReviewInputError(
                "analysis transaction cannot contain a result digest"
            )
        if self.phase == "analysis_failed" and self.result_sha256 is not None:
            raise ReviewInputError(
                "failed analysis transaction cannot contain a result digest"
            )
        if (
            self.phase
            in {
                "publication_pending",
                "publication_failed",
                "publication_succeeded",
                "publication_suppressed",
            }
            and self.result_sha256 is None
        ):
            raise ReviewInputError("publication transaction requires a result digest")
        if self.transaction_id != self.derive_id(
            repository=self.repository,
            pull_request=self.pull_request,
            base_sha=self.base_sha,
            head_sha=self.head_sha,
            policy_digest=self.policy_digest,
            configuration_digest=self.configuration_digest,
            evidence_digest=self.evidence_digest,
            reservation_id=self.reservation_id,
        ):
            raise ReviewInputError("review transaction id does not match its identity")

    @staticmethod
    def _digest(value: Mapping[str, object]) -> str:
        # Sort object keys at every level so independently reconstructed
        # trusted contexts produce the same digest regardless of mapping
        # insertion order. Array order remains meaningful for ordered stages
        # and policies.
        import json

        canonical = json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def derive_id(
        cls,
        *,
        repository: str,
        pull_request: int,
        base_sha: str,
        head_sha: str,
        policy_digest: str,
        configuration_digest: str,
        evidence_digest: str,
        reservation_id: str,
    ) -> str:
        return cls._digest(
            {
                "base_sha": base_sha,
                "configuration_digest": configuration_digest,
                "evidence_digest": evidence_digest,
                "head_sha": head_sha,
                "policy_digest": policy_digest,
                "pull_request": pull_request,
                "repository": repository,
                "reservation_id": reservation_id,
            }
        )

    @classmethod
    def create(
        cls,
        *,
        repository: str,
        pull_request: int,
        base_sha: str,
        head_sha: str,
        policy_digest: str,
        configuration_digest: str,
        evidence_digest: str,
        reservation_id: str,
        generation: int,
    ) -> "ReviewTransaction":
        return cls(
            transaction_id=cls.derive_id(
                repository=repository,
                pull_request=pull_request,
                base_sha=base_sha,
                head_sha=head_sha,
                policy_digest=policy_digest,
                configuration_digest=configuration_digest,
                evidence_digest=evidence_digest,
                reservation_id=reservation_id,
            ),
            repository=repository,
            pull_request=pull_request,
            base_sha=base_sha,
            head_sha=head_sha,
            policy_digest=policy_digest,
            configuration_digest=configuration_digest,
            evidence_digest=evidence_digest,
            reservation_id=reservation_id,
            generation=generation,
        )

    @staticmethod
    def compute_configuration_digest(value: Mapping[str, object]) -> str:
        """Digest only the documented, non-secret effective configuration."""

        if not isinstance(value, Mapping):
            raise ReviewInputError(
                "review transaction configuration must contain the documented effective fields"
            )
        _validate_configuration_context(value)
        return ReviewTransaction._digest(dict(value))

    @staticmethod
    def compute_policy_digest(value: Mapping[str, object]) -> str:
        if not isinstance(value, Mapping):
            raise ReviewInputError("review transaction policy must be a mapping")
        _validate_policy_context(value)
        return ReviewTransaction._digest(dict(value))

    @staticmethod
    def compute_evidence_digest(value: Mapping[str, object]) -> str:
        if not isinstance(value, Mapping):
            raise ReviewInputError("review transaction evidence must be a mapping")
        _validate_evidence_context(value)
        return ReviewTransaction._digest(dict(value))

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "transaction_id": self.transaction_id,
            "repository": self.repository,
            "pull_request": self.pull_request,
            "base_sha": self.base_sha,
            "head_sha": self.head_sha,
            "policy_digest": self.policy_digest,
            "configuration_digest": self.configuration_digest,
            "evidence_digest": self.evidence_digest,
            "reservation_id": self.reservation_id,
            "generation": self.generation,
            "phase": self.phase,
        }
        if self.result_sha256 is not None:
            value["result_sha256"] = self.result_sha256
        return value

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "ReviewTransaction":
        if not isinstance(value, Mapping):
            raise ReviewInputError("review transaction must be an object")
        required = {
            "transaction_id",
            "repository",
            "pull_request",
            "base_sha",
            "head_sha",
            "policy_digest",
            "configuration_digest",
            "evidence_digest",
            "reservation_id",
            "generation",
            "phase",
        }
        if set(value) - required - {"result_sha256"} or not required <= set(value):
            raise ReviewInputError("review transaction has an invalid shape")
        return cls(
            transaction_id=value["transaction_id"],  # type: ignore[arg-type]
            repository=value["repository"],  # type: ignore[arg-type]
            pull_request=value["pull_request"],  # type: ignore[arg-type]
            base_sha=value["base_sha"],  # type: ignore[arg-type]
            head_sha=value["head_sha"],  # type: ignore[arg-type]
            policy_digest=value["policy_digest"],  # type: ignore[arg-type]
            configuration_digest=value["configuration_digest"],  # type: ignore[arg-type]
            evidence_digest=value["evidence_digest"],  # type: ignore[arg-type]
            reservation_id=value["reservation_id"],  # type: ignore[arg-type]
            generation=value["generation"],  # type: ignore[arg-type]
            phase=value["phase"],  # type: ignore[arg-type]
            result_sha256=value.get("result_sha256"),  # type: ignore[arg-type]
        )

    def with_result(self, result_sha256: str) -> "ReviewTransaction":
        if not isinstance(result_sha256, str) or not _SHA256.fullmatch(result_sha256):
            raise ReviewInputError("review transaction result digest is invalid")
        if "publication_pending" not in _TRANSACTION_PHASE_TRANSITIONS[self.phase]:
            raise ReviewInputError(
                f"review transaction phase transition {self.phase}->publication_pending is invalid"
            )
        return ReviewTransaction(
            transaction_id=self.transaction_id,
            repository=self.repository,
            pull_request=self.pull_request,
            base_sha=self.base_sha,
            head_sha=self.head_sha,
            policy_digest=self.policy_digest,
            configuration_digest=self.configuration_digest,
            evidence_digest=self.evidence_digest,
            reservation_id=self.reservation_id,
            generation=self.generation,
            phase="publication_pending",
            result_sha256=result_sha256,
        )

    def with_phase(self, phase: str) -> "ReviewTransaction":
        if phase not in _TRANSACTION_PHASE_TRANSITIONS[self.phase]:
            raise ReviewInputError(
                f"review transaction phase transition {self.phase}->{phase} is invalid"
            )
        return ReviewTransaction(
            transaction_id=self.transaction_id,
            repository=self.repository,
            pull_request=self.pull_request,
            base_sha=self.base_sha,
            head_sha=self.head_sha,
            policy_digest=self.policy_digest,
            configuration_digest=self.configuration_digest,
            evidence_digest=self.evidence_digest,
            reservation_id=self.reservation_id,
            generation=self.generation,
            phase=phase,
            result_sha256=self.result_sha256,
        )

    def identity_matches(
        self,
        *,
        repository: str,
        pull_request: int,
        base_sha: str,
        head_sha: str,
        policy_digest: str,
        configuration_digest: str,
        evidence_digest: str,
    ) -> bool:
        return (
            self.repository == repository
            and self.pull_request == pull_request
            and self.base_sha == base_sha
            and self.head_sha == head_sha
            and self.policy_digest == policy_digest
            and self.configuration_digest == configuration_digest
            and self.evidence_digest == evidence_digest
        )

    def logical_identity_matches(self, other: "ReviewTransaction") -> bool:
        """Compare the immutable transaction identity, excluding phase/CAS state."""

        return (
            isinstance(other, ReviewTransaction)
            and self.transaction_id == other.transaction_id
            and self.repository == other.repository
            and self.pull_request == other.pull_request
            and self.base_sha == other.base_sha
            and self.head_sha == other.head_sha
            and self.policy_digest == other.policy_digest
            and self.configuration_digest == other.configuration_digest
            and self.evidence_digest == other.evidence_digest
            and self.reservation_id == other.reservation_id
        )


@dataclass(frozen=True)
class ReviewResult:
    """Validated review output safe for a publisher adapter to consume."""

    summary: str
    comments: tuple[ReviewComment, ...]
    provider: str
    model: str | None = None
    learning_proposals: tuple[LearningProposal, ...] = ()
    # Provider/orchestrator status is carried into publication so an artifact
    # that only contains a partial or summary pass can never be mistaken for a
    # complete review eligible for an approval event.  The review service marks
    # its validated aggregate explicitly as ``complete``.
    review_status: str = "incomplete"
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS
    source_context_coverage: object | None = None
    coverage_mode: str = "full"
    finding_lifecycles: tuple[FindingLifecycleRecord, ...] = ()
    coverage: CoverageManifest | None = None
    # Directly constructed results are not proof that every configured stage
    # ran successfully.  The service marks its validated aggregate explicitly
    # as complete; callers reconstructing a legacy artifact without this field
    # are also classified as incomplete.
    # ``legacy`` is the compatible single-pass publication mode. ``confirmed``
    # means comments were selected by deterministic evidence verification.
    evidence_policy: str = "legacy"
    transaction: ReviewTransaction | None = None
    persistence_status: str | None = None
    # Host-derived provenance for a complete analysis whose ONLY remaining
    # coverage obligations are unsupported binary blobs or generated files
    # excluded by policy. Never model output.
    coverage_only_partial: bool = False
    # Host execution provenance: only a normal bounded stop, never model output.
    bounded_work_receipt: Mapping[str, object] | None = None
    work_policy_digest: str | None = None
    # Continuation provenance is separate from the frozen v1 content digest.
    # Its owning service compares the exact current request before reusing work.
    continuation_scope_digest: str | None = None
    review_verdict: ReviewVerdict | None = None
    publication_selection: PublicationSelectionHandoff | None = None
    decision_pass: Mapping[str, object] | None = None
    # Runtime-only origin deadline and per-candidate dispatch/reason provenance; excluded from digests/serialization.
    decision_origin_provenance: Mapping[str, object] | None = field(
        default=None, repr=False, compare=False
    )
    provider_completion: str | None = None

    def __post_init__(self) -> None:
        if self.provider_completion is not None and (
            self.provider_completion != "unqualified"
            or self.review_status == "complete"
            or self.coverage_only_partial
            or self.publication_selection is not None
            or self.transaction is not None
        ):
            raise ReviewInputError("review result provider completion is invalid")
        if self.decision_pass is not None:
            from .review_decision_receipt import canonical_decision_receipt

            # Own nested receipt data with canonical sorted key order so retained
            # canonical JSON payloads preserve the exact v1 content_digest().
            object.__setattr__(
                self, "decision_pass", canonical_decision_receipt(self.decision_pass)
            )
            if (
                self.decision_pass["status"] == "incomplete"
                and self.review_status == "complete"
            ):
                raise ReviewInputError(
                    "incomplete decisions cannot authorize a complete review"
                )
        if (
            self.review_verdict is not None
            and type(self.review_verdict) is not ReviewVerdict
        ):
            raise ReviewInputError("review result verdict is invalid")
        if self.publication_selection is not None:
            from .publication_selection import PublicationSelectionHandoff

            if type(self.publication_selection) is not PublicationSelectionHandoff:
                raise ReviewInputError("review result publication selection is invalid")
            self.publication_selection.require_result(self)
        if self.review_verdict is not None:
            if self.review_verdict.selected_comments_sha256 != comment_selection_digest(
                self.comments
            ):
                raise ReviewInputError("review verdict selected comments conflict")
            if self.review_verdict.selected_admission != comment_admission(
                self.comments
            ):
                raise ReviewInputError("review verdict selected admission conflicts")
            if (
                self.transaction is not None
                and self.transaction.policy_digest != self.review_verdict.policy_digest
            ):
                raise ReviewInputError("review verdict transaction policy conflicts")
        if self.bounded_work_receipt is not None:
            from .remaining_progress import validate_execution_receipt

            validate_execution_receipt(self)
        if not isinstance(self.coverage_only_partial, bool):
            raise ReviewInputError("coverage-only partial flag is invalid")
        if self.work_policy_digest is not None and (
            not isinstance(self.work_policy_digest, str)
            or not _SHA256.fullmatch(self.work_policy_digest)
        ):
            raise ReviewInputError(
                "review result work_policy_digest must be a SHA-256 digest"
            )
        if self.continuation_scope_digest is not None and (
            not isinstance(self.continuation_scope_digest, str)
            or not _SHA256.fullmatch(self.continuation_scope_digest)
        ):
            raise ReviewInputError(
                "review result continuation_scope_digest must be a SHA-256 digest"
            )
        if self.coverage_only_partial:
            from .human_file_review import coverage_only_binary

            if (
                self.review_status != "partial"
                or self.persistence_status is not None
                or not isinstance(self.coverage, CoverageManifest)
                or not coverage_only_binary(self.coverage)
            ):
                raise ReviewInputError("coverage-only partial provenance is invalid")
        if self.persistence_status is not None and (
            self.persistence_status != "capacity-exceeded"
            or self.review_status != "partial"
        ):
            raise ReviewInputError("review persistence status is invalid")
        if not isinstance(self.limits, ReviewLimits):
            raise ReviewInputError("review limits must be a ReviewLimits value")
        validate_bounded_text(
            self.summary,
            self.limits.max_summary_bytes,
            label="review summary",
            allow_empty=False,
        )
        if not isinstance(self.comments, tuple) or any(
            not isinstance(comment, ReviewComment) for comment in self.comments
        ):
            raise ReviewInputError(
                "review comments must be a tuple of ReviewComment values"
            )
        if not isinstance(self.learning_proposals, tuple) or any(
            not isinstance(proposal, LearningProposal)
            for proposal in self.learning_proposals
        ):
            raise ReviewInputError(
                "review learning_proposals must be a tuple of LearningProposal values"
            )
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ReviewInputError("review provider must be a non-empty string")
        validate_bounded_text(
            self.provider,
            self.limits.max_model_bytes,
            label="review provider",
            allow_empty=False,
        )
        if self.model is not None:
            validate_bounded_text(
                self.model,
                self.limits.max_model_bytes,
                label="review model",
                allow_empty=False,
            )
        if not isinstance(self.review_status, str) or self.review_status not in {
            "complete",
            "partial",
            "incomplete",
            "summary-only",
        }:
            raise ReviewInputError(
                "review_status must be complete, partial, incomplete, or summary-only"
            )
        if self.source_context_coverage is not None:
            from .context import SourceContextCoverage

            if not isinstance(self.source_context_coverage, SourceContextCoverage):
                raise ReviewInputError(
                    "review source_context_coverage must be a SourceContextCoverage"
                )
        if not isinstance(self.evidence_policy, str) or self.evidence_policy not in {
            "legacy",
            "confirmed",
        }:
            raise ReviewInputError("evidence_policy must be legacy or confirmed")
        if self.coverage_mode not in COVERAGE_MODES:
            raise ReviewInputError(
                "coverage_mode must be full, incremental, or fallback-full"
            )
        if not isinstance(self.finding_lifecycles, tuple) or any(
            not isinstance(item, FindingLifecycleRecord)
            for item in self.finding_lifecycles
        ):
            raise ReviewInputError(
                "finding_lifecycles must be a tuple of FindingLifecycleRecord values"
            )
        if len(self.finding_lifecycles) > self.limits.max_comments:
            raise ReviewInputError("review contains too many finding lifecycles")
        if self.coverage is not None and not isinstance(
            self.coverage, CoverageManifest
        ):
            raise ReviewInputError("review coverage must be a CoverageManifest value")
        if self.transaction is not None and not isinstance(
            self.transaction, ReviewTransaction
        ):
            raise ReviewInputError("review transaction must be a ReviewTransaction")
        if len(self.learning_proposals) > self.limits.max_learning_proposals:
            raise ReviewInputError("review contains too many learning proposals")

        # Exact location/body duplicates are one instance. The same instance
        # with two approval classifications is rejected; input order does not
        # choose the obligation. Matching duplicates keep the first occurrence.
        unique_comments: list[ReviewComment] = []
        seen: dict[tuple[str, int | None, str, str], ReviewComment] = {}
        for comment in self.comments:
            key = (comment.path, comment.line, comment.side, comment.body)
            previous = seen.get(key)
            if previous is not None:
                # Runtime admission may set effective_blocking on a copy of the
                # same explanation. That overlay is not a second classification.
                if (
                    previous.blocking != comment.blocking
                    or previous.needs_human != comment.needs_human
                ):
                    raise ReviewInputError("conflicting finding classifications")
                continue
            seen[key] = comment
            unique_comments.append(comment)
        object.__setattr__(self, "comments", tuple(unique_comments))
        if len(self.comments) > self.limits.max_comments:
            raise ReviewInputError("review contains too many comments")
        for comment in self.comments:
            if comment.line is not None and comment.line > self.limits.max_line_number:
                raise ReviewInputError(
                    "review comment line exceeds the configured limit"
                )
            validate_bounded_text(
                comment.body,
                self.limits.max_comment_body_bytes,
                label="review comment body",
                allow_empty=False,
            )

        for proposal in self.learning_proposals:
            size = utf8_size(
                _json_compact(proposal.to_dict()),
                label="learning proposal",
            )
            if size > self.limits.max_learning_proposal_bytes:
                raise ReviewInputError(
                    "learning proposal exceeds the configured size limit"
                )
        proposal_total = utf8_size(
            _json_compact([proposal.to_dict() for proposal in self.learning_proposals]),
            label="learning proposals",
        )
        if proposal_total > self.limits.max_learning_proposals_total_bytes:
            raise ReviewInputError("learning proposals exceed the aggregate size limit")
        if (
            utf8_size(_json_compact(self.to_dict()), label="review result")
            > self.limits.max_result_bytes
        ):
            raise ReviewResultSizeError(
                "review result exceeds the configured size limit"
            )
        if (
            self.transaction is not None
            and self.transaction.result_sha256 is not None
            and self.transaction.result_sha256 != self.content_digest()
        ):
            raise ReviewInputError("review transaction result digest does not match")

    def content_digest(self) -> str:
        """Digest the canonical v1 result without its transaction envelope.

        The explicit frozen v1 projection is the digest contract: adding,
        removing, or changing a published result field requires an explicit
        schema and compatibility update rather than silently changing this
        projection.
        """

        projection_digest = self._content_digest_without_selection()
        if self.publication_selection is None:
            return projection_digest
        value = {
            "domain": "reviewsensei:review-content:publication-selection:v1",
            "selected_result_sha256": projection_digest,
            "publication_selection": self.publication_selection.to_document(),
        }
        return hashlib.sha256(_json_compact(value).encode("utf-8")).hexdigest()

    def _content_digest_without_selection(self) -> str:
        """Pure legacy/verdict projection; never remove a sealed envelope."""
        serialized = self.to_dict()
        missing = set(_CONTENT_DIGEST_REQUIRED_FIELDS) - set(serialized)
        if missing:
            raise ReviewInputError(
                "review result is missing digest fields: " + ", ".join(sorted(missing))
            )
        value = {
            field: serialized[field]
            for field in _CONTENT_DIGEST_FIELDS
            if field in serialized
        }
        if self.coverage_only_partial:
            # Preserve every historical v1 digest when the optional flag is
            # absent. New host provenance uses a distinct explicit projection;
            # an old reader cannot silently verify/drop this approval input.
            value = {
                "domain": "reviewsensei:review-content:human-files:v1",
                **value,
                "coverage_only_partial": True,
            }
        if self.bounded_work_receipt is not None:
            value = {
                **value,
                "domain": "reviewsensei:review-content:bounded-work:v1",
                "bounded_work_receipt": dict(sorted(self.bounded_work_receipt.items())),
            }
        if self.review_verdict is not None:
            value = {
                **value,
                "domain": "reviewsensei:review-content:verdict:v1",
                "review_verdict": self.review_verdict.to_dict(),
            }
        if self.decision_pass is not None:
            value = {
                **value,
                "domain": "reviewsensei:review-content:decision:v1",
                "decision_pass": dict(self.decision_pass),
            }
        return hashlib.sha256(_json_compact(value).encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "summary": self.summary,
            "comments": [comment.to_dict() for comment in self.comments],
            "provider": self.provider,
            "model": self.model,
            "learning_proposals": [
                proposal.to_dict() for proposal in self.learning_proposals
            ],
        }
        # Explicit status is part of the operational v1 artifact.  Legacy
        # complete fixtures are normalized by evaluation, while publication
        # can distinguish an omitted legacy status (parsed as incomplete) from
        # a trusted service aggregate (explicitly complete).
        value["review_status"] = self.review_status
        if self.provider_completion is not None:
            value["provider_completion"] = self.provider_completion
        if self.decision_pass is not None:
            value["decision_pass"] = deepcopy(dict(self.decision_pass))
        if self.persistence_status is not None:
            value["persistence_status"] = self.persistence_status
        if self.source_context_coverage is not None:
            from .context import SourceContextCoverage

            # ``__post_init__`` already rejects any other type, so the field is
            # always emitted once set and the document cannot drift from the
            # schema's required set on read-back.
            value["source_context"] = cast(
                SourceContextCoverage, self.source_context_coverage
            ).to_dict()
        # Omitted evidence_policy is the compatible single-pass mode. Confirmed
        # results serialize the policy so publishers cannot treat unverified
        # candidates as findings.
        value["evidence_policy"] = self.evidence_policy
        # ``full`` is the legacy-compatible default and stays omitted, but
        # lifecycle records are serialized whenever they exist: a full pass also
        # carries finding identities, and dropping them here would silently
        # reset the lifecycle on read-back.
        if self.coverage_mode != "full":
            value["coverage_mode"] = self.coverage_mode
        if self.finding_lifecycles:
            value["finding_lifecycles"] = [
                item.to_dict() for item in self.finding_lifecycles
            ]
        if self.coverage is not None:
            value["coverage"] = self.coverage.to_dict()
        if self.bounded_work_receipt is not None:
            value["bounded_work_receipt"] = dict(
                sorted(self.bounded_work_receipt.items())
            )
        if self.coverage_only_partial:
            value["coverage_only_partial"] = True
        work_policy_digest = self.work_policy_digest or getattr(
            self, "_work_policy_digest", None
        )
        if isinstance(work_policy_digest, str) and work_policy_digest:
            value["work_policy_digest"] = work_policy_digest
        if self.continuation_scope_digest is not None:
            value["continuation_scope_digest"] = self.continuation_scope_digest
        if self.review_verdict is not None:
            value["review_verdict"] = self.review_verdict.to_dict()
        if self.publication_selection is not None:
            value["publication_selection"] = self.publication_selection.to_document()
        if self.transaction is not None:
            value["transaction"] = self.transaction.to_dict()
        return value

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "ReviewResult":
        """Reconstruct a fully validated review result from canonical JSON."""

        if not isinstance(value, Mapping):
            raise ReviewInputError("review result must be a JSON object")
        summary = value.get("summary")
        comments = value.get("comments")
        provider = value.get("provider")
        model = value.get("model")
        proposals = value.get("learning_proposals", [])
        # Missing status is a legacy/incomplete artifact and must fail closed
        # in publication/approval paths.
        review_status = value.get("review_status", "incomplete")
        evidence_policy = value.get("evidence_policy", "legacy")
        coverage_mode = value.get("coverage_mode", "full")
        lifecycles = value.get("finding_lifecycles", [])
        if not isinstance(summary, str):
            raise ReviewInputError("review result summary must be a string")
        if not isinstance(comments, list):
            raise ReviewInputError("review result comments must be an array")
        if not isinstance(provider, str):
            raise ReviewInputError("review result provider must be a string")
        if model is not None and not isinstance(model, str):
            raise ReviewInputError("review result model must be a string or null")
        if not isinstance(proposals, list):
            raise ReviewInputError("review result learning_proposals must be an array")
        if not isinstance(review_status, str):
            raise ReviewInputError("review result review_status must be a string")
        if not isinstance(evidence_policy, str):
            raise ReviewInputError("review result evidence_policy must be a string")
        if evidence_policy not in {"legacy", "confirmed"}:
            raise ReviewInputError(
                "review result evidence_policy must be legacy or confirmed"
            )
        if not isinstance(coverage_mode, str):
            raise ReviewInputError("review result coverage_mode must be a string")
        if not isinstance(lifecycles, list):
            raise ReviewInputError("review result finding_lifecycles must be an array")
        comment_values: list[ReviewComment] = []
        for index, comment in enumerate(comments):
            if not isinstance(comment, Mapping):
                raise ReviewInputError(
                    f"review result comment {index} must be an object"
                )
            path = comment.get("path")
            line = comment.get("line")
            body = comment.get("body")
            side = comment.get("side", "RIGHT")
            if not isinstance(path, str) or not isinstance(body, str):
                raise ReviewInputError(
                    f"review result comment {index} has an invalid shape"
                )
            if side is None:
                side = "RIGHT"
            if not isinstance(side, str):
                raise ReviewInputError(
                    f"review result comment {index} side must be a string"
                )
            if side == "FILE":
                if line is not None:
                    raise ReviewInputError(
                        f"review result comment {index} has an invalid shape"
                    )
            elif not isinstance(line, int) or isinstance(line, bool):
                raise ReviewInputError(
                    f"review result comment {index} has an invalid shape"
                )
            fix_effort = comment.get("fix_effort")
            if fix_effort is not None and not isinstance(fix_effort, str):
                raise ReviewInputError(
                    f"review result comment {index} fix_effort must be a string"
                )
            blocking = comment.get("blocking")
            if blocking is not None and not isinstance(blocking, bool):
                raise ReviewInputError(
                    f"review result comment {index} blocking must be a boolean"
                )
            symbol = comment.get("symbol")
            if symbol is not None and not isinstance(symbol, str):
                raise ReviewInputError(
                    f"review result comment {index} symbol must be a string"
                )
            defect_kind = comment.get("defect_kind")
            if defect_kind is not None and not isinstance(defect_kind, str):
                raise ReviewInputError(
                    f"review result comment {index} defect_kind must be a string"
                )
            evidence_id = comment.get("evidence_id")
            if evidence_id is not None and not isinstance(evidence_id, str):
                raise ReviewInputError(
                    f"review result comment {index} evidence_id must be a string"
                )
            # effective_blocking / needs_human are runtime-only and must not
            # be restored from a v1 document.
            comment_values.append(
                ReviewComment(
                    path=path,
                    line=line
                    if isinstance(line, int) and not isinstance(line, bool)
                    else None,
                    body=body,
                    side=side,
                    severity=(
                        comment.get("severity")
                        if isinstance(comment.get("severity"), str)
                        else None
                    ),
                    category=(
                        comment.get("category")
                        if isinstance(comment.get("category"), str)
                        else None
                    ),
                    fix_effort=fix_effort,
                    blocking=blocking,
                    symbol=symbol,
                    defect_kind=defect_kind,
                    evidence_id=evidence_id,
                )
            )
        parsed_proposals: list[LearningProposal] = []
        for index, proposal in enumerate(proposals):
            if not isinstance(proposal, Mapping):
                raise ReviewInputError(
                    f"review result learning proposal {index} must be an object"
                )
            parsed_proposals.append(LearningProposal.from_dict(proposal))
        source_context_coverage = None
        raw_source_context = value.get("source_context")
        if raw_source_context is not None:
            from .context import ContextLoadError, SourceContextCoverage

            try:
                if not isinstance(raw_source_context, Mapping):
                    raise ContextLoadError("source context coverage must be an object")
                source_context_coverage = SourceContextCoverage.from_dict(
                    raw_source_context
                )
            except ContextLoadError as exc:
                raise ReviewInputError(
                    "review result source_context is invalid"
                ) from exc
        parsed_lifecycles: list[FindingLifecycleRecord] = []
        for index, item in enumerate(lifecycles):
            if not isinstance(item, Mapping):
                raise ReviewInputError(
                    f"review result finding lifecycle {index} must be an object"
                )
            fingerprint = item.get("fingerprint")
            state = item.get("state")
            if not isinstance(fingerprint, str) or not isinstance(state, str):
                raise ReviewInputError(
                    f"review result finding lifecycle {index} has an invalid shape"
                )
            parsed_lifecycles.append(
                FindingLifecycleRecord(fingerprint=fingerprint, state=state)
            )
        coverage_value = value.get("coverage")
        coverage = (
            CoverageManifest.from_dict(coverage_value)
            if isinstance(coverage_value, Mapping)
            else None
        )
        if coverage_value is not None and coverage is None:
            raise ReviewInputError("review result coverage must be an object")
        transaction_value = value.get("transaction")
        transaction = (
            ReviewTransaction.from_dict(transaction_value)
            if isinstance(transaction_value, Mapping)
            else None
        )
        if transaction_value is not None and transaction is None:
            raise ReviewInputError("review result transaction must be an object")
        work_policy_digest = value.get("work_policy_digest")
        if work_policy_digest is not None and not isinstance(work_policy_digest, str):
            raise ReviewInputError(
                "review result work_policy_digest must be a SHA-256 digest"
            )
        verdict = (
            ReviewVerdict.from_dict(value["review_verdict"])
            if "review_verdict" in value
            else None
        )
        from .publication_selection import PublicationSelectionHandoff

        selection = (
            PublicationSelectionHandoff.from_document(value["publication_selection"])
            if "publication_selection" in value
            else None
        )
        restored_comments = (
            verdict.restore_comments(tuple(comment_values))
            if verdict is not None
            else tuple(comment_values)
        )
        return cls(
            summary=summary,
            comments=restored_comments,
            provider=provider,
            model=cast(str | None, model),
            learning_proposals=tuple(parsed_proposals),
            review_status=review_status,
            persistence_status=cast(str | None, value.get("persistence_status")),
            source_context_coverage=source_context_coverage,
            evidence_policy=evidence_policy,
            coverage_mode=coverage_mode,
            finding_lifecycles=tuple(parsed_lifecycles),
            coverage=coverage,
            transaction=transaction,
            coverage_only_partial=cast(bool, value.get("coverage_only_partial", False)),
            bounded_work_receipt=cast(
                Mapping[str, object] | None, value.get("bounded_work_receipt")
            ),
            work_policy_digest=cast(str | None, work_policy_digest),
            continuation_scope_digest=cast(
                str | None, value.get("continuation_scope_digest")
            ),
            review_verdict=verdict,
            publication_selection=selection,
            decision_pass=cast(Mapping[str, object] | None, value.get("decision_pass")),
            provider_completion=cast(str | None, value.get("provider_completion")),
        )


@dataclass(frozen=True)
class ConversationMessage:
    """One bounded thread message used as untrusted conversation context."""

    author: str
    body: str
    created_at: str

    def __post_init__(self) -> None:
        if not isinstance(self.author, str) or not self.author.strip():
            raise ReviewInputError("conversation author must be a non-empty string")
        utf8_size(self.author, label="conversation author")
        if not isinstance(self.body, str) or not self.body.strip():
            raise ReviewInputError("conversation body must be a non-empty string")
        validate_bounded_text(
            self.body,
            DEFAULT_REVIEW_LIMITS.max_comment_body_bytes,
            label="conversation body",
            allow_empty=False,
        )
        if not isinstance(self.created_at, str) or not self.created_at.strip():
            raise ReviewInputError("conversation created_at must be non-empty")
        utf8_size(self.created_at, label="conversation created_at")

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "ConversationMessage":
        if not isinstance(value, Mapping):
            raise ReviewInputError("conversation message must be a JSON object")
        author = value.get("author")
        body = value.get("body")
        created_at = value.get("created_at")
        if (
            not isinstance(author, str)
            or not isinstance(body, str)
            or not isinstance(created_at, str)
        ):
            raise ReviewInputError("conversation message has an invalid shape")
        return cls(author=author, body=body, created_at=created_at)

    def to_dict(self) -> dict[str, str]:
        return {
            "author": self.author,
            "body": self.body,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class ConversationFinding:
    """One bounded prior App finding for the same pull-request head."""

    body: str
    path: str | None = None
    line: int | None = None

    def __post_init__(self) -> None:
        validate_bounded_text(
            self.body,
            DEFAULT_REVIEW_LIMITS.max_metadata_value_bytes,
            label="conversation finding body",
            allow_empty=False,
        )
        if self.path is not None:
            validate_repository_path(
                self.path, label="conversation finding path", allow_glob_chars=True
            )
        if self.line is not None and (
            isinstance(self.line, bool)
            or not isinstance(self.line, int)
            or self.line < 1
            or self.line > DEFAULT_REVIEW_LIMITS.max_line_number
        ):
            raise ReviewInputError("conversation finding line is invalid")

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "ConversationFinding":
        if not isinstance(value, Mapping):
            raise ReviewInputError("conversation finding must be a JSON object")
        body = value.get("body")
        path = value.get("path")
        line = value.get("line")
        if not isinstance(body, str):
            raise ReviewInputError("conversation finding body must be a string")
        if path is not None and not isinstance(path, str):
            raise ReviewInputError("conversation finding path must be a string")
        return cls(body=body, path=path, line=cast(int | None, line))

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {"body": self.body}
        if self.path is not None:
            value["path"] = self.path
        if self.line is not None:
            value["line"] = self.line
        return value


@dataclass(frozen=True)
class ConversationContext:
    """Bounded provider-neutral input to a mention-reply conversation."""

    messages: tuple[ConversationMessage, ...] = ()
    pull_request_number: int | None = None
    head_sha: str | None = None
    pull_request_title: str | None = None
    pull_request_body: str | None = None
    base_ref: str | None = None
    base_sha: str | None = None
    head_ref: str | None = None
    diff_context: str | None = None
    prior_findings: tuple[ConversationFinding, ...] = ()
    learnings: tuple[LearningEntry, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.messages, tuple) or any(
            not isinstance(message, ConversationMessage) for message in self.messages
        ):
            raise ReviewInputError(
                "conversation messages must be a tuple of ConversationMessage values"
            )
        if len(self.messages) > MAX_CONVERSATION_MESSAGES:
            raise ReviewInputError("conversation contains too many messages")
        if self.pull_request_number is not None and (
            isinstance(self.pull_request_number, bool)
            or not isinstance(self.pull_request_number, int)
            or self.pull_request_number < 1
        ):
            raise ReviewInputError("conversation pull_request_number is invalid")
        if self.head_sha is not None:
            if not isinstance(self.head_sha, str) or not _GIT_SHA.fullmatch(
                self.head_sha
            ):
                raise ReviewInputError("conversation head_sha must be a Git commit sha")
        if self.base_sha is not None:
            if not isinstance(self.base_sha, str) or not _GIT_SHA.fullmatch(
                self.base_sha
            ):
                raise ReviewInputError("conversation base_sha must be a Git commit sha")
        for label, value, maximum in (
            (
                "pull request title",
                self.pull_request_title,
                DEFAULT_REVIEW_LIMITS.max_title_bytes,
            ),
            (
                "pull request body",
                self.pull_request_body,
                MAX_CONVERSATION_PR_BODY_BYTES,
            ),
            ("base ref", self.base_ref, DEFAULT_REVIEW_LIMITS.max_repository_bytes),
            ("head ref", self.head_ref, DEFAULT_REVIEW_LIMITS.max_repository_bytes),
            ("diff context", self.diff_context, MAX_CONVERSATION_DIFF_BYTES),
        ):
            if value is not None:
                validate_bounded_text(
                    value,
                    maximum,
                    label=f"conversation {label}",
                    allow_empty=False,
                )
        if not isinstance(self.prior_findings, tuple) or any(
            not isinstance(finding, ConversationFinding)
            for finding in self.prior_findings
        ):
            raise ReviewInputError(
                "conversation prior_findings must be ConversationFinding values"
            )
        if len(self.prior_findings) > MAX_CONVERSATION_FINDINGS:
            raise ReviewInputError("conversation contains too many prior findings")
        if not isinstance(self.learnings, tuple) or any(
            not isinstance(learning, LearningEntry) for learning in self.learnings
        ):
            raise ReviewInputError(
                "conversation learnings must be a tuple of LearningEntry values"
            )
        if any(learning.status != "active" for learning in self.learnings):
            raise ReviewInputError("conversation learnings must be active")
        if len(self.learnings) > DEFAULT_REVIEW_LIMITS.max_learning_entries:
            raise ReviewInputError("conversation contains too many learnings")
        context_size = sum(
            utf8_size(message.author, label="conversation author")
            + utf8_size(message.body, label="conversation body")
            + utf8_size(message.created_at, label="conversation created_at")
            for message in self.messages
        )
        context_size += sum(
            utf8_size(value, label="conversation context value")
            for value in (
                self.pull_request_title,
                self.pull_request_body,
                self.base_ref,
                self.base_sha,
                self.head_ref,
                self.diff_context,
            )
            if value is not None
        )
        context_size += sum(
            utf8_size(_json_compact(finding.to_dict()), label="conversation finding")
            for finding in self.prior_findings
        )
        context_size += sum(
            utf8_size(
                _json_compact(learning.to_prompt_dict()), label="conversation learning"
            )
            for learning in self.learnings
        )
        if context_size > MAX_CONVERSATION_CONTEXT_BYTES:
            raise ReviewInputError("conversation context exceeds the size limit")

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "ConversationContext":
        if not isinstance(value, Mapping):
            raise ReviewInputError("conversation context must be a JSON object")
        messages = value.get("messages", [])
        if not isinstance(messages, list):
            raise ReviewInputError("conversation messages must be an array")
        parsed_messages = tuple(
            ConversationMessage.from_dict(message) for message in messages
        )
        prior_findings = value.get("prior_findings", [])
        learnings = value.get("learnings", [])
        if not isinstance(prior_findings, list):
            raise ReviewInputError("conversation prior_findings must be an array")
        if not isinstance(learnings, list):
            raise ReviewInputError("conversation learnings must be an array")
        return cls(
            messages=parsed_messages,
            pull_request_number=cast(int | None, value.get("pull_request_number")),
            head_sha=cast(str | None, value.get("head_sha")),
            pull_request_title=cast(str | None, value.get("pull_request_title")),
            pull_request_body=cast(str | None, value.get("pull_request_body")),
            base_ref=cast(str | None, value.get("base_ref")),
            base_sha=cast(str | None, value.get("base_sha")),
            head_ref=cast(str | None, value.get("head_ref")),
            diff_context=cast(str | None, value.get("diff_context")),
            prior_findings=tuple(
                ConversationFinding.from_dict(finding) for finding in prior_findings
            ),
            learnings=tuple(
                LearningEntry.from_dict(learning) for learning in learnings
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "messages": [message.to_dict() for message in self.messages],
            "pull_request_number": self.pull_request_number,
            "head_sha": self.head_sha,
            "pull_request_title": self.pull_request_title,
            "pull_request_body": self.pull_request_body,
            "base_ref": self.base_ref,
            "base_sha": self.base_sha,
            "head_ref": self.head_ref,
            "diff_context": self.diff_context,
            "prior_findings": [finding.to_dict() for finding in self.prior_findings],
            "learnings": [learning.to_dict() for learning in self.learnings],
        }


@dataclass(frozen=True)
class ConversationReply:
    """Validated provider-produced reply and thread-resolution decision.

    ``resolve`` is deliberately opt-in: an omitted or false value keeps the
    review thread open.  Only the GitHub adapter can act on the decision after
    it revalidates the exact-head, ReviewSensei-owned thread.
    """

    body: str
    resolve: bool = False

    def __post_init__(self) -> None:
        validate_bounded_text(
            self.body,
            MAX_CONVERSATION_REPLY_BYTES,
            label="conversation reply",
            allow_empty=False,
        )
        if not isinstance(self.resolve, bool):
            raise ReviewInputError("conversation reply resolve must be a boolean")

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "ConversationReply":
        if not isinstance(value, Mapping):
            raise ReviewInputError("conversation reply must be a JSON object")
        if set(value.keys()) - {"body", "resolve"}:
            raise ReviewInputError(
                "conversation reply must contain only body and resolve fields"
            )
        body = value.get("body")
        if not isinstance(body, str):
            raise ReviewInputError("conversation reply body must be a string")
        resolve = value.get("resolve", False)
        if not isinstance(resolve, bool):
            raise ReviewInputError("conversation reply resolve must be a boolean")
        return cls(body=body, resolve=resolve)

    def to_dict(self) -> dict[str, object]:
        return {"body": self.body, "resolve": self.resolve}


@dataclass(frozen=True)
class ProviderRequest:
    """Provider-facing request; providers can map this to their native API."""

    prompt: str
    model: str | None = None
    json_mode: bool = True
    max_prompt_bytes: int = DEFAULT_REVIEW_LIMITS.max_prompt_bytes
    max_response_bytes: int = DEFAULT_REVIEW_LIMITS.max_provider_response_bytes
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS
    max_output_tokens: int | None = None
    timeout_seconds: float | None = None
    minimum_response_bytes: int = 1

    def __post_init__(self) -> None:
        if (
            type(self.minimum_response_bytes) is not int
            or self.minimum_response_bytes < 1
        ):
            raise ReviewInputError("invalid minimum response envelope")
        if self.max_output_tokens is not None and not valid_tokens(
            self.max_output_tokens
        ):
            raise ReviewInputError("provider output token budget is invalid")
        if self.timeout_seconds is not None and (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not 0 < self.timeout_seconds <= 3600
        ):
            raise ReviewInputError("provider request timeout is invalid")
        if not isinstance(self.limits, ReviewLimits):
            raise ReviewInputError("provider limits must be a ReviewLimits value")
        if self.max_prompt_bytes == DEFAULT_REVIEW_LIMITS.max_prompt_bytes:
            object.__setattr__(self, "max_prompt_bytes", self.limits.max_prompt_bytes)
        if self.max_response_bytes == DEFAULT_REVIEW_LIMITS.max_provider_response_bytes:
            object.__setattr__(
                self,
                "max_response_bytes",
                self.limits.max_provider_response_bytes,
            )
        if isinstance(self.max_prompt_bytes, bool) or not isinstance(
            self.max_prompt_bytes, int
        ):
            raise ReviewInputError(
                "provider max_prompt_bytes must be a positive integer"
            )
        if isinstance(self.max_response_bytes, bool) or not isinstance(
            self.max_response_bytes, int
        ):
            raise ReviewInputError(
                "provider max_response_bytes must be a positive integer"
            )
        if (
            self.max_prompt_bytes < 1
            or self.max_prompt_bytes > self.limits.max_prompt_bytes
        ):
            raise ReviewInputError(
                "provider max_prompt_bytes exceeds the configured limit"
            )
        if (
            self.max_response_bytes < self.minimum_response_bytes
            or self.max_response_bytes > self.limits.max_provider_response_bytes
        ):
            raise ReviewInputError(
                "provider max_response_bytes exceeds the configured limit"
            )
        validate_bounded_text(
            self.prompt,
            self.max_prompt_bytes,
            label="provider prompt",
            allow_empty=False,
        )
        if self.model is not None:
            validate_bounded_text(
                self.model,
                self.limits.max_model_bytes,
                label="provider model",
                allow_empty=False,
            )


MAX_PROVIDER_TOKEN_COUNT = 2**63 - 1
_PROVIDER_OBSERVED_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/ -]*$")


def _validate_observed_identifier(value: str, maximum: int, *, label: str) -> None:
    validate_bounded_text(value, maximum, label=label, allow_empty=False)
    if not _PROVIDER_OBSERVED_IDENTIFIER.fullmatch(value) or value != value.strip():
        raise ReviewInputError(f"{label} must be a bounded ASCII identifier")


@dataclass(frozen=True)
class ProviderTokenUsage:
    """Optional provider-reported counters, independent of local work budgets.

    Missing counters stay unknown. Cached input is a subset of prompt tokens.
    The adapter declares whether reported reasoning is already in completion.
    """

    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    cached_prompt_tokens: int | None = None
    reasoning_tokens: int | None = None
    reasoning_in_completion: bool | None = None

    def __post_init__(self) -> None:
        for value in (
            self.prompt_tokens,
            self.completion_tokens,
            self.total_tokens,
            self.cached_prompt_tokens,
            self.reasoning_tokens,
        ):
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= MAX_PROVIDER_TOKEN_COUNT
            ):
                raise ReviewInputError("provider-reported token count is invalid")
        if (
            self.reasoning_in_completion is not None
            and type(self.reasoning_in_completion) is not bool
        ):
            raise ReviewInputError("provider-reported token basis is invalid")

    def to_dict(self) -> dict[str, object]:
        return {
            "source": "provider-reported",
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
        }


@dataclass(frozen=True)
class ProviderResponse:
    """Normalized provider response without retaining raw request context."""

    text: str
    provider: str
    model: str | None = None
    limits: ReviewLimits = DEFAULT_REVIEW_LIMITS
    revision: str | None = None
    observed_model: str | None = None
    observed_upstream: str | None = None
    revision_source: str | None = None
    token_usage: ProviderTokenUsage | None = None
    # None denotes a legacy protocol with no completion metadata.
    finish_reason: str | None = None

    @property
    def max_response_bytes(self) -> int:
        return self.limits.max_provider_response_bytes

    def __post_init__(self) -> None:
        if self.finish_reason is not None and self.finish_reason != "stop":
            raise ReviewInputError("provider response did not complete")
        if not isinstance(self.limits, ReviewLimits):
            raise ReviewInputError(
                "provider response limits must be a ReviewLimits value"
            )
        validate_bounded_text(
            self.text,
            self.limits.max_provider_response_bytes,
            label="provider response",
            allow_empty=False,
        )
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ReviewInputError(
                "provider response provider must be a non-empty string"
            )
        if self.model is not None:
            validate_bounded_text(
                self.model,
                self.limits.max_model_bytes,
                label="provider response model",
                allow_empty=False,
            )
        if self.revision is not None:
            validate_bounded_text(
                self.revision,
                self.limits.max_revision_bytes,
                label="provider response revision",
                allow_empty=False,
            )

        for label, value, maximum in (
            ("observed model", self.observed_model, self.limits.max_model_bytes),
            ("observed upstream", self.observed_upstream, 128),
        ):
            if value is not None:
                _validate_observed_identifier(value, maximum, label=label)
        if self.revision_source is not None:
            if (
                self.revision_source != "provider-system-fingerprint"
                or self.revision is None
            ):
                raise ReviewInputError("provider response revision source is invalid")
            _validate_observed_identifier(
                self.revision,
                self.limits.max_revision_bytes,
                label="provider fingerprint",
            )
        if self.token_usage is not None and not isinstance(
            self.token_usage, ProviderTokenUsage
        ):
            raise ReviewInputError("provider response token usage is invalid")


def _json_compact(value: object) -> str:
    # Local import avoids making JSON part of the provider-neutral model module's
    # public surface while keeping size accounting deterministic.
    import json

    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


from review_sensei.source_registry import (  # noqa: E402
    seal_module as _seal_original_source,
)

_seal_original_source()
