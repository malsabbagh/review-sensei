"""Durable PR-wide review-session ledger for issue #136 C3/C5.

C1/C2 compute round admission from ``RoundSessionState``. That state does not
survive a fresh Actions job. C3 stores only bounded counters and CAS metadata.
It does not store source, prompts, findings, or provider output.

C5 enforces the C1 decision when a ledger is present: operator modes reserve
before inference and publication, skip unadmitted work, pause on a foreign
in-flight reservation, treat the same reservation as a duplicate, and charge
failed attempts. The cap never mints approval.

Session identity reuses the ADR 0042 / issue #38 pair ``repository`` +
``pull_request``. Head SHA, model, and policy digests do not name the session
and cannot reset the round limit.
"""

from __future__ import annotations

import copy as copy
import hashlib as hashlib
import json as json
import ntpath as ntpath
import os as os
import re as re
import stat as stat
import sys as sys
import tempfile as tempfile
from dataclasses import (
    InitVar as InitVar,
)
from dataclasses import (
    dataclass as dataclass,
)
from dataclasses import (
    field as field,
)
from dataclasses import (
    replace as replace,
)
from datetime import (
    datetime as datetime,
)
from datetime import (
    timedelta as timedelta,
)
from datetime import (
    timezone as timezone,
)
from enum import (
    Enum as Enum,
)
from pathlib import (
    Path as Path,
)
from typing import (
    TYPE_CHECKING as TYPE_CHECKING,
)
from typing import (
    Any as Any,
)
from typing import (
    Callable as Callable,
)
from typing import (
    Mapping as Mapping,
)
from typing import (
    Protocol as Protocol,
)
from typing import (
    Sequence as Sequence,
)
from typing import (
    cast as cast,
)

from ..bounded_evidence import (
    INLINE_ENCODING as INLINE_ENCODING,
)
from ..bounded_evidence import (
    MAX_MANIFEST_BYTES as MAX_MANIFEST_BYTES,
)
from ..bounded_evidence import (
    MAX_PART_BYTES as MAX_PART_BYTES,
)
from ..bounded_evidence import (
    MAX_PART_READS as MAX_PART_READS,
)
from ..bounded_evidence import (
    MAX_STORED_PART_BYTES as MAX_STORED_PART_BYTES,
)
from ..bounded_evidence import (
    MAX_STORED_PARTS as MAX_STORED_PARTS,
)
from ..bounded_evidence import (
    PARTITION_ENCODING as PARTITION_ENCODING,
)
from ..bounded_evidence import (
    ActivationTailPlan as ActivationTailPlan,
)
from ..bounded_evidence import (
    AuthenticatedPart as AuthenticatedPart,
)
from ..bounded_evidence import (
    EvidenceReadBudget as EvidenceReadBudget,
)
from ..bounded_evidence import (
    EvidenceTailTicket as EvidenceTailTicket,
)
from ..bounded_evidence import (
    NonResumableActivationError as NonResumableActivationError,
)
from ..bounded_evidence import (
    TailDispatch as TailDispatch,
)
from ..bounded_evidence import (
    _operation_witness_matches as _operation_witness_matches,
)
from ..bounded_evidence import (
    canonical_bytes as canonical_bytes,
)
from ..bounded_evidence import (
    partition_evidence as partition_evidence,
)
from ..bounded_evidence import (
    read_inline_evidence as read_inline_evidence,
)
from ..bounded_evidence import (
    read_partitioned_evidence as read_partitioned_evidence,
)
from ..bounded_evidence import (
    stage_partitioned_evidence as stage_partitioned_evidence,
)
from ..bounded_evidence import (
    validate_manifest as validate_manifest,
)
from ..convergence import (
    DEFAULT_MAX_FAILED_ATTEMPTS as DEFAULT_MAX_FAILED_ATTEMPTS,
)
from ..convergence import (
    DIAGNOSTIC_ROUND_CEILING as DIAGNOSTIC_ROUND_CEILING,
)
from ..convergence import (
    MAX_FAILED_ATTEMPTS as MAX_FAILED_ATTEMPTS,
)
from ..convergence import (
    OPERATOR_REVIEW_MODES as OPERATOR_REVIEW_MODES,
)
from ..convergence import (
    ReviewConvergencePolicy as ReviewConvergencePolicy,
)
from ..convergence import (
    RoundAdmissionDecision as RoundAdmissionDecision,
)
from ..convergence import (
    RoundSessionState as RoundSessionState,
)
from ..convergence import (
    evaluate_round_admission as evaluate_round_admission,
)
from ..coverage import (
    FileCoverage as FileCoverage,
)
from ..coverage import (
    HunkCoverage as HunkCoverage,
)
from ..errors import (
    ReviewInputError as ReviewInputError,
)
from ..errors import (
    ReviewSenseiError as ReviewSenseiError,
)
from ..history_association import (
    HistoryAssociation as HistoryAssociation,
)
from ..history_association import (
    _read_history_child as _read_history_child,
)
from ..history_association import (
    associate_history as associate_history,
)
from ..history_association import (
    history_payload as history_payload,
)
from ..history_association import (
    indexed_document as indexed_document,
)
from ..history_association import (
    read_associated_history as read_associated_history,
)
from ..models import (
    ReviewResult as ReviewResult,
)
from ..models import (
    ReviewTransaction as ReviewTransaction,
)
from ..reservation_transaction_fusion import install as _install_reservation_fusion  # noqa: E402, I001
from ..schemas import (
    validate_public_document as validate_public_document,
)
from .dispositions_and_queue import (
    InMemorySessionLedger as InMemorySessionLedger,
)
from .dispositions_and_queue import (
    _disposition_page_ids as _disposition_page_ids,
)
from .dispositions_and_queue import (
    _history_cache_key as _history_cache_key,
)
from .dispositions_and_queue import (
    _history_cached as _history_cached,
)
from .dispositions_and_queue import (
    _history_extra_ids as _history_extra_ids,
)
from .dispositions_and_queue import (
    _history_legacy_write_guard as _history_legacy_write_guard,
)
from .dispositions_and_queue import (
    _history_preserve_sources as _history_preserve_sources,
)
from .dispositions_and_queue import (
    _page_storage_ids as _page_storage_ids,
)
from .dispositions_and_queue import (
    _remember_disposition_pages as _remember_disposition_pages,
)
from .dispositions_and_queue import (
    _seal_tail_accounting as _seal_tail_accounting,
)
from .dispositions_and_queue import (
    _tail_attempt_scope as _tail_attempt_scope,
)
from .dispositions_and_queue import (
    _tail_operation_binding as _tail_operation_binding,
)
from .dispositions_and_queue import (
    _tail_part_ids as _tail_part_ids,
)
from .dispositions_and_queue import (
    _tail_plan_scope as _tail_plan_scope,
)
from .dispositions_and_queue import (
    _tail_record_shape as _tail_record_shape,
)
from .dispositions_and_queue import (
    _validate_queue_retention as _validate_queue_retention,
)
from .dispositions_and_queue import (
    _validate_tail_draft as _validate_tail_draft,
)
from .dispositions_and_queue import (
    authenticated_snapshot_preview_parts as authenticated_snapshot_preview_parts,
)
from .dispositions_and_queue import (
    disposition_snapshot_capacity as disposition_snapshot_capacity,
)
from .dispositions_and_queue import (
    read_session_assessment_queue as read_session_assessment_queue,
)
from .dispositions_and_queue import (
    read_session_dispositions as read_session_dispositions,
)
from .dispositions_and_queue import (
    stage_session_dispositions as stage_session_dispositions,
)
from .local_ledger import (
    LocalSessionLedger as LocalSessionLedger,
)
from .local_ledger import (
    _home_directory as _home_directory,
)
from .local_ledger import (
    default_local_session_root as default_local_session_root,
)
from .local_ledger import (
    resolve_local_session_ledger as resolve_local_session_ledger,
)
from .record import (
    _STARTUP_CRASH_INITIAL_BLOCK_IDS as _STARTUP_CRASH_INITIAL_BLOCK_IDS,
)
from .record import (
    SessionIdentity as SessionIdentity,
)
from .record import (
    SessionRecord as SessionRecord,
)
from .record import (
    _reserve_publication_staging as _reserve_publication_staging,
)
from .record import (
    _safe_ledger_name as _safe_ledger_name,
)
from .record import (
    _trusted_evidence_resolver as _trusted_evidence_resolver,
)
from .record import (
    assessment_queue_manifest_capacity as assessment_queue_manifest_capacity,
)
from .record import (
    checkpoint_baseline_capacity as checkpoint_baseline_capacity,
)
from .record import (
    failed_attempts_for_head as failed_attempts_for_head,
)
from .record import (
    has_irrecoverable_transaction_grant as has_irrecoverable_transaction_grant,
)
from .record import (
    has_unconsumed_irrecoverable_transaction_grant as has_unconsumed_irrecoverable_transaction_grant,
)
from .record import (
    has_unconsumed_successor_grant as has_unconsumed_successor_grant,
)
from .record import (
    is_startup_crash_predecessor as is_startup_crash_predecessor,
)
from .record import (
    read_session_baseline as read_session_baseline,
)
from .serialization import (
    _CONVERGENCE_HISTORY_STATES as _CONVERGENCE_HISTORY_STATES,
)
from .serialization import (
    _DATETIME_RE as _DATETIME_RE,
)
from .serialization import (
    _DIGEST_SHAPES as _DIGEST_SHAPES,
)
from .serialization import (
    _DISPOSITION_ACTIONS as _DISPOSITION_ACTIONS,
)
from .serialization import (
    _DISPOSITION_FINGERPRINT_RE as _DISPOSITION_FINGERPRINT_RE,
)
from .serialization import (
    _DISPOSITION_HEAD_RE as _DISPOSITION_HEAD_RE,
)
from .serialization import (
    _DISPOSITION_RESOLUTION_KINDS as _DISPOSITION_RESOLUTION_KINDS,
)
from .serialization import (
    _DISPOSITION_TARGET_KINDS as _DISPOSITION_TARGET_KINDS,
)
from .serialization import (
    _REPOSITORY_RE as _REPOSITORY_RE,
)
from .serialization import (
    _RESERVATION_ID_RE as _RESERVATION_ID_RE,
)
from .serialization import (
    _SHA256 as _SHA256,
)
from .serialization import (
    DEFAULT_SESSION_TTL as DEFAULT_SESSION_TTL,
)
from .serialization import (
    LOAD_STATUSES as LOAD_STATUSES,
)
from .serialization import (
    MAX_ASSESSMENT_QUEUE_ROOT_BYTES as MAX_ASSESSMENT_QUEUE_ROOT_BYTES,
)
from .serialization import (
    MAX_ASSESSMENT_QUEUE_SUMMARY_BYTES as MAX_ASSESSMENT_QUEUE_SUMMARY_BYTES,
)
from .serialization import (
    MAX_CONVERGENCE_HISTORY_BYTES as MAX_CONVERGENCE_HISTORY_BYTES,
)
from .serialization import (
    MAX_CONVERGENCE_PROGRESS_ENTRIES as MAX_CONVERGENCE_PROGRESS_ENTRIES,
)
from .serialization import (
    MAX_DISPOSITION_ACTOR_BYTES as MAX_DISPOSITION_ACTOR_BYTES,
)
from .serialization import (
    MAX_DISPOSITION_BYTES as MAX_DISPOSITION_BYTES,
)
from .serialization import (
    MAX_DISPOSITION_ITEMS as MAX_DISPOSITION_ITEMS,
)
from .serialization import (
    MAX_DISPOSITION_REASON_BYTES as MAX_DISPOSITION_REASON_BYTES,
)
from .serialization import (
    MAX_DISPOSITIONS_PER_HEAD as MAX_DISPOSITIONS_PER_HEAD,
)
from .serialization import (
    MAX_DURABLE_BLOCKER_COUNT as MAX_DURABLE_BLOCKER_COUNT,
)
from .serialization import (
    MAX_GENERATION as MAX_GENERATION,
)
from .serialization import (
    MAX_SESSION_COMMENT_BYTES as MAX_SESSION_COMMENT_BYTES,
)
from .serialization import (
    MAX_SESSION_RECORD_BYTES as MAX_SESSION_RECORD_BYTES,
)
from .serialization import (
    MAX_SESSION_TTL as MAX_SESSION_TTL,
)
from .serialization import (
    MAX_STORED_CONTINUATION_GRANTS as MAX_STORED_CONTINUATION_GRANTS,
)
from .serialization import (
    MAX_STORED_DISPOSITIONS as MAX_STORED_DISPOSITIONS,
)
from .serialization import (
    MAX_UNHEADED_DISPOSITIONS as MAX_UNHEADED_DISPOSITIONS,
)
from .serialization import (
    MIN_SESSION_TTL as MIN_SESSION_TTL,
)
from .serialization import (
    PUBLIC_SCHEMA_VERSION as PUBLIC_SCHEMA_VERSION,
)
from .serialization import (
    RESERVATION_SLOTS as RESERVATION_SLOTS,
)
from .serialization import (
    SESSION_LEDGER_ENV as SESSION_LEDGER_ENV,
)
from .serialization import (
    SESSION_SHA256_PATTERN as SESSION_SHA256_PATTERN,
)
from .serialization import (
    SessionLoadError as SessionLoadError,
)
from .serialization import (
    SessionLoadReason as SessionLoadReason,
)
from .serialization import (
    _aware_now as _aware_now,
)
from .serialization import (
    _copied_convergence_history as _copied_convergence_history,
)
from .serialization import (
    _digest_payload as _digest_payload,
)
from .serialization import (
    _format_datetime as _format_datetime,
)
from .serialization import (
    _operator_paused as _operator_paused,
)
from .serialization import (
    _parse_aware_datetime as _parse_aware_datetime,
)
from .serialization import (
    _require_bool as _require_bool,
)
from .serialization import (
    _require_bounded_int as _require_bounded_int,
)
from .serialization import (
    _reservation_id as _reservation_id,
)
from .serialization import (
    _stored_api_accounting as _stored_api_accounting,
)
from .serialization import (
    _stored_assessment_queue as _stored_assessment_queue,
)
from .serialization import (
    _stored_continuation_grants as _stored_continuation_grants,
)
from .serialization import (
    _stored_convergence_history as _stored_convergence_history,
)
from .serialization import (
    _stored_dispositions as _stored_dispositions,
)
from .serialization import (
    _stored_reservation_owner as _stored_reservation_owner,
)
from .serialization import (
    _validate_convergence_history_baseline as _validate_convergence_history_baseline,
)
from .serialization import (
    blocker_set_digest as blocker_set_digest,
)
from .serialization import (
    convergence_progress_blocker_markers as convergence_progress_blocker_markers,
)
from .serialization import (
    convergence_progress_blocker_sets as convergence_progress_blocker_sets,
)
from .serialization import (
    disposition_array_bytes as disposition_array_bytes,
)
from .serialization import (
    migrate_session_document as migrate_session_document,
)
from .transactions import (
    PreparedSessionRound as PreparedSessionRound,
)
from .transactions import (
    SessionLedger as SessionLedger,
)
from .transactions import (
    SessionLoadResult as SessionLoadResult,
)
from .transactions import (
    _admitted_blocker_progress_mutation as _admitted_blocker_progress_mutation,
)
from .transactions import (
    _apply_slot as _apply_slot,
)
from .transactions import (
    _checkpoint_transaction_record as _checkpoint_transaction_record,
)
from .transactions import (
    _expected_after_slot as _expected_after_slot,
)
from .transactions import (
    _failed_attempt_scope as _failed_attempt_scope,
)
from .transactions import (
    _next_generation as _next_generation,
)
from .transactions import (
    _publication_state_mutation as _publication_state_mutation,
)
from .transactions import (
    admission_diagnostic as admission_diagnostic,
)
from .transactions import (
    checkpoint_review_analysis as checkpoint_review_analysis,
)
from .transactions import (
    complete_review_publication as complete_review_publication,
)
from .transactions import (
    complete_session_round as complete_session_round,
)
from .transactions import (
    grant_successor_continuation as grant_successor_continuation,
)
from .transactions import (
    load_review_transaction_for_publication as load_review_transaction_for_publication,
)
from .transactions import (
    load_session_status as load_session_status,
)
from .transactions import (
    mark_review_publication_unconfirmed as mark_review_publication_unconfirmed,
)
from .transactions import (
    mutate_abort as mutate_abort,
)
from .transactions import (
    mutate_commit as mutate_commit,
)
from .transactions import (
    mutate_reserved as mutate_reserved,
)
from .transactions import (
    next_session_generation as next_session_generation,
)
from .transactions import (
    prepare_review_transaction as prepare_review_transaction,
)
from .transactions import (
    prepare_session_round as prepare_session_round,
)
from .transactions import (
    reclaim_abandoned_review_transaction as reclaim_abandoned_review_transaction,
)
from .transactions import (
    record_admitted_blocker_progress as record_admitted_blocker_progress,
)
from .transactions import (
    record_session_failed_attempt as record_session_failed_attempt,
)
from .transactions import (
    review_analysis_checkpoint_eligible as review_analysis_checkpoint_eligible,
)
from .transactions import (
    session_reservation_id as session_reservation_id,
)
from .transactions import (
    should_skip_automation as should_skip_automation,
)
from .transactions import (
    suppress_review_publication as suppress_review_publication,
)
from .transactions import (
    transition_irrecoverable_transaction as transition_irrecoverable_transaction,
)

_install_reservation_fusion(globals())
del _install_reservation_fusion

from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402, I001

_seal_original_source()
