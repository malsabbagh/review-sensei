"""ReviewSensei v6 opt-in pilot runner wiring coordinator, dual-credential client, and recovery engine."""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import re
import sys
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import cache, partial
from pathlib import Path
from typing import Any, BinaryIO, Literal, NoReturn
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, urlopen

from review_sensei.configuration import ProductConfiguration, default_configuration
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.outbound_privacy import refuse_opaque_outbound
from review_sensei.sanitization import sanitization_scope

from . import consumer_approval
from .errors import (
    GitHubHTTPRateLimitError,
    GitHubHTTPTransientError,
    GitHubResponseTooLargeError,
)
from .http import _header_value
from .v6_autofix_ingress import refuse_reserved
from .v6_coordinator_client import (
    COORDINATOR_STATES,
    DEFAULT_COORDINATOR_BASE_URL,
    V6CoordinatorClient,
    V6CoordinatorError,
    V6LeaseGrant,
    V6LeaseStateTransition,
)
from .v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)
from .v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    V6ReadOnlyAnalysisStage,
    _load_trusted_configuration,
    _resolve_trusted_v6_stages,
    analyze_v6_context,
    compute_trusted_policy_and_config_digests,
    filtered_hosted_environ,
    prepare_v6_fresh_analysis_context,
    run_v6_fresh_pr_analysis,
    verify_live_pr_head,
)
from .v6_hosted_routing import bind_routes, verify_workflow_plan
from .v6_maintainer_commands import (
    V6MaintainerState,
    execute_v6_maintainer_command,
    format_maintainer_state_comment,
    load_v6_maintainer_state,
    read_maintainer_surface,
    record_reassessed_human_fingerprints,
)
from .v6_mention_hold_recovery import reconcile_zero_call_mention_binding_hold
from .v6_pagination import NoProgressGuard
from .v6_post_delivery import (
    V6ApprovalWriter,
    V6ReviewBinding,
    _live_settlement_scope,
    finding_review_requests_changes,
    load_latest_v6_review_envelope,
    run_v6_post_delivery,
)
from .v6_provider_pricing import ProviderRateTable
from .v6_reassessment_parts import PartJournal
from .v6_recovery_engine import (
    DEFAULT_CLOCK_MARGIN_MS,
    DEFAULT_MUTATION_SANITY_MAX_WRITES,
    ZERO_CALL_MENTION_HOLD_REASON_CODES,
    MutationSanityBound,
    RecoveryCompleted,
    RecoveryHold,
    RecoveryOutcome,
    RecoveryPaused,
    RecoveryRequest,
    StaleWriterOwnershipError,
    TakeoverReconciliationResult,
    V6RecoveryEngine,
    _AmbiguousWriteOutcomeError,
    _inline_reply_matches_intent,
    _mention_effect_matches,
    _native_review_writer,
    _ThrottlePausedSignal,
    _UnconfirmedLedgerRecord,
    render_v6_hold_summary,
    write_v6_step_summary,
)
from .v6_recovery_ledger import (
    PREPLAN_HOLD_REASONS,
    CompletionReceiptRecord,
    GitHubThrottleCheckpoint,
    MaintainerStateRecord,
    OwnerMarkerRecord,
    WriteIntentRecord,
    WriterOwnershipProof,
    canonical_sha256,
    canonical_sha256_bytes,
    effect_tag,
    extract_v6_record_markers,
    reconcile_immutable_records,
    record_to_dict,
    redact_secrets,
    verify_app_authored_record,
)
from .v6_review_presentation import github_review_body
from .v6_review_reads import RAW_BLOB_MEDIA, ReviewJSONReader, read_git_blob
from .v6_throttle_resume import (
    ThrottleLedger,
    ThrottleRerunTarget,
    throttle_rerun_target,
    within_workflow_window,
    workflow_wait_seconds,
)
from .v6_transport import (
    CredentialQuotaTracker,
    DualCredentialGitHubClient,
    DualCredentialTransport,
    evaluate_throttle_wait,
    on_github_wake_throttle,
)
from .v6_workflow_event import (
    COMMENT_EVENTS,
    EVENT_READ_ATTEMPTS,
    WorkflowOperation,
    _NoRedirect,
    analyze_mention,
    read_event_payload,
    read_workflow_event,
)

_SHA1_40_RE = re.compile(r"^[0-9a-f]{40}$")
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_MENTION_EFFECT_RE = re.compile(
    r"^v6:[1-9][0-9]*:[1-9][0-9]*:(issue_reply|inline_reply):([1-9][0-9]*)$"
)
_MAX_GITHUB_BODY_BYTES = 512 * 1024


def _iso_utc_from_ms(epoch_ms: int) -> str:
    return datetime.fromtimestamp(epoch_ms / 1000.0, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _resolve_current_scope(
    config: V6PilotRunConfig,
    effective_configuration: Any | None = None,
) -> tuple[Any, str | None, str | None, dict[str, str | None]]:
    """Resolve trusted configuration, policy/config digests, and base SHA once."""
    resolved_policy_digest = config.policy_digest
    resolved_config_digest = config.configuration_digest
    hosted_env = filtered_hosted_environ()
    if effective_configuration is None:
        effective_configuration = (
            _load_trusted_configuration(config.policy_root)
            if config.policy_root is not None
            else default_configuration()
        )
    if (
        resolved_policy_digest is None or resolved_config_digest is None
    ) and config.policy_root is not None:
        computed_pol, computed_cfg = compute_trusted_policy_and_config_digests(
            effective_configuration,
            provider_name=config.provider,
            model_name=config.model,
            base_url=config.provider_base_url,
            allow_custom_endpoint=config.allow_custom_endpoint,
            environ=hosted_env,
            policy_root=config.policy_root,
        )
        resolved_policy_digest = resolved_policy_digest or computed_pol
        resolved_config_digest = resolved_config_digest or computed_cfg
    elif resolved_policy_digest is None and resolved_config_digest is None:
        computed_pol, computed_cfg = compute_trusted_policy_and_config_digests(
            effective_configuration,
            provider_name=config.provider,
            model_name=config.model,
            base_url=config.provider_base_url,
            allow_custom_endpoint=config.allow_custom_endpoint,
            environ=hosted_env,
            policy_root=config.policy_root,
        )
        resolved_policy_digest = computed_pol
        resolved_config_digest = computed_cfg
    effective_base_sha = (
        config.workflow_operation.base_sha
        if config.workflow_operation is not None
        and config.workflow_operation.base_sha is not None
        else config.base_sha
    )
    return (
        effective_configuration,
        resolved_policy_digest,
        resolved_config_digest,
        {
            "base_sha": effective_base_sha,
            "policy_digest": resolved_policy_digest,
            "configuration_digest": resolved_config_digest,
        },
    )


def _app_id_from_slot_key(slot_key: str) -> int | None:
    """Extract positive GitHub App ID from canonical ``v6-pr:<host>:<app_id>:...`` key."""

    parts = slot_key.split(":")
    if len(parts) == 6 and parts[0] == "v6-pr" and parts[2].isdigit():
        parsed = int(parts[2])
        return parsed if parsed > 0 else None
    return None


def default_v6_operation_id(
    *,
    repository_id: int,
    pull_request: int,
    head_sha: str,
    effect_kind: str = "pr_review_publish",
) -> str:
    """Return a stable, rerun-invariant v6 operation identifier for one PR head."""

    return f"v6:{repository_id}:{pull_request}:{head_sha[:12]}:{effect_kind}"


def _build_initial_result_loader(
    config: V6PilotRunConfig,
    *,
    workflow_token_transport: DualCredentialTransport | None = None,
    is_ghec: bool = False,
    clock: Callable[[], float] = time.time,
) -> Callable[[], tuple[Sequence[Mapping[str, Any]], Sequence[str]]] | None:
    """Return a lazy initial findings loader without touching disk or models unless invoked."""

    if config.initial_result_loader is not None:
        return config.initial_result_loader
    if config.initial_findings_path is not None:
        findings_path = config.initial_findings_path

        def _load() -> tuple[Sequence[Mapping[str, Any]], Sequence[str]]:
            raw = json.loads(findings_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                findings_raw: Any = raw
                digests_raw: Any = ()
            elif isinstance(raw, Mapping):
                findings_raw = raw.get("findings", ())
                digests_raw = raw.get("required_evidence_digests", ())
            else:
                raise ReviewInputError(
                    "initial findings JSON must be an object or list",
                    diagnostic="v6_invalid_initial_findings",
                )
            if (
                not isinstance(findings_raw, Sequence)
                or isinstance(findings_raw, (str, bytes, bytearray))
                or not all(isinstance(entry, Mapping) for entry in findings_raw)
            ):
                raise ReviewInputError(
                    "initial findings entries must be JSON objects",
                    diagnostic="v6_invalid_initial_findings",
                )
            if (
                not isinstance(digests_raw, Sequence)
                or isinstance(digests_raw, (str, bytes, bytearray))
                or not all(
                    isinstance(item, str) and item.strip() for item in digests_raw
                )
            ):
                raise ReviewInputError(
                    "required_evidence_digests must be non-empty strings",
                    diagnostic="v6_invalid_initial_findings",
                )
            return tuple(dict(entry) for entry in findings_raw), tuple(digests_raw)

        return _load

    if config.analyze_fresh_pr:
        if workflow_token_transport is None:
            raise ReviewInputError(
                "workflow_token_transport is required for fresh PR analysis",
                diagnostic="v6_missing_github_token",
            )

        def _analyze() -> tuple[Sequence[Mapping[str, Any]], Sequence[str]]:
            return run_v6_fresh_pr_analysis(
                owner=config.owner,
                repo=config.repo,
                repository_id=config.repository_id,
                pull_request=config.pull_request,
                head_sha=config.head_sha,
                workflow_token_transport=workflow_token_transport,
                event=config.event,
                visibility=config.visibility,
                granted_scopes=config.granted_scopes,
                policy_root=config.policy_root,
                policy_commit=config.policy_commit,
                provider=config.provider,
                model=config.model,
                provider_base_url=config.provider_base_url,
                allow_custom_endpoint=config.allow_custom_endpoint,
                is_ghec=is_ghec,
                expected_app_id=config.expected_app_id
                or _app_id_from_slot_key(config.slot_key or ""),
                expected_bot_login=config.expected_bot_login,
                expected_bot_user_id=config.expected_bot_user_id,
                clock=clock,
            )

        return _analyze

    return None


def _build_fresh_analysis_context_loader(
    config: V6PilotRunConfig,
    *,
    workflow_token_transport: DualCredentialTransport | None = None,
    is_ghec: bool = False,
    clock: Callable[[], float] = time.time,
    on_stage: Callable[[V6ReadOnlyAnalysisStage], None] | None = None,
    include_prior_findings: bool = True,
) -> Callable[[], V6FreshAnalysisContext] | None:
    """Return a lazy restartable batch context builder when fresh PR analysis is active."""

    if config.fresh_analysis_context_loader is not None:
        if (
            config.initial_result_loader is not None
            or config.initial_findings_path is not None
        ):
            raise ReviewInputError(
                "fresh_analysis_context_loader cannot be combined with initial_result_loader or initial_findings_path",
                diagnostic="v6_conflicting_analysis_config",
            )
        return config.fresh_analysis_context_loader
    if (
        not config.analyze_fresh_pr
        or config.initial_result_loader is not None
        or config.initial_findings_path is not None
    ):
        return None
    if workflow_token_transport is None:
        raise ReviewInputError(
            "workflow_token_transport is required for fresh PR analysis",
            diagnostic="v6_missing_github_token",
        )

    def _prepare() -> V6FreshAnalysisContext:
        return prepare_v6_fresh_analysis_context(
            owner=config.owner,
            repo=config.repo,
            repository_id=config.repository_id,
            pull_request=config.pull_request,
            head_sha=config.head_sha,
            workflow_token_transport=workflow_token_transport,
            event=config.event,
            visibility=config.visibility,
            granted_scopes=config.granted_scopes,
            policy_root=config.policy_root,
            policy_commit=config.policy_commit,
            provider=config.provider,
            model=config.model,
            provider_base_url=config.provider_base_url,
            allow_custom_endpoint=config.allow_custom_endpoint,
            is_ghec=is_ghec,
            expected_app_id=config.expected_app_id
            or _app_id_from_slot_key(config.slot_key or ""),
            expected_bot_login=config.expected_bot_login,
            expected_bot_user_id=config.expected_bot_user_id,
            clock=clock,
            on_stage=on_stage,
            include_prior_findings=include_prior_findings,
        )

    return _prepare


class _FailClosedReadOnlyAppTransport:
    """Stub broker transport used during read-only pre-lease reconciliation."""

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, Mapping[str, str], Any]:
        raise StaleWriterOwnershipError(
            f"refusing App call {method} {path} without an active coordinator write lease",
            diagnostic="v6_no_active_write_lease",
        )


class UrllibGitHubTransport:
    """Bounded urllib-backed ``DualCredentialTransport`` redacting bearer credentials."""

    def __init__(
        self,
        *,
        token: str,
        api_url: str = "https://api.github.com",
        opener: Callable[..., Any] = urlopen,
        timeout_seconds: float = 30.0,
    ) -> None:
        if not isinstance(token, str) or not token.strip():
            raise ReviewInputError(
                "GitHub transport token must be non-empty",
                diagnostic="v6_missing_github_token",
            )
        self._token = token.strip()
        self.api_url = api_url.rstrip("/")
        self.opener = opener
        self.timeout_seconds = float(timeout_seconds)
        self.review_reader = ReviewJSONReader()

    def request_review_input(
        self, endpoint_id: str, method: str, path: str, **kwargs: Any
    ) -> tuple[int, Mapping[str, str], Any]:
        """Called after the credential matrix authorizes a workflow-token read."""
        return self.request(method, path, review_endpoint=endpoint_id, **kwargs)

    def _read_review_input(
        self, response: BinaryIO, headers: Mapping[str, str], blob_sha: str | None
    ) -> Any:
        encoding = _header_value(headers, "Content-Encoding")
        if encoding is not None and encoding.strip().lower() != "identity":
            raise ReviewInputError(
                "GitHub returned an unexpected content encoding for an identity request",
                diagnostic="v6_github_response_encoding",
            )
        length = _header_value(headers, "Content-Length")
        if blob_sha is not None:
            # Raw Git blobs can contain any media type. Their Git object ID
            # authenticates the exact representation before any text is used.
            return read_git_blob(response, length, blob_sha)
        media = (
            (_header_value(headers, "Content-Type") or "")
            .partition(";")[0]
            .strip()
            .lower()
        )
        if media != "application/json" and not (
            media.startswith("application/")
            and media.endswith("+json")
            and media != RAW_BLOB_MEDIA
        ):
            raise ReviewInputError(
                "GitHub returned a non-JSON media type for a JSON review input",
                diagnostic="v6_github_response_media_type",
            )
        return self.review_reader.read(response, length)

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
        review_endpoint: str | None = None,
    ) -> tuple[int, Mapping[str, str], Any]:
        if not isinstance(path, str) or not path.startswith("/") or "\n" in path:
            raise ReviewInputError(
                f"invalid GitHub API path {path!r}", diagnostic="v6_invalid_path"
            )
        req_headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "User-Agent": "ReviewSensei-GitHub-App/1.0 (+https://reviewsensei.dev)",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if headers:
            for k, v in headers.items():
                if k.lower() != "authorization":
                    req_headers[k] = v
        payload_bytes: bytes | None = None
        if body is not None:
            payload_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        request = Request(
            f"{self.api_url}{path}",
            data=payload_bytes,
            headers=req_headers,
            method=method,
        )
        # Compare (JSON or raw diff) is an optional bounded fast path. A size
        # refusal there takes the merge-base and tree-walk path.
        stream_input = review_endpoint is not None and review_endpoint not in (
            "pr_compare",
            "pr_diff",
        )
        accept_header = (request.get_header("Accept") or "").lower()
        blob_sha = None
        if stream_input:
            request.add_header("Accept-Encoding", "identity")
            if review_endpoint == "git_blob" and accept_header == RAW_BLOB_MEDIA:
                blob_sha = urlsplit(path).path.rsplit("/", 1)[-1]
                if _SHA1_40_RE.fullmatch(blob_sha) is None:
                    raise ReviewInputError(
                        "raw Git blob reads require a full object ID",
                        diagnostic="v6_invalid_blob_sha",
                    )
        effective_timeout = (
            self.timeout_seconds
            if timeout_seconds is None
            else min(self.timeout_seconds, float(timeout_seconds))
        )
        try:
            with self.opener(request, timeout=effective_timeout) as response:
                status = int(getattr(response, "status", 200))
                resp_headers = (
                    dict(response.headers.items())
                    if getattr(response, "headers", None) is not None
                    else {}
                )
                if stream_input and status == 200:
                    return (
                        status,
                        resp_headers,
                        self._read_review_input(response, resp_headers, blob_sha),
                    )
                if stream_input and 200 <= status < 300:
                    # An accepted, empty or partial response supplies no review evidence.
                    return status, resp_headers, None
                raw = response.read(_MAX_GITHUB_BODY_BYTES + 1)
                if len(raw) > _MAX_GITHUB_BODY_BYTES:
                    raise GitHubResponseTooLargeError(
                        "GitHub response body exceeds maximum size",
                        diagnostic="v6_response_too_large",
                    )
                text = bytes(raw).decode("utf-8", errors="strict") if raw else ""
                content_type = str(
                    resp_headers.get("Content-Type")
                    or resp_headers.get("content-type")
                    or ""
                ).lower()
                if "v3.diff" in accept_header and "json" not in content_type:
                    parsed: Any = text
                else:
                    parsed = json.loads(text) if text else None
                return status, resp_headers, parsed
        except HTTPError as exc:
            err_headers = dict(exc.headers.items()) if exc.headers is not None else {}
            parsed_err: Any = None
            try:
                raw_err = exc.read(_MAX_GITHUB_BODY_BYTES + 1)
                if raw_err:
                    parsed_err = json.loads(
                        bytes(raw_err).decode("utf-8", errors="replace")
                    )
            except Exception:
                parsed_err = None
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            return exc.code, err_headers, parsed_err
        except (URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise GitHubHTTPTransientError(
                redact_secrets(f"GitHub HTTP request failed ({type(exc).__name__})")
            ) from exc


@dataclass(frozen=True)
class V6PilotRunConfig:
    """Configuration for one v6 pilot runner execution."""

    owner: str
    repo: str
    repository_id: int
    pull_request: int
    head_sha: str
    operation_id: str
    event: GitHubEventKind = GitHubEventKind.PULL_REQUEST
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC
    granted_scopes: Collection[str] = WORKFLOW_READ_ONLY_SCOPES
    capabilities: Sequence[str] | Mapping[str, str] = ("review_publish",)
    run_id: int = 1
    run_attempt: int = 1
    workflow_sha: str = "0" * 40
    host: str = "github.com"
    slot_key: str | None = None
    expected_app_id: int | None = None
    expected_bot_login: str | None = None
    expected_bot_user_id: int | None = None
    effect_kind: str = "pr_review_publish"
    effect_endpoint_id: str = "pr_review_publish"
    effect_path: str | None = None
    observed_evidence_digests: tuple[str, ...] | None = None
    require_published_verdict: bool = False
    affirmative_non_submission: bool = False
    graphql_query: str | None = None
    mac_verifier: Callable[[OwnerMarkerRecord], bool] | None = None
    step_summary_sink: Callable[[str], None] | Path | None = None
    outcome_path: Path | None = None
    clock_margin_ms: int = DEFAULT_CLOCK_MARGIN_MS
    initial_findings_path: Path | None = None
    initial_result_loader: (
        Callable[[], tuple[Sequence[Mapping[str, Any]], Sequence[str]]] | None
    ) = None
    part_result_loader: (
        Callable[[PartJournal], tuple[Sequence[Mapping[str, Any]], Sequence[str]]]
        | None
    ) = None
    analyze_fresh_pr: bool = False
    workflow_operation: WorkflowOperation | None = None
    policy_root: Path | None = None
    provider: str | None = None
    model: str | None = None
    provider_base_url: str | None = None
    allow_custom_endpoint: bool = False
    pre_publish_head_verifier: Callable[[], Any] | None = None
    base_sha: str | None = None
    policy_digest: str | None = None
    configuration_digest: str | None = None
    fresh_analysis_context_loader: Callable[[], V6FreshAnalysisContext] | None = None
    source_comment_id: int | None = None
    source_kind: str | None = None
    review_remaining: bool = False
    policy_commit: str | None = None
    delivery_integrity_contract: Mapping[str, Any] | None = None
    delivery_integrity_repo_path: Path | None = None
    delivery_integrity_use_github_api: bool = False
    delivery_integrity_claims: Sequence[Mapping[str, Any]] = ()
    delivery_integrity_ci_receipts: Sequence[Mapping[str, Any]] = ()
    delivery_integrity_qa_receipts: Sequence[Mapping[str, Any]] = ()
    delivery_integrity_pstack_receipts: Sequence[Mapping[str, Any]] = ()
    delivery_integrity_include_working_tree: bool = False
    sensei_dir: Path | None = None
    workspace_id: str | None = None
    correlation_id: str | None = None
    story_id: str | None = None
    provider_rates: ProviderRateTable | None = None
    usage_caller_allowance: Callable[[], int] | None = None


def _historical_remaining_dispositions(
    config: V6PilotRunConfig,
    state: V6MaintainerState | None,
    *,
    eligible: bool,
) -> frozenset[str]:
    """Only a new verified exact-head comment may open a separate base-only window."""
    op = config.workflow_operation
    if (
        not eligible
        or state is None
        or state.paused
        or state.head_sha != config.head_sha
        or config.event != GitHubEventKind.ISSUE_COMMENT
        or config.run_attempt != 1
        or op is None
        or op.operation != "review"
        or not op.review_remaining
        or op.full_rescan
        or op.head_sha != config.head_sha
        or type(op.source_id) is not int
        or op.source_id <= 0
        or config.operation_id
        != f"v6:{config.repository_id}:{config.pull_request}:rescan:{op.source_id}"
    ):
        return frozenset()
    return state.disposed_fingerprints_for_head(config.head_sha)


def _is_command_operation(config: V6PilotRunConfig) -> bool:
    """Return True when the config targets a PR-resident maintainer command."""

    if config.workflow_operation is not None:
        return config.workflow_operation.operation == "command"
    return config.effect_kind == "command" or config.effect_endpoint_id == "command"


def _extract_reassessment_cleared_fingerprints(
    published_payloads: Sequence[Mapping[str, Any]],
    *,
    head_sha: str,
) -> tuple[str, ...]:
    """Extract non-empty ADR 0061 ``reassessment.cleared_fingerprints`` from mention payloads."""

    if len(published_payloads) != 1 or not isinstance(published_payloads[0], Mapping):
        return ()
    entry = published_payloads[0]
    if entry.get("schema") != "reviewsensei:v6:mention-reply:v1":
        return ()
    reassessment = entry.get("reassessment")
    if not isinstance(reassessment, Mapping):
        return ()
    reassess_head = reassessment.get("head_sha")
    if reassess_head is not None and reassess_head != head_sha:
        return ()
    raw_cleared = reassessment.get("cleared_fingerprints")
    if not isinstance(raw_cleared, Sequence) or isinstance(
        raw_cleared, (str, bytes, bytearray)
    ):
        return ()
    cleared: list[str] = []
    for item in raw_cleared:
        if isinstance(item, str):
            norm = item.strip().lower()
            if norm and norm not in cleared:
                cleared.append(norm)
    return tuple(cleared)


def _is_reply_operation(config: V6PilotRunConfig) -> bool:
    """Return True only for conversational mention-reply operations (not rescans)."""

    if config.workflow_operation is not None:
        return config.workflow_operation.operation in {"issue_reply", "inline_reply"}
    if config.effect_kind in {"issue_reply", "inline_reply"}:
        return True
    if config.effect_endpoint_id in {"issue_reply", "inline_reply"}:
        return True
    return _MENTION_EFFECT_RE.fullmatch(config.operation_id) is not None


def _mention_reaction_target(config: V6PilotRunConfig) -> tuple[int, str] | None:
    """Return ``(source_comment_id, source_kind)`` for reply operations when known."""

    if not _is_reply_operation(config):
        return None
    if (
        type(config.source_comment_id) is int
        and config.source_comment_id > 0
        and config.source_kind in {"issue", "inline"}
    ):
        return config.source_comment_id, config.source_kind
    op = config.workflow_operation
    if (
        op is not None
        and op.operation in {"issue_reply", "inline_reply"}
        and type(op.source_id) is int
        and op.source_id > 0
    ):
        kind = "inline" if op.operation == "inline_reply" else "issue"
        return op.source_id, kind
    match = _MENTION_EFFECT_RE.fullmatch(config.operation_id)
    if match is not None:
        kind = "inline" if match.group(1) == "inline_reply" else "issue"
        return int(match.group(2)), kind
    return None


def _is_valid_call_report_value(value: Any) -> bool:
    return (type(value) is str and value == "unknown") or (
        type(value) is int and value >= 0
    )


def _format_operation_calls(
    total: int | None,
    unknown: bool,
    *,
    fallback: int | Literal["unknown"],
) -> int | Literal["unknown"]:
    if unknown:
        return "unknown"
    if type(total) is int and total >= 0:
        return total
    return fallback


@dataclass(frozen=True)
class V6PilotRunOutcome:
    """Structured outcome returned by :class:`V6PilotRunner`."""

    status: str
    slot_key: str | None = None
    coordinator_state: str | None = None
    generation: int | None = None
    lease_epoch: int | None = None
    recovery_outcome: RecoveryOutcome | None = None
    takeover_reconciliation: TakeoverReconciliationResult | None = None
    diagnostic: str | None = None
    lease_released: bool = False
    model_calls_started: int | Literal["unknown"] = 0
    operation_model_calls_total: int | Literal["unknown"] | None = None
    check_run_id: int | None = None
    check_conclusion: str | None = None
    approval_review_id: int | None = None
    resolved_thread_ids: tuple[str, ...] = ()
    post_delivery_diagnostics: tuple[str, ...] = ()
    analyzed_head_sha: str | None = None
    published_review_verdict: int | None = None
    workflow_resume_attempted: bool = False
    throttle_rerun: ThrottleRerunTarget | None = None
    delivery_integrity: Mapping[str, Any] | None = None
    _details: Mapping[str, Any] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not _is_valid_call_report_value(self.model_calls_started):
            raise ValueError(
                "V6PilotRunOutcome model_calls_started must be 'unknown' or integer >= 0"
            )
        if self.operation_model_calls_total is None:
            object.__setattr__(
                self, "operation_model_calls_total", self.model_calls_started
            )
        elif not _is_valid_call_report_value(self.operation_model_calls_total):
            raise ValueError(
                "V6PilotRunOutcome operation_model_calls_total must be None, 'unknown', or integer >= 0"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize a secret-redacted outcome dictionary."""

        payload: dict[str, Any] = {
            "protocol": "v6",
            "status": self.status,
            "slot_key": self.slot_key,
            "coordinator_state": self.coordinator_state,
            "generation": self.generation,
            "lease_epoch": self.lease_epoch,
            "diagnostic": (
                redact_secrets(self.diagnostic)
                if isinstance(self.diagnostic, str)
                else None
            ),
            "lease_released": self.lease_released,
            "model_calls_started": self.model_calls_started,
            "operation_model_calls_total": self.operation_model_calls_total,
        }
        if isinstance(self.recovery_outcome, RecoveryCompleted):
            payload["github_effect_id"] = self.recovery_outcome.github_effect_id
            payload["reconciled_from_existing_effect"] = (
                self.recovery_outcome.reconciled_from_existing_effect
            )
            payload["reconciled_after_lost_write"] = (
                self.recovery_outcome.reconciled_after_lost_write
            )
            payload["receipt_record_id"] = self.recovery_outcome.receipt.record_id
        elif isinstance(self.recovery_outcome, RecoveryHold):
            payload["blocker"] = redact_secrets(self.recovery_outcome.blocker)
            payload["missing_evidence"] = [
                redact_secrets(item) for item in self.recovery_outcome.missing_evidence
            ]
            if self.recovery_outcome.non_submission_proof_comment_id is not None:
                payload["non_submission_proof_comment_id"] = (
                    self.recovery_outcome.non_submission_proof_comment_id
                )
        elif isinstance(self.recovery_outcome, RecoveryPaused):
            payload["resume_after_epoch"] = self.recovery_outcome.resume_after_epoch
            payload["rerun_command"] = (
                None
                if self.recovery_outcome.github_throttled
                else self.recovery_outcome.rerun_command
            )
        if self.throttle_rerun is not None:
            payload["throttle_rerun"] = {
                "run_url": self.throttle_rerun.run_url,
                "eligible_at_utc": self.throttle_rerun.eligible_at_utc,
            }
        if self.workflow_resume_attempted:
            payload["workflow_resume_attempted"] = True
        if self.check_run_id is not None:
            payload["check_run_id"] = self.check_run_id
        if self.published_review_verdict is not None:
            payload["published_review_verdict"] = self.published_review_verdict
        if self.check_conclusion is not None:
            payload["check_conclusion"] = self.check_conclusion
        if self.approval_review_id is not None:
            payload["approval_review_id"] = self.approval_review_id
        if self.resolved_thread_ids:
            payload["resolved_thread_ids"] = list(self.resolved_thread_ids)
        if self.post_delivery_diagnostics:
            payload["post_delivery_diagnostics"] = list(self.post_delivery_diagnostics)
        if self.analyzed_head_sha is not None:
            payload["analyzed_head_sha"] = self.analyzed_head_sha
        if self.delivery_integrity is not None:
            payload["delivery_integrity"] = dict(self.delivery_integrity)
        usage = (
            self.recovery_outcome.provider_usage
            if self.recovery_outcome is not None
            else None
        )
        if usage is None and self.takeover_reconciliation is not None:
            usage = self.takeover_reconciliation.provider_usage
        if usage is not None:
            payload["provider_usage"] = dict(usage)
        return payload

    def write(self, path: Path | None) -> None:
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )


_NON_PASSING_PAUSE_CHECK_CONCLUSIONS = frozenset(
    {"action_required", "failure", "timed_out", "cancelled"}
)


def _has_confirmed_non_passing_pause_check(outcome: V6PilotRunOutcome) -> bool:
    return (
        outcome.check_run_id is not None
        and outcome.check_conclusion in _NON_PASSING_PAUSE_CHECK_CONCLUSIONS
    )


class V6PilotRunner:
    """Coordinates v6 lease acquisition, takeover reconciliation, and PR recovery."""

    def __init__(
        self,
        *,
        coordinator: V6CoordinatorClient,
        workflow_token_transport: DualCredentialTransport,
        app_transport_factory: Callable[[V6LeaseGrant], DualCredentialTransport]
        | None = None,
        clock: Callable[[], float] = time.time,
        sleeper: Callable[[float], None] = time.sleep,
        broker_fence_verifier: Callable[[WriterOwnershipProof], Mapping[str, Any]]
        | None = None,
        is_ghec: bool = False,
        github_api_url: str = "https://api.github.com",
    ) -> None:
        self.coordinator = coordinator
        self.workflow_token_transport = workflow_token_transport
        self.app_transport_factory = app_transport_factory or (
            lambda grant: UrllibGitHubTransport(
                token=grant.token, api_url=github_api_url
            )
        )
        self.clock = clock
        self.sleeper = sleeper
        self.broker_fence_verifier = broker_fence_verifier
        self.is_ghec = is_ghec

    def _complete_reconcile_with_cursor_resume(
        self,
        *,
        slot_key: str,
        generation: int,
        reconciliation_outcome: str,
        reconciliation_evidence: Mapping[str, Any],
        anchor_comment_id: int | None = None,
        head_sha: str | None = None,
        max_continuations: int = 16,
        max_single_retry_after_seconds: float = 30.0,
        max_total_sleep_seconds: float = 90.0,
    ) -> V6LeaseStateTransition:
        """Complete Gate 2 reconciliation, resuming Worker-persisted scan cursors cleanly."""

        total_slept = 0.0
        prev_cursor: tuple[int, int] | None = None
        for attempt in range(max_continuations + 1):
            try:
                return self.coordinator.complete_reconcile(
                    slot_key=slot_key,
                    generation=generation,
                    reconciliation_outcome=reconciliation_outcome,
                    reconciliation_evidence=reconciliation_evidence,
                    anchor_comment_id=anchor_comment_id,
                    head_sha=head_sha,
                )
            except V6CoordinatorError as exc:
                slot_state = (
                    exc.slot_state.get("state")
                    if isinstance(exc.slot_state, Mapping)
                    else None
                )
                next_page = exc.reconcile_cursor_next_page
                page_size = exc.reconcile_cursor_page_size
                if (
                    exc.diagnostic != "v6_lease_reconciling"
                    or slot_state != "RECONCILING"
                    or next_page is None
                    or page_size is None
                    or attempt >= max_continuations
                ):
                    raise
                throttled_wait = (
                    exc.retry_after_ms is not None and exc.retry_after_ms > 0
                )
                if prev_cursor is not None:
                    prev_page_size, prev_next_page = prev_cursor
                    if page_size > prev_page_size:
                        raise
                    if page_size == prev_page_size and (
                        next_page < prev_next_page
                        or (next_page == prev_next_page and not throttled_wait)
                    ):
                        raise
                prev_cursor = (page_size, next_page)
                if throttled_wait:
                    assert exc.retry_after_ms is not None
                    wait_seconds = exc.retry_after_ms / 1000.0
                    if (
                        wait_seconds > max_single_retry_after_seconds
                        or total_slept + wait_seconds > max_total_sleep_seconds
                    ):
                        raise
                    self.sleeper(wait_seconds)
                    total_slept += wait_seconds
        raise AssertionError("unreachable")

    def _emit_hold_summary(
        self,
        config: V6PilotRunConfig,
        *,
        slot_key: str | None,
        blocker: str,
        missing_evidence: tuple[str, ...] = (),
        model_calls: int | Literal["unknown"] = 0,
    ) -> None:
        write_v6_step_summary(
            render_v6_hold_summary(
                operation_id=config.operation_id,
                blocker=blocker,
                missing_evidence=missing_evidence,
                slot_key=slot_key,
                repository=f"{config.owner}/{config.repo}",
                pull_request=config.pull_request,
                pr_head_sha=config.head_sha,
                model_calls=model_calls,
            ),
            sink=config.step_summary_sink,
        )

    def _write_outcome(
        self, config: V6PilotRunConfig, outcome: V6PilotRunOutcome
    ) -> V6PilotRunOutcome:
        paused = outcome.recovery_outcome
        if outcome.status == "paused" and isinstance(paused, RecoveryPaused):
            emitted_throttle_summary = False
            if paused.workflow_checkpoint is not None:
                target = throttle_rerun_target(
                    paused.workflow_checkpoint,
                    repository=f"{config.owner}/{config.repo}",
                )
                if target is not None:
                    outcome = replace(outcome, throttle_rerun=target)
                    write_v6_step_summary(
                        "### ReviewSensei: GitHub throttle\n\n"
                        + target.guidance()
                        + "\n",
                        sink=config.step_summary_sink,
                    )
                    emitted_throttle_summary = True
            if not emitted_throttle_summary:
                reason = paused.reason or "rate_limited"
                cred = (
                    f" (`{paused.throttled_credential}`)"
                    if paused.throttled_credential
                    else ""
                )
                resume_line = ""
                try:
                    if math.isfinite(paused.resume_after_epoch):
                        resume_iso = (
                            datetime.fromtimestamp(
                                paused.resume_after_epoch, tz=timezone.utc
                            )
                            .isoformat(timespec="seconds")
                            .replace("+00:00", "Z")
                        )
                        resume_line = (
                            f"Earliest retry: `{resume_iso}` "
                            f"(epoch `{int(paused.resume_after_epoch)}`).\n\n"
                        )
                except (OverflowError, OSError, ValueError):
                    resume_line = ""
                confirmed_pause_check = _has_confirmed_non_passing_pause_check(outcome)
                if confirmed_pause_check:
                    check_note = ""
                elif outcome.check_run_id is None:
                    check_note = (
                        "No ReviewSensei check run was published for this pause.\n\n"
                    )
                else:
                    check_note = (
                        "ReviewSensei could not confirm a non-passing check run "
                        "for this pause.\n\n"
                    )
                retry_instruction = (
                    "Wait until the retry window passes, then comment `@reviewsensei review`.\n"
                    if confirmed_pause_check
                    else (
                        "Wait until the retry window passes, then re-run failed jobs or "
                        "comment `@reviewsensei review`.\n"
                    )
                )
                write_v6_step_summary(
                    "### ReviewSensei: GitHub throttle\n\n"
                    f"Review paused before completion (`{reason}`){cred}.\n\n"
                    f"{resume_line}{check_note}"
                    f"{retry_instruction}",
                    sink=config.step_summary_sink,
                )
        if outcome.post_delivery_diagnostics:
            codes = ", ".join(f"`{code}`" for code in outcome.post_delivery_diagnostics)
            guidance = {
                "v6_finding_alias_unmatched": "A saved finding alias could not be matched to a retained finding by path, line, side and body.",
                "thread_resolution_instance_unverified": "A human-clearance thread on this head could not be matched to the individually assessed finding.",
                "thread_resolution_write_fence_unverified": "The current head and active writer could not be confirmed before resolving a prior finding. No resolution was sent for that thread.",
                "approval_blocking_thread_open": "Review the unresolved blocking App thread and its recorded finding.",
                "approval_human_thread_open": "An unresolved App thread needs a human decision.",
                "approval_thread_classification_unverified": "The original classification of an open App thread could not be verified.",
                "approval_write_outcome_unverified": "The approval write has no verified native receipt. Reconcile the recorded intent before any further write.",
                "v6_reassessment_target_unauthorized": "The reply was delivered, but repository write access for the targeted reassessment source could not be confirmed before activating clearance.",
                "v6_reassessment_target_result_unverified": "The reply was delivered, but the targeted reassessment could not be verified against the current review inventory before activating clearance.",
            }
            details = "\n".join(
                guidance[code]
                for code in outcome.post_delivery_diagnostics
                if code in guidance
            )
            write_v6_step_summary(
                f"### ReviewSensei post-delivery\n\nReview check: "
                f"{outcome.check_conclusion or 'unconfirmed'}. "
                f"Native approval: {outcome.approval_review_id or 'unconfirmed'}.\n\n"
                f"{codes}\n\n{details}\n",
                sink=config.step_summary_sink,
            )
        outcome.write(config.outcome_path)
        return outcome

    def _default_fence_verifier(
        self,
        *,
        config: V6PilotRunConfig,
        grant: V6LeaseGrant,
        client: DualCredentialGitHubClient,
        checkpoint: bool = False,
    ) -> Callable[[WriterOwnershipProof], Mapping[str, Any]]:
        def _verify(proof: WriterOwnershipProof) -> Mapping[str, Any]:
            pr_resp = client.execute(
                "broker_pr_binding_fence",
                method="GET",
                path=f"/repos/{config.owner}/{config.repo}/pulls/{config.pull_request}",
                event=config.event,
                visibility=config.visibility,
                granted_scopes=config.granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                allow_checkpoint_reserve_override=checkpoint,
                now_epoch=self.clock(),
            )
            slot_status = self.coordinator.status(
                pull_request=config.pull_request,
                slot_key=grant.slot_key,
                verify_active_run=True,
            )
            pr_body = pr_resp.body if isinstance(pr_resp.body, Mapping) else {}
            raw_head = pr_body.get("head")
            head_info: Mapping[str, Any] = (
                raw_head if isinstance(raw_head, Mapping) else {}
            )
            raw_base = pr_body.get("base")
            base_info: Mapping[str, Any] = (
                raw_base if isinstance(raw_base, Mapping) else {}
            )
            raw_base_repo = base_info.get("repo")
            base_repo: Mapping[str, Any] = (
                raw_base_repo if isinstance(raw_base_repo, Mapping) else {}
            )
            if (
                slot_status.state != "ACTIVE"
                or slot_status.reservation_id != grant.reservation_id
                or slot_status.generation != grant.generation
                or slot_status.owner_run_id != str(proof.run_id)
                or slot_status.owner_run_attempt != proof.run_attempt
                or slot_status.active_run_status not in {"in_progress", "queued"}
            ):
                raise StaleWriterOwnershipError(
                    f"coordinator slot {grant.slot_key} no longer ACTIVE for this reservation",
                    diagnostic=slot_status.last_reason_code or "v6_lease_hold",
                )
            return {
                "repository_id": base_repo.get("id"),
                "pull_request": config.pull_request,
                "pr_head_sha": head_info.get("sha"),
                "pr_state": pr_body.get("state"),
                "active_writer_epoch": slot_status.lease_epoch,
                "active_run_id": int(slot_status.owner_run_id),
                "active_run_attempt": slot_status.owner_run_attempt,
                "run_status": slot_status.active_run_status,
                "verified_by_broker": True,
            }

        return _verify

    def _best_effort_add_mention_reaction(
        self,
        *,
        dual_client: DualCredentialGitHubClient,
        config: V6PilotRunConfig,
    ) -> int | None:
        """Best-effort add the ephemeral 👀 reaction before mention processing."""

        target = _mention_reaction_target(config)
        if target is None:
            return None
        source_comment_id, source_kind = target
        endpoint_id = (
            "pull_review_comment_reaction_create"
            if source_kind == "inline"
            else "issue_comment_reaction_create"
        )
        resource = "pulls" if source_kind == "inline" else "issues"
        path = (
            f"/repos/{config.owner}/{config.repo}/{resource}/comments/"
            f"{source_comment_id}/reactions"
        )
        try:
            response = dual_client.execute(
                endpoint_id,
                method="POST",
                path=path,
                event=config.event,
                visibility=config.visibility,
                granted_scopes=config.granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                body={"content": "eyes"},
                now_epoch=self.clock(),
            )
        except Exception:
            return None
        if response.status in {200, 201} and isinstance(response.body, Mapping):
            reaction_id = response.body.get("id")
            if type(reaction_id) is int and reaction_id > 0:
                return reaction_id
        return None

    def _best_effort_remove_mention_reaction(
        self,
        *,
        dual_client: DualCredentialGitHubClient,
        config: V6PilotRunConfig,
        reaction_id: int,
    ) -> None:
        """Best-effort remove the App-authored 👀 reaction before releasing the lease."""

        target = _mention_reaction_target(config)
        if target is None or type(reaction_id) is not int or reaction_id <= 0:
            return
        source_comment_id, source_kind = target
        endpoint_id = (
            "pull_review_comment_reaction_delete"
            if source_kind == "inline"
            else "issue_comment_reaction_delete"
        )
        resource = "pulls" if source_kind == "inline" else "issues"
        path = (
            f"/repos/{config.owner}/{config.repo}/{resource}/comments/"
            f"{source_comment_id}/reactions/{reaction_id}"
        )
        try:
            dual_client.execute(
                endpoint_id,
                method="DELETE",
                path=path,
                event=config.event,
                visibility=config.visibility,
                granted_scopes=config.granted_scopes,
                credential_kind=CredentialKind.APP_BROKER,
                now_epoch=self.clock(),
            )
        except Exception:
            return

    def _paginate_workflow_get(
        self,
        dual_client: DualCredentialGitHubClient,
        *,
        endpoint_id: str,
        initial_path: str,
        config: V6PilotRunConfig,
    ) -> list[Mapping[str, Any]]:
        return read_maintainer_surface(
            dual_client,
            endpoint_id=endpoint_id,
            path=initial_path,
            event=config.event,
            visibility=config.visibility,
            granted_scopes=config.granted_scopes,
            now_epoch=self.clock(),
        )

    def _execute_maintainer_command(
        self,
        *,
        config: V6PilotRunConfig,
        grant: V6LeaseGrant,
        dual_client: DualCredentialGitHubClient,
        engine: V6RecoveryEngine,
        request: RecoveryRequest,
        expected_app_id: int | None,
        current_binding: V6ReviewBinding,
        configuration: ProductConfiguration,
        owner_comment_id: int | None = None,
        verify_post_write: Callable[[str, str, str], None] | None = None,
    ) -> tuple[
        RecoveryOutcome | None,
        str,
        str | None,
        int | None,
        list[dict[str, Any]],
        bool,
        V6MaintainerState | None,
        Sequence[Mapping[str, Any]] | None,
        tuple[str, ...],
        str | None,
    ]:
        op = config.workflow_operation
        assert op is not None and op.operation == "command"
        cmd_body = op.command_body or ""
        cmd_actor = op.command_actor or ""
        issue_comments = self._paginate_workflow_get(
            dual_client,
            endpoint_id="pr_issue_comments",
            initial_path=f"/repos/{config.owner}/{config.repo}/issues/{config.pull_request}/comments?per_page=100",
            config=config,
        )
        reviews = self._paginate_workflow_get(
            dual_client,
            endpoint_id="pr_reviews",
            initial_path=f"/repos/{config.owner}/{config.repo}/pulls/{config.pull_request}/reviews?per_page=100",
            config=config,
        )

        existing_owners: list[OwnerMarkerRecord] = []
        existing_record_ids: set[str] = set()
        existing_state_operation_ids: set[str] = set()
        existing_reply_intents: list[
            tuple[WriteIntentRecord, Mapping[str, Any], int | None]
        ] = []
        existing_reply_receipts: list[CompletionReceiptRecord] = []
        existing_comment_ids_by_record_id: dict[str, int] = {}
        for comment in issue_comments:
            body_text = comment.get("body")
            if (
                not isinstance(body_text, str)
                or "<!-- reviewsensei:v6:" not in body_text
            ):
                continue
            if not verify_app_authored_record(
                comment,
                expected_app_id=expected_app_id,
                expected_bot_login=config.expected_bot_login,
                expected_bot_user_id=config.expected_bot_user_id,
            ):
                continue
            try:
                recs = extract_v6_record_markers(body_text, strict=False)
            except ReviewInputError:
                continue
            raw_cid = comment.get("id")
            comment_cid = raw_cid if type(raw_cid) is int and raw_cid > 0 else None
            for rec in recs:
                rec_id = getattr(rec, "record_id", None)
                if isinstance(rec_id, str):
                    existing_record_ids.add(rec_id)
                    if comment_cid is not None:
                        existing_comment_ids_by_record_id.setdefault(
                            rec_id, comment_cid
                        )
                if isinstance(rec, MaintainerStateRecord):
                    existing_state_operation_ids.add(rec.operation_id)
                if isinstance(rec, OwnerMarkerRecord):
                    existing_owners.append(rec)
                if (
                    isinstance(rec, WriteIntentRecord)
                    and rec.operation_id == config.operation_id
                    and rec.effect_kind in {"inline_reply", "issue_reply"}
                ):
                    existing_reply_intents.append((rec, comment, comment_cid))
                if (
                    isinstance(rec, CompletionReceiptRecord)
                    and rec.operation_id == config.operation_id
                ):
                    existing_reply_receipts.append(rec)

        cmd_result = execute_v6_maintainer_command(
            dual_client=dual_client,
            event=config.event,
            visibility=config.visibility,
            granted_scopes=config.granted_scopes,
            body=cmd_body,
            actor=cmd_actor,
            owner=config.owner,
            repo=config.repo,
            pull_request=config.pull_request,
            head_sha=config.head_sha,
            comments=issue_comments,
            operation_id=config.operation_id,
            reviews=reviews,
            actor_association=op.command_actor_association,
            actor_user_type=op.command_actor_user_type,
            trusted_authorized=(op.command_actor_association is None),
            expected_app_id=expected_app_id,
            expected_bot_login=config.expected_bot_login,
            expected_bot_user_id=config.expected_bot_user_id,
            now_epoch=self.clock(),
        )

        review_payloads: Sequence[Mapping[str, Any]] | None = None
        review_inv_sha: str | None = None
        if (cmd_result.action == "verify" or not cmd_result.should_trigger_review) and (
            cmd_result.should_refresh_check or cmd_result.should_recheck_approval
        ):
            try:
                review_payloads, review_inv_sha = load_latest_v6_review_envelope(
                    dual_client=dual_client,
                    owner=config.owner,
                    repo=config.repo,
                    repository_id=config.repository_id,
                    pull_request=config.pull_request,
                    head_sha=config.head_sha,
                    event=config.event,
                    visibility=config.visibility,
                    granted_scopes=config.granted_scopes,
                    expected_app_id=expected_app_id,
                    expected_bot_login=config.expected_bot_login,
                    expected_bot_user_id=config.expected_bot_user_id,
                    now_epoch=self.clock(),
                    comments=issue_comments,
                    reviews=reviews,
                    current_binding=current_binding,
                )
                if cmd_result.action == "verify" and review_payloads:
                    saved = review_payloads[0]
                    complete = saved.get("review_status") == "complete"
                    decision = saved.get("decision_pass")
                    state = cmd_result.updated_state
                    if (
                        saved.get("review_status") == "partial"
                        and isinstance(decision, Mapping)
                        and decision.get("status") == "incomplete"
                        and cmd_result.should_recheck_approval
                        and state is not None
                        and (
                            state.disposed_fingerprints_for_head(config.head_sha)
                            or state.reassessed_fingerprints_for_head(config.head_sha)
                        )
                    ):
                        # No provider calls or native writes in the probe. Pass
                        # the unmodified envelope to the ordinary finalizer.
                        complete = run_v6_post_delivery(
                            dual_client=dual_client,
                            owner=config.owner,
                            repo=config.repo,
                            repository_id=config.repository_id,
                            pull_request=config.pull_request,
                            head_sha=config.head_sha,
                            event=config.event,
                            visibility=config.visibility,
                            granted_scopes=config.granted_scopes,
                            capabilities=(),
                            outcome_status="completed",
                            recovery_outcome=None,
                            configuration=configuration,
                            effect_kind=config.effect_kind,
                            effect_endpoint_id=config.effect_endpoint_id,
                            expected_app_id=expected_app_id,
                            expected_bot_login=config.expected_bot_login,
                            expected_bot_user_id=config.expected_bot_user_id,
                            now_epoch=self.clock(),
                            maintainer_state=state,
                            review_published_payloads=review_payloads,
                            current_binding=current_binding,
                            probe_settled_decision=True,
                        ).settled_decision_reusable
                    if cmd_result.should_trigger_review == complete:
                        cmd_result = replace(
                            cmd_result,
                            should_trigger_review=not complete,
                            reply_body=(
                                f"Rechecking the recorded review of `{config.head_sha[:12]}` "
                                "for check and native approval eligibility."
                                if complete
                                else f"Requesting a fresh verification review for `{config.head_sha[:12]}`."
                            ),
                        )
            except ReviewInputError as exc:
                if (
                    exc.diagnostic == "v6_review_binding_changed"
                    and cmd_result.action == "verify"
                    and config.event == GitHubEventKind.ISSUE_COMMENT
                ):
                    cmd_result = replace(
                        cmd_result,
                        should_trigger_review=True,
                        reply_body="The reviewed inputs changed. Starting a fresh verification.",
                    )
                else:
                    review_payloads = ()
                    cmd_result = replace(
                        cmd_result,
                        should_trigger_review=False,
                        reply_body=(
                            "The recorded review evidence could not be verified. See the workflow summary."
                            if cmd_result.action == "verify"
                            else cmd_result.reply_body
                        ),
                        diagnostic=exc.diagnostic or "v6_review_binding_unverified",
                    )

        reply_marker = f"<!-- reviewsensei:command-reply op={config.operation_id} -->"
        state_already_persisted = cmd_result.state_record is not None and (
            cmd_result.state_record.record_id in existing_record_ids
            or cmd_result.state_record.operation_id in existing_state_operation_ids
        )
        inline_command = config.event == GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT
        issue_comments_path = (
            f"/repos/{config.owner}/{config.repo}/issues/{config.pull_request}/comments"
        )
        command_resolutions: list[dict[str, Any]] = []
        reply_receipt_verified = True

        def _command_reply_hold(
            blocker: str, missing: tuple[str, ...]
        ) -> tuple[
            RecoveryOutcome | None,
            str,
            str | None,
            int | None,
            list[dict[str, Any]],
            bool,
            V6MaintainerState | None,
            Sequence[Mapping[str, Any]] | None,
            tuple[str, ...],
            str | None,
        ]:
            return (
                RecoveryHold(
                    operation_id=config.operation_id,
                    blocker=blocker,
                    missing_evidence=missing,
                    model_calls_started=0,
                    zero_model_calls_started=True,
                ),
                "hold",
                blocker,
                current_gen_owner_cid,
                command_resolutions,
                False,
                cmd_result.updated_state,
                None,
                (),
                None,
            )

        def _build_command_reply_envelope(
            *,
            effect_kind: str,
            target_location: str,
            base_body: str,
        ) -> tuple[str, str, str]:
            raw_body = f"{base_body}\n\n{reply_marker}"
            payload = {
                "schema": "reviewsensei:v6:command-reply:v1",
                "kind": effect_kind,
                "source_id": op.source_id,
                "root_id": op.root_id if effect_kind == "inline_reply" else None,
                "pr_head_sha": config.head_sha,
                "target_location": target_location,
                "body": raw_body,
            }
            payload_sha256 = canonical_sha256(payload)
            tagged_body = (
                f"{raw_body}\n\n{effect_tag(config.operation_id, payload_sha256)}"
            )
            return tagged_body, payload_sha256, canonical_sha256({"body": tagged_body})

        def _reply_response_effect_id(
            resp_body: Any,
            *,
            intent_rec: WriteIntentRecord,
            reply_writer: Any,
        ) -> int | None:
            if not isinstance(resp_body, Mapping):
                return None
            raw_eff_id = resp_body.get("id")
            if type(raw_eff_id) is not int or raw_eff_id <= 0:
                return None
            if intent_rec.effect_kind == "inline_reply":
                app_info = resp_body.get("performed_via_github_app")
                if app_info is None and expected_app_id is not None:
                    authored = (
                        reply_writer is not None
                        and reply_writer.app_id == expected_app_id
                        and verify_app_authored_record(
                            resp_body,
                            expected_bot_login=reply_writer.login,
                            expected_bot_user_id=reply_writer.user_id,
                        )
                    )
                else:
                    authored = verify_app_authored_record(
                        resp_body,
                        expected_app_id=expected_app_id,
                        expected_bot_login=config.expected_bot_login,
                        expected_bot_user_id=config.expected_bot_user_id,
                    )
                return (
                    raw_eff_id
                    if authored and _inline_reply_matches_intent(resp_body, intent_rec)
                    else None
                )
            authored = verify_app_authored_record(
                resp_body,
                expected_app_id=expected_app_id,
                expected_bot_login=config.expected_bot_login,
                expected_bot_user_id=config.expected_bot_user_id,
            )
            return (
                raw_eff_id
                if authored and _mention_effect_matches(resp_body, intent_rec)
                else None
            )

        guard = NoProgressGuard(operation_id=config.operation_id)
        current_gen_owner_cid = owner_comment_id
        reply_summary = reconcile_immutable_records(
            tuple(intent for intent, _, _ in existing_reply_intents),
            tuple(existing_reply_receipts),
        )
        if reply_summary.conflicting_records or reply_summary.orphan_receipts:
            return _command_reply_hold(
                "contradictory_effect_match",
                (f"effect_verification:{config.operation_id}",),
            )
        matched_reply_keys = {
            (r.operation_id, r.writer_epoch, r.payload_sha256)
            for r in reply_summary.matched_receipts
        }
        unreconciled_reply_intent_keys = {
            (i.operation_id, i.writer_epoch, i.payload_sha256)
            for i, _, _ in existing_reply_intents
            if (i.operation_id, i.writer_epoch, i.payload_sha256)
            not in matched_reply_keys
        }
        if (
            len(reply_summary.matched_receipts) > 1
            or len(reply_summary.unreconciled_intents) > 1
            or len(unreconciled_reply_intent_keys) > 1
            or (
                reply_summary.matched_receipts
                and (
                    reply_summary.unreconciled_intents or unreconciled_reply_intent_keys
                )
            )
        ):
            return _command_reply_hold(
                "ambiguous_write_outcome",
                (f"effect_verification:{config.operation_id}",),
            )

        expected_reply_kind = "inline_reply" if inline_command else "issue_reply"
        expected_reply_target = (
            f"/repos/{config.owner}/{config.repo}/pulls/"
            f"{config.pull_request}/comments/{op.root_id}/replies"
            if inline_command and op.root_id is not None
            else issue_comments_path
        )

        def _intent_matches_current_command(intent_rec: WriteIntentRecord) -> bool:
            return (
                intent_rec.pr_head_sha == config.head_sha
                and intent_rec.effect_kind == expected_reply_kind
                and (not inline_command or op.root_id is not None)
                and intent_rec.target_location == expected_reply_target
            )

        def _has_legacy_command_reply() -> bool:
            reply_comments = issue_comments
            if inline_command and op.root_id is not None:
                reply_comments = self._paginate_workflow_get(
                    dual_client,
                    endpoint_id="pr_review_comments",
                    initial_path=f"/repos/{config.owner}/{config.repo}/pulls/{config.pull_request}/comments?per_page=100",
                    config=config,
                )
            trusted_bot_login = config.expected_bot_login
            trusted_bot_user_id = config.expected_bot_user_id
            if inline_command and (
                trusted_bot_login is None or trusted_bot_user_id is None
            ):
                # Recover the immutable bot actor from an authenticated App-authored
                # ledger marker comment (e.g. an owner marker) when not explicitly configured.
                for ledger_comment in issue_comments:
                    body_text = ledger_comment.get("body")
                    if (
                        not isinstance(body_text, str)
                        or "<!-- reviewsensei:v6:record " not in body_text
                        or not verify_app_authored_record(
                            ledger_comment,
                            expected_app_id=expected_app_id,
                            expected_bot_login=config.expected_bot_login,
                            expected_bot_user_id=config.expected_bot_user_id,
                        )
                    ):
                        continue
                    actor = ledger_comment.get("user")
                    if isinstance(actor, Mapping) and actor.get("type") == "Bot":
                        raw_login = actor.get("login")
                        raw_uid = actor.get("id")
                        if (
                            trusted_bot_login is None
                            and isinstance(raw_login, str)
                            and raw_login
                        ):
                            trusted_bot_login = raw_login
                        if (
                            trusted_bot_user_id is None
                            and type(raw_uid) is int
                            and raw_uid > 0
                        ):
                            trusted_bot_user_id = raw_uid
                        if (
                            trusted_bot_login is not None
                            and trusted_bot_user_id is not None
                        ):
                            break

            def _is_legacy_command_reply(comment: Mapping[str, Any]) -> bool:
                body = comment.get("body")
                if not isinstance(body, str) or reply_marker not in body:
                    return False
                if not inline_command:
                    return verify_app_authored_record(
                        comment,
                        expected_app_id=expected_app_id,
                        expected_bot_login=config.expected_bot_login,
                        expected_bot_user_id=config.expected_bot_user_id,
                    )
                if op.root_id is None or comment.get("in_reply_to_id") != op.root_id:
                    return False
                if comment.get("performed_via_github_app") is not None:
                    return verify_app_authored_record(
                        comment,
                        expected_app_id=expected_app_id,
                        expected_bot_login=trusted_bot_login,
                        expected_bot_user_id=trusted_bot_user_id,
                    )
                # GitHub's pulls/{pr}/comments REST endpoint can omit performed_via_github_app.
                # Match the trusted bot actor; if authorship cannot be established for a
                # plausible marker+parent match, fail closed rather than posting a duplicate.
                if trusted_bot_login is not None or trusted_bot_user_id is not None:
                    actor = comment.get("user")
                    if not isinstance(actor, Mapping):
                        return True
                    if actor.get("type") == "User":
                        return False
                    return verify_app_authored_record(
                        comment,
                        expected_bot_login=trusted_bot_login,
                        expected_bot_user_id=trusted_bot_user_id,
                    )
                actor = comment.get("user")
                if isinstance(actor, Mapping) and actor.get("type") == "User":
                    return False
                return True

            return any(_is_legacy_command_reply(c) for c in reply_comments)

        def _require_current_gen_reply_resolution(
            intent_rec: WriteIntentRecord,
            intent_cid: int | None,
            receipt_rec: CompletionReceiptRecord | None,
            receipt_cid: int | None,
        ) -> (
            tuple[
                RecoveryOutcome | None,
                str,
                str | None,
                int | None,
                list[dict[str, Any]],
                bool,
                V6MaintainerState | None,
                Sequence[Mapping[str, Any]] | None,
                tuple[str, ...],
                str | None,
            ]
            | None
        ):
            nonlocal reply_receipt_verified
            if intent_rec.generation != grant.generation:
                return None
            resolved_intent_cid = (
                intent_cid if type(intent_cid) is int and intent_cid > 0 else None
            )
            resolved_receipt_cid = (
                receipt_cid if type(receipt_cid) is int and receipt_cid > 0 else None
            )
            if resolved_intent_cid is None or resolved_receipt_cid is None:
                try:
                    fresh_comments = self._paginate_workflow_get(
                        dual_client,
                        endpoint_id="pr_issue_comments",
                        initial_path=f"{issue_comments_path}?per_page=100",
                        config=config,
                    )
                except (StaleWriterOwnershipError, _ThrottlePausedSignal):
                    raise
                except Exception:
                    fresh_comments = []
                for comment in fresh_comments:
                    body_text = comment.get("body")
                    if (
                        not isinstance(body_text, str)
                        or "<!-- reviewsensei:v6:" not in body_text
                        or not verify_app_authored_record(
                            comment,
                            expected_app_id=expected_app_id,
                            expected_bot_login=config.expected_bot_login,
                            expected_bot_user_id=config.expected_bot_user_id,
                        )
                    ):
                        continue
                    raw_cid = comment.get("id")
                    if type(raw_cid) is not int or raw_cid <= 0:
                        continue
                    try:
                        recs = extract_v6_record_markers(body_text, strict=False)
                    except ReviewInputError:
                        continue
                    for rec in recs:
                        if resolved_intent_cid is None and rec == intent_rec:
                            resolved_intent_cid = raw_cid
                        if (
                            resolved_receipt_cid is None
                            and receipt_rec is not None
                            and rec == receipt_rec
                        ):
                            resolved_receipt_cid = raw_cid
            if resolved_intent_cid is None or resolved_receipt_cid is None:
                reply_receipt_verified = False
                return _command_reply_hold(
                    "v6_ledger_write_unconfirmed",
                    (
                        f"effect_verification:{intent_rec.operation_id}:{intent_rec.payload_sha256}",
                    ),
                )
            command_resolutions.append(
                {
                    "operation_id": intent_rec.operation_id,
                    "intent_comment_id": resolved_intent_cid,
                    "resolution": "receipt_present",
                    "receipt_comment_id": resolved_receipt_cid,
                }
            )
            return None

        reply_already_posted = False
        unreconciled_not_landed: (
            tuple[WriteIntentRecord, Mapping[str, Any], int | None, Any] | None
        ) = None
        if reply_summary.matched_receipts and not reply_summary.unreconciled_intents:
            matched_receipt = reply_summary.matched_receipts[0]
            matched_entry = next(
                (
                    entry
                    for entry in existing_reply_intents
                    if entry[0].operation_id == matched_receipt.operation_id
                    and entry[0].writer_epoch == matched_receipt.writer_epoch
                    and entry[0].payload_sha256 == matched_receipt.payload_sha256
                ),
                None,
            )
            if matched_entry is None or not _intent_matches_current_command(
                matched_entry[0]
            ):
                missing_key = (
                    f"effect_verification:{matched_entry[0].operation_id}:{matched_entry[0].payload_sha256}"
                    if matched_entry is not None
                    else f"effect_verification:{config.operation_id}"
                )
                return _command_reply_hold("ambiguous_write_outcome", (missing_key,))
            intent_rec, _comment_payload, intent_cid = matched_entry
            receipt_cid = existing_comment_ids_by_record_id.get(
                matched_receipt.record_id
            )
            resolution_hold = _require_current_gen_reply_resolution(
                intent_rec, intent_cid, matched_receipt, receipt_cid
            )
            if resolution_hold is not None:
                return resolution_hold
            reply_already_posted = True
        elif reply_summary.unreconciled_intents:
            pending_intent = reply_summary.unreconciled_intents[0]
            if not _intent_matches_current_command(pending_intent):
                return _command_reply_hold(
                    "ambiguous_write_outcome",
                    (
                        f"effect_verification:{pending_intent.operation_id}:{pending_intent.payload_sha256}",
                    ),
                )
            pending_payload, pending_cid = next(
                (payload, cid)
                for intent, payload, cid in existing_reply_intents
                if intent == pending_intent
            )
            pending_writer = _native_review_writer(
                pending_intent,
                pending_payload,
                expected_app_id=expected_app_id,
                expected_bot_login=config.expected_bot_login,
                expected_bot_user_id=config.expected_bot_user_id,
            )
            if current_gen_owner_cid is None:
                current_gen_owner_cid = engine._persist_owner_marker_if_needed(
                    request=request,
                    guard=guard,
                    prior_hint=None,
                    existing_owners=tuple(existing_owners),
                )
            outcome_known, landed, verified_id, _gets = (
                engine._reconcile_effect_surface(
                    request=request,
                    guard=guard,
                    prior_hint=None,
                    expected_payload_sha256=pending_intent.payload_sha256,
                    scanned_reviews=(),
                    expected_head_sha=config.head_sha,
                    rescan_before_verify=True,
                    operation_id=pending_intent.operation_id,
                    effect_kind=pending_intent.effect_kind,
                    intent=pending_intent,
                    review_writer=pending_writer,
                )
            )
            if not outcome_known:
                return _command_reply_hold(
                    "ambiguous_write_outcome",
                    (
                        f"effect_verification:{pending_intent.operation_id}:{pending_intent.payload_sha256}",
                    ),
                )
            if landed and verified_id is not None:
                try:
                    receipt_rec, _rgets, receipt_cid = (
                        engine._persist_completion_receipt(
                            request=request,
                            guard=guard,
                            prior_hint=None,
                            github_effect_id=verified_id,
                            payload_sha256=pending_intent.payload_sha256,
                            existing_receipts=existing_reply_receipts,
                            comment_ids_by_record_id=existing_comment_ids_by_record_id,
                            operation_id=pending_intent.operation_id,
                            effect_writer_epoch=pending_intent.writer_epoch,
                        )
                    )
                except (StaleWriterOwnershipError, _ThrottlePausedSignal):
                    raise
                except Exception:
                    return _command_reply_hold(
                        "v6_ledger_write_unconfirmed",
                        (
                            f"completion_receipt:{pending_intent.operation_id}:{pending_intent.payload_sha256}",
                        ),
                    )
                resolution_hold = _require_current_gen_reply_resolution(
                    pending_intent, pending_cid, receipt_rec, receipt_cid
                )
                if resolution_hold is not None:
                    return resolution_hold
                reply_already_posted = True
            else:
                unreconciled_not_landed = (
                    pending_intent,
                    pending_payload,
                    pending_cid,
                    pending_writer,
                )
        else:
            if _has_legacy_command_reply():
                return _command_reply_hold(
                    "ambiguous_write_outcome",
                    (f"effect_verification:{config.operation_id}",),
                )

        if current_gen_owner_cid is None:
            current_gen_owner_cid = engine._persist_owner_marker_if_needed(
                request=request,
                guard=guard,
                prior_hint=None,
                existing_owners=tuple(existing_owners),
            )

        def _post_receipted_command_reply(
            *,
            reply_effect_kind: str,
            reply_target_path: str,
            base_body: str,
        ) -> (
            tuple[
                RecoveryOutcome | None,
                str,
                str | None,
                int | None,
                list[dict[str, Any]],
                bool,
                V6MaintainerState | None,
                Sequence[Mapping[str, Any]] | None,
                tuple[str, ...],
                str | None,
            ]
            | None
        ):
            nonlocal current_gen_owner_cid
            if op.source_id is None or op.source_id <= 0:
                return _command_reply_hold(
                    "ambiguous_write_outcome",
                    (f"effect_verification:{config.operation_id}",),
                )
            tagged_body, payload_sha256, target_digest = _build_command_reply_envelope(
                effect_kind=reply_effect_kind,
                target_location=reply_target_path,
                base_body=base_body,
            )
            if unreconciled_not_landed is not None:
                if _has_legacy_command_reply():
                    return _command_reply_hold(
                        "ambiguous_write_outcome",
                        (f"effect_verification:{config.operation_id}",),
                    )
                intent_rec, _intent_payload, intent_cid, reply_writer = (
                    unreconciled_not_landed
                )
                if (
                    intent_rec.effect_kind != reply_effect_kind
                    or intent_rec.target_location != reply_target_path
                    or intent_rec.pr_head_sha != config.head_sha
                    or intent_rec.payload_sha256 != payload_sha256
                    or intent_rec.target_digest != target_digest
                ):
                    return _command_reply_hold(
                        "ambiguous_write_outcome",
                        (
                            f"effect_verification:{intent_rec.operation_id}:{intent_rec.payload_sha256}",
                        ),
                    )
            else:
                intent_rec = WriteIntentRecord(
                    record_id=f"intent:{config.operation_id}:{grant.lease_epoch}",
                    operation_id=config.operation_id,
                    writer_epoch=grant.lease_epoch,
                    pr_head_sha=config.head_sha,
                    effect_kind=reply_effect_kind,
                    payload_sha256=payload_sha256,
                    target_digest=target_digest,
                    generation=grant.generation,
                    target_location=reply_target_path,
                )
                try:
                    confirmed_intent = engine._post_publication_record(
                        request, guard, None, intent_rec, "write_intent"
                    )
                except (StaleWriterOwnershipError, _ThrottlePausedSignal):
                    raise
                except _UnconfirmedLedgerRecord:
                    return _command_reply_hold(
                        "v6_ledger_write_unconfirmed",
                        (
                            f"write_intent:{intent_rec.operation_id}:{intent_rec.payload_sha256}",
                        ),
                    )
                raw_intent_cid = confirmed_intent.get("id")
                intent_cid = (
                    raw_intent_cid
                    if type(raw_intent_cid) is int and raw_intent_cid > 0
                    else None
                )
                reply_writer = _native_review_writer(
                    intent_rec,
                    confirmed_intent,
                    expected_app_id=expected_app_id,
                    expected_bot_login=config.expected_bot_login,
                    expected_bot_user_id=config.expected_bot_user_id,
                )

            if verify_post_write is not None:
                verify_post_write(
                    reply_effect_kind, reply_effect_kind, reply_target_path
                )
            verified_reply_id: int | None = None
            try:
                reply_resp = dual_client.execute(
                    reply_effect_kind,
                    method="POST",
                    path=reply_target_path,
                    event=config.event,
                    visibility=config.visibility,
                    granted_scopes=config.granted_scopes,
                    credential_kind=CredentialKind.APP_BROKER,
                    body={"body": tagged_body},
                    now_epoch=self.clock(),
                )
            except (StaleWriterOwnershipError, _ThrottlePausedSignal):
                raise
            except (
                _AmbiguousWriteOutcomeError,
                GitHubHTTPTransientError,
                TimeoutError,
                ConnectionError,
                OSError,
            ):
                reply_resp = None

            if reply_resp is not None and reply_resp.status in {
                400,
                403,
                404,
                409,
                410,
                413,
                422,
            }:
                return _command_reply_hold(
                    "v6_command_reply_rejected",
                    (
                        f"effect_verification:{intent_rec.operation_id}:{intent_rec.payload_sha256}",
                    ),
                )
            if reply_resp is not None and reply_resp.status in {200, 201}:
                verified_reply_id = _reply_response_effect_id(
                    reply_resp.body,
                    intent_rec=intent_rec,
                    reply_writer=reply_writer,
                )
            if verified_reply_id is None:
                outcome_known, landed, reconciled_id, _gets = (
                    engine._reconcile_effect_surface(
                        request=request,
                        guard=guard,
                        prior_hint=None,
                        expected_payload_sha256=intent_rec.payload_sha256,
                        scanned_reviews=(),
                        expected_head_sha=intent_rec.pr_head_sha,
                        rescan_before_verify=True,
                        operation_id=intent_rec.operation_id,
                        effect_kind=intent_rec.effect_kind,
                        intent=intent_rec,
                        review_writer=reply_writer,
                    )
                )
                if (
                    not outcome_known
                    or not landed
                    or type(reconciled_id) is not int
                    or reconciled_id <= 0
                ):
                    return _command_reply_hold(
                        "ambiguous_write_outcome",
                        (
                            f"effect_verification:{intent_rec.operation_id}:{intent_rec.payload_sha256}",
                        ),
                    )
                verified_reply_id = reconciled_id

            try:
                receipt_rec, _rgets, receipt_cid = engine._persist_completion_receipt(
                    request=request,
                    guard=guard,
                    prior_hint=None,
                    github_effect_id=verified_reply_id,
                    payload_sha256=intent_rec.payload_sha256,
                    existing_receipts=existing_reply_receipts,
                    comment_ids_by_record_id=existing_comment_ids_by_record_id,
                    operation_id=intent_rec.operation_id,
                    effect_writer_epoch=intent_rec.writer_epoch,
                )
            except (StaleWriterOwnershipError, _ThrottlePausedSignal):
                raise
            except Exception:
                return _command_reply_hold(
                    "v6_ledger_write_unconfirmed",
                    (
                        f"completion_receipt:{intent_rec.operation_id}:{intent_rec.payload_sha256}",
                    ),
                )
            resolution_hold = _require_current_gen_reply_resolution(
                intent_rec, intent_cid, receipt_rec, receipt_cid
            )
            if resolution_hold is not None:
                return resolution_hold
            return None

        if inline_command:
            needs_inline_state = (
                cmd_result.state_record is not None and not state_already_persisted
            )
            needs_inline_reply = (
                bool(cmd_result.reply_body)
                and op.root_id is not None
                and not reply_already_posted
            )
            if (
                needs_inline_state or needs_inline_reply
            ) and config.workflow_operation is not None:
                config.workflow_operation.verify()
            if needs_inline_state:
                assert cmd_result.state_record is not None
                if verify_post_write is not None:
                    verify_post_write(
                        "maintainer_state", "write_intent_comment", issue_comments_path
                    )
                dual_client.execute(
                    "write_intent_comment",
                    method="POST",
                    path=issue_comments_path,
                    event=config.event,
                    visibility=config.visibility,
                    granted_scopes=config.granted_scopes,
                    credential_kind=CredentialKind.APP_BROKER,
                    body={
                        "body": format_maintainer_state_comment(cmd_result.state_record)
                    },
                    now_epoch=self.clock(),
                )
            if needs_inline_reply:
                assert cmd_result.reply_body is not None
                inline_reply_path = (
                    f"/repos/{config.owner}/{config.repo}/pulls/"
                    f"{config.pull_request}/comments/{op.root_id}/replies"
                )
                reply_hold = _post_receipted_command_reply(
                    reply_effect_kind="inline_reply",
                    reply_target_path=inline_reply_path,
                    base_body=cmd_result.reply_body,
                )
                if reply_hold is not None:
                    return reply_hold
        else:
            needs_issue_state = (
                cmd_result.state_comment_body is not None
                and not state_already_persisted
                and not reply_already_posted
            )
            needs_issue_reply = (
                not needs_issue_state
                and bool(cmd_result.reply_body)
                and not reply_already_posted
            )
            if (
                needs_issue_state or needs_issue_reply
            ) and config.workflow_operation is not None:
                config.workflow_operation.verify()
            if needs_issue_state:
                assert cmd_result.state_comment_body is not None
                reply_hold = _post_receipted_command_reply(
                    reply_effect_kind="issue_reply",
                    reply_target_path=issue_comments_path,
                    base_body=cmd_result.state_comment_body,
                )
                if reply_hold is not None:
                    return reply_hold
            elif needs_issue_reply:
                assert cmd_result.reply_body is not None
                reply_hold = _post_receipted_command_reply(
                    reply_effect_kind="issue_reply",
                    reply_target_path=issue_comments_path,
                    base_body=cmd_result.reply_body,
                )
                if reply_hold is not None:
                    return reply_hold

        if (
            cmd_result.should_trigger_review
            and config.event != GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT
        ):
            review_op_id = (
                f"{config.operation_id}:verify"
                if cmd_result.action == "verify"
                else default_v6_operation_id(
                    repository_id=config.repository_id,
                    pull_request=config.pull_request,
                    head_sha=config.head_sha,
                )
            )
            review_owner_marker = (
                replace(
                    request.owner_marker,
                    record_id=(
                        f"owner:{review_op_id}:{grant.generation}:{grant.lease_epoch}"
                    ),
                    operation_id=review_op_id,
                )
                if request.owner_marker is not None
                else None
            )
            review_request = replace(
                request,
                operation_id=review_op_id,
                ownership_proof=grant.to_ownership_proof(
                    operation_id=review_op_id,
                    run_id=config.run_id,
                    run_attempt=config.run_attempt,
                ),
                effect_kind="pr_review_publish",
                effect_endpoint_id="pr_review_publish",
                effect_path=None,
                observed_evidence_digests=None,
                owner_marker=review_owner_marker,
                review_remaining=False,
            )
            rev_outcome = engine.recover_and_publish(review_request)
            resolutions: list[dict[str, Any]] = list(command_resolutions)
            owner_cid = current_gen_owner_cid
            verified_before_release = False
            if isinstance(rev_outcome, RecoveryCompleted):
                if rev_outcome.owner_comment_id is not None:
                    owner_cid = rev_outcome.owner_comment_id
                if rev_outcome.detail_resolutions:
                    resolutions.extend(
                        dict(item) for item in rev_outcome.detail_resolutions
                    )
                if (
                    rev_outcome.intent_record is not None
                    and rev_outcome.intent_record.generation == grant.generation
                ):
                    if (
                        rev_outcome.intent_comment_id is not None
                        and rev_outcome.receipt_comment_id is not None
                    ):
                        resolutions.append(
                            {
                                "operation_id": rev_outcome.operation_id,
                                "intent_comment_id": rev_outcome.intent_comment_id,
                                "resolution": "receipt_present",
                                "receipt_comment_id": rev_outcome.receipt_comment_id,
                            }
                        )
                        verified_before_release = reply_receipt_verified
                else:
                    verified_before_release = (
                        rev_outcome.receipt_comment_id is not None
                        and reply_receipt_verified
                    )
                return (
                    rev_outcome,
                    "completed",
                    None,
                    owner_cid,
                    resolutions,
                    verified_before_release,
                    cmd_result.updated_state,
                    None,
                    cmd_result.resolved_fingerprints,
                    None,
                )
            if isinstance(rev_outcome, RecoveryPaused):
                return (
                    rev_outcome,
                    "paused",
                    rev_outcome.reason,
                    owner_cid,
                    resolutions,
                    False,
                    cmd_result.updated_state,
                    None,
                    (),
                    None,
                )
            return (
                rev_outcome,
                "hold",
                rev_outcome.blocker,
                owner_cid,
                resolutions,
                False,
                cmd_result.updated_state,
                None,
                (),
                None,
            )

        return (
            None,
            "completed",
            cmd_result.diagnostic,
            current_gen_owner_cid,
            command_resolutions,
            reply_receipt_verified,
            cmd_result.updated_state,
            review_payloads,
            cmd_result.resolved_fingerprints,
            review_inv_sha,
        )

    def _analyze_read_only(
        self,
        config: V6PilotRunConfig,
        *,
        held_publication: V6PilotRunOutcome | None = None,
        rescan_comment_id: int | None = None,
    ) -> V6PilotRunOutcome:
        """Use read-only admission and the same immutable batch plan as the writer.

        An explicit held rescan starts without the old finding ledger and uses
        one absolute deadline. The legacy automatic new-head lane is unchanged.
        """
        explicit_held_rescan = rescan_comment_id is not None
        calls: int | Literal["unknown"] = 0
        stage: V6ReadOnlyAnalysisStage = "coordinator_status"

        def record_stage(name: V6ReadOnlyAnalysisStage) -> None:
            nonlocal stage
            stage = name

        try:
            status = self.coordinator.status(
                pull_request=config.pull_request,
                slot_key=config.slot_key,
                analysis_head_sha=config.head_sha,
            )
            if held_publication is None and status.state != "IDLE":
                raise ReviewInputError(
                    "PR has an outstanding writer", diagnostic="v6_read_only_slot_busy"
                )

            def verify() -> None:
                record_stage("head_verification")
                if config.pre_publish_head_verifier is not None:
                    config.pre_publish_head_verifier()
                else:
                    verify_live_pr_head(
                        owner=config.owner,
                        repo=config.repo,
                        pull_request=config.pull_request,
                        expected_head_sha=config.head_sha,
                        workflow_token_transport=self.workflow_token_transport,
                        event=config.event,
                        visibility=config.visibility,
                        granted_scopes=config.granted_scopes,
                        is_ghec=self.is_ghec,
                        clock=self.clock,
                    )

            verify()
            if held_publication is not None:
                if (
                    status.state not in {"HOLD", "RECONCILING"}
                    or status.slot_key != held_publication.slot_key
                    or status.generation != held_publication.generation
                    or status.lease_epoch != held_publication.lease_epoch
                    or status.owner_head_sha is None
                    or (
                        status.owner_head_sha == config.head_sha
                        and rescan_comment_id is None
                    )
                ):
                    raise ReviewInputError(
                        "The prior writer changed.",
                        diagnostic="v6_lease_slot_continuity_unproved",
                    )
                held_publication = replace(
                    held_publication, coordinator_state=status.state
                )
            review_status = "complete"
            operation = config.workflow_operation
            if operation is not None and operation.conversation is not None:
                calls = "unknown"
                record_stage("mention_analysis")
                reply, _ = analyze_mention(
                    operation,
                    _load_trusted_configuration(config.policy_root),
                    provider=config.provider,
                    model=config.model,
                    provider_base_url=config.provider_base_url,
                    allow_custom_endpoint=config.allow_custom_endpoint,
                )
                calls = reply[0]["provider_calls"]
                body = reply[0]["body"]
            else:
                record_stage("context_preparation")
                prepare = _build_fresh_analysis_context_loader(
                    replace(
                        config,
                        expected_app_id=config.expected_app_id
                        or _app_id_from_slot_key(status.slot_key),
                    ),
                    workflow_token_transport=self.workflow_token_transport,
                    is_ghec=self.is_ghec,
                    clock=self.clock,
                    on_stage=record_stage,
                    include_prior_findings=not explicit_held_rescan,
                )
                if prepare is None:
                    raise ReviewInputError(
                        "a fresh analysis plan is required",
                        diagnostic="v6_missing_analysis_plan",
                    )
                context = prepare()
                if held_publication is not None:
                    verify()
                    if rescan_comment_id is not None:
                        record_stage("event_verification")
                        if (
                            operation is None
                            or not operation.full_rescan
                            or operation.source_id != rescan_comment_id
                            or operation.head_sha != config.head_sha
                        ):
                            raise ReviewInputError("Rescan source changed")
                        operation.verify()
                    record_stage("analysis_reservation")
                    claimed, prior_run = self.coordinator.claim_read_only_analysis(
                        slot_key=status.slot_key,
                        generation=status.generation,
                        lease_epoch=status.lease_epoch,
                        head_sha=config.head_sha,
                        run_id=config.run_id,
                        rescan_comment_id=rescan_comment_id,
                    )
                    if not claimed:
                        self._emit_hold_summary(
                            config,
                            slot_key=status.slot_key,
                            blocker="v6_head_analysis_already_started",
                            missing_evidence=(
                                f"Analysis was reserved in Actions run {prior_run}. Publication is still held.",
                            ),
                        )
                        return self._write_outcome(
                            config,
                            replace(
                                held_publication,
                                diagnostic="v6_head_analysis_already_started",
                                operation_model_calls_total="unknown",
                            ),
                        )
                calls = "unknown"
                record_stage("batch_analysis")
                findings, _, calls = analyze_v6_context(
                    context,
                    **(
                        {"enforce_whole_review_deadline": True}
                        if explicit_held_rescan
                        else {}
                    ),
                )
                body = github_review_body(findings[0], str(findings[0]["review_body"]))
                review_status = str(findings[0]["review_status"])
            verify()
            record_stage("summary")
            data = body.encode("utf-8")
            if len(data) > 768 * 1024:
                body = (
                    data[: 768 * 1024].decode("utf-8", errors="ignore")
                    + "\n\n[Review summary truncated]"
                )
            if not write_v6_step_summary(
                f"### ReviewSensei read-only review of `{config.head_sha}`\n\n{body}\n",
                sink=config.step_summary_sink,
            ):
                raise ReviewInputError(
                    "cannot write the analysis summary",
                    diagnostic="v6_analysis_summary_unavailable",
                )
            if held_publication is None:
                outcome = V6PilotRunOutcome(
                    status="analyzed",
                    slot_key=status.slot_key,
                    model_calls_started=calls,
                )
            else:
                self._emit_hold_summary(
                    config,
                    slot_key=status.slot_key,
                    blocker=held_publication.diagnostic or "v6_lease_hold",
                    model_calls=calls,
                    missing_evidence=(
                        f"Review coverage for this head is {review_status}. Publication is waiting for the previous writer's evidence.",
                    ),
                )
                outcome = replace(
                    held_publication,
                    model_calls_started=calls,
                    operation_model_calls_total=calls,
                    analyzed_head_sha=config.head_sha,
                )
        except (ReviewSenseiError, V6CoordinatorError) as exc:
            if isinstance(exc, V6FreshAnalysisError) and calls == "unknown":
                calls = (
                    exc.provider_calls if exc.provider_calls is not None else "unknown"
                )
            reason = (
                getattr(exc, "diagnostic", None)
                or f"v6_read_only_analysis_failed:{stage}"
            )
            self._emit_hold_summary(
                config, slot_key=config.slot_key, blocker=reason, model_calls=calls
            )
            outcome = replace(
                held_publication or V6PilotRunOutcome(status="hold"),
                diagnostic=reason,
                model_calls_started=calls,
                operation_model_calls_total=calls,
            )
        return self._write_outcome(config, outcome)

    def _pause_resumed_review(
        self, checkpoint: GitHubThrottleCheckpoint, error: GitHubHTTPRateLimitError
    ) -> RecoveryPaused:
        # The workflow already woke once. Report GitHub's next eligible time
        # without retrying the throttled credential to collect diagnostics.
        decision = evaluate_throttle_wait(
            error,
            max_in_job_sleep_seconds=0,
            remaining_job_seconds=0,
            now_epoch=self.clock(),
        )
        return RecoveryPaused(
            operation_id=checkpoint.operation_id,
            resume_after_epoch=decision.resume_after_epoch,
            checkpoint_state=checkpoint.progress,
            reason=decision.reason,
            throttled_credential=error.credential_kind,
            operation_model_calls_unknown=True,
        )

    def _write_admission_pause(
        self, config: V6PilotRunConfig, paused: RecoveryPaused
    ) -> V6PilotRunOutcome:
        return self._write_outcome(
            config,
            V6PilotRunOutcome(
                status="paused",
                diagnostic=paused.reason,
                recovery_outcome=paused,
                operation_model_calls_total="unknown",
            ),
        )

    def _checkpoint_pause(
        self, config: V6PilotRunConfig, checkpoint: GitHubThrottleCheckpoint
    ) -> V6PilotRunOutcome:
        scheduled = within_workflow_window(checkpoint)
        return self._write_admission_pause(
            config,
            RecoveryPaused(
                operation_id=checkpoint.operation_id,
                resume_after_epoch=checkpoint.eligible_at,
                checkpoint_state=checkpoint.progress,
                reason="v6_throttle_resume_pending"
                if scheduled
                else "v6_throttle_resume_requires_rerun",
                workflow_checkpoint=checkpoint,
            ),
        )

    def run(
        self,
        config: V6PilotRunConfig,
        *,
        resume: GitHubThrottleCheckpoint | None = None,
        observe_quota: Callable[[CredentialQuotaTracker], None] | None = None,
    ) -> V6PilotRunOutcome:
        """Execute one full v6 coordinator + PR-governed recovery lifecycle."""

        refuse_opaque_outbound()

        if resume is None:
            return self._run(config, resume=None, observe_quota=observe_quota)

        def pause_wake(error: GitHubHTTPRateLimitError) -> NoReturn:
            raise _ThrottlePausedSignal(
                self._pause_resumed_review(resume, error)
            ) from error

        with on_github_wake_throttle(pause_wake):
            try:
                return self._run(config, resume=resume, observe_quota=observe_quota)
            except _ThrottlePausedSignal as paused:
                return self._write_admission_pause(config, paused.outcome)

    def _run(
        self,
        config: V6PilotRunConfig,
        *,
        resume: GitHubThrottleCheckpoint | None,
        observe_quota: Callable[[CredentialQuotaTracker], None] | None,
    ) -> V6PilotRunOutcome:
        workflow_review = (
            config.workflow_operation is not None
            and config.workflow_operation.operation == "review"
            and config.workflow_operation.base_sha is not None
        )
        if resume is not None:
            if (
                not workflow_review
                or resume.operation_id != config.operation_id
                or resume.pr_head_sha != config.head_sha
            ):
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold", diagnostic="v6_throttle_checkpoint_superseded"
                    ),
                )
            if workflow_wait_seconds(resume, self.clock()) != 0:
                return self._checkpoint_pause(config, resume)
            assert config.workflow_operation is not None
            try:
                config.workflow_operation.verify()
            except GitHubHTTPRateLimitError as exc:
                return self._write_admission_pause(
                    config, self._pause_resumed_review(resume, exc)
                )
            except ReviewSenseiError as exc:
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold",
                        diagnostic=getattr(exc, "diagnostic", None)
                        or "v6_event_binding_invalid",
                    ),
                )
        if config.policy_root is not None:
            try:
                trusted_cfg = _load_trusted_configuration(config.policy_root)
            except ReviewInputError as exc:
                diag = exc.diagnostic or "v6_untrusted_policy_root"
                self._emit_hold_summary(
                    config,
                    slot_key=config.slot_key,
                    blocker=diag,
                    missing_evidence=(str(exc),),
                )
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold",
                        slot_key=config.slot_key,
                        diagnostic=diag,
                    ),
                )
            if trusted_cfg.github.operation_entry != "enabled":
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="skipped",
                        slot_key=config.slot_key,
                        diagnostic="v6_policy_operation_entry_disabled",
                    ),
                )
            if (
                config.event == GitHubEventKind.PULL_REQUEST
                and not trusted_cfg.github.automatic_reviews
            ):
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="skipped",
                        slot_key=config.slot_key,
                        diagnostic="v6_policy_automatic_reviews_disabled",
                    ),
                )
            if _is_reply_operation(config) and not trusted_cfg.github.mentions:
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="skipped",
                        slot_key=config.slot_key,
                        diagnostic="v6_policy_mentions_disabled",
                    ),
                )
            if not trusted_cfg.github.writes:
                if (
                    config.analyze_fresh_pr
                    and not _is_command_operation(config)
                    and resume is None
                ):
                    return self._analyze_read_only(config)
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="skipped",
                        slot_key=config.slot_key,
                        diagnostic="v6_policy_writes_disabled",
                    ),
                )

        read_only_client = DualCredentialGitHubClient(
            workflow_token_transport=self.workflow_token_transport,
            broker_app_transport=_FailClosedReadOnlyAppTransport(),
            is_ghec=self.is_ghec,
        )
        read_only_engine = V6RecoveryEngine(
            read_only_client,
            sleeper=self.sleeper,
            now_fn=self.clock,
        )

        try:
            slot_status = self.coordinator.status(
                pull_request=config.pull_request,
                slot_key=config.slot_key,
            )
        except V6CoordinatorError as exc:
            diag = exc.diagnostic or "v6_coordinator_status_failed"
            self._emit_hold_summary(
                config,
                slot_key=config.slot_key,
                blocker=diag,
                missing_evidence=(str(exc),),
            )
            return self._write_outcome(
                config,
                V6PilotRunOutcome(
                    status="hold",
                    slot_key=config.slot_key,
                    diagnostic=diag,
                ),
            )

        slot_key = slot_status.slot_key
        effective_expected_app_id = (
            config.expected_app_id
            if config.expected_app_id is not None
            else _app_id_from_slot_key(slot_key)
        )
        current_state = slot_status.state
        current_generation = slot_status.generation
        current_epoch = slot_status.lease_epoch
        token_cleared = slot_status.token_cleared
        anchor_comment_id = slot_status.owner_comment_id
        takeover_recon: TakeoverReconciliationResult | None = None

        def read_maintainer_state(
            comments: Sequence[Mapping[str, Any]] | None = None,
        ) -> V6MaintainerState:
            return load_v6_maintainer_state(
                comments=comments,
                dual_client=read_only_client,
                owner=config.owner,
                repo=config.repo,
                pull_request=config.pull_request,
                head_sha=config.head_sha,
                event=config.event,
                visibility=config.visibility,
                granted_scopes=config.granted_scopes,
                expected_app_id=effective_expected_app_id,
                expected_bot_login=config.expected_bot_login,
                expected_bot_user_id=config.expected_bot_user_id,
                now_epoch=self.clock(),
            )

        operation = config.workflow_operation
        fresh_pull_request_review = (
            config.event == GitHubEventKind.PULL_REQUEST
            and config.analyze_fresh_pr
            and resume is None
            and operation is not None
            and operation.operation == "review"
            and operation.head_sha == config.head_sha
            and not operation.review_remaining
            and not config.review_remaining
        )
        explicit_full_rescan = (
            config.event
            in {GitHubEventKind.ISSUE_COMMENT, GitHubEventKind.WORKFLOW_DISPATCH}
            and config.analyze_fresh_pr
            and resume is None
            and operation is not None
            and operation.operation == "review"
            and operation.full_rescan
            and operation.head_sha == config.head_sha
            and not operation.review_remaining
            and not config.review_remaining
        )
        same_head_review_remaining = (
            config.event
            in {GitHubEventKind.ISSUE_COMMENT, GitHubEventKind.WORKFLOW_DISPATCH}
            and config.analyze_fresh_pr
            and resume is None
            and operation is not None
            and operation.operation == "review"
            and (operation.review_remaining or config.review_remaining)
            and operation.head_sha == config.head_sha
            and not explicit_full_rescan
        )
        # Maintainer commands (e.g. override, accept-coverage-uncertainty) do not set
        # analyze_fresh_pr or review_remaining, and are restricted below to same-head
        # holds whose receipts are clean or attested zero-call mention-binding holds.
        same_head_maintainer_command = (
            config.event == GitHubEventKind.ISSUE_COMMENT
            and resume is None
            and operation is not None
            and operation.operation == "command"
            and _is_command_operation(config)
            and operation.head_sha == config.head_sha
        )
        inspect_held_predecessor = (
            current_state == "HOLD"
            and slot_status.last_reason_code
            in {
                "v6_lease_hold",
                "v6_lease_reconciliation_evidence_invalid",
                "v6_lease_slot_continuity_unproved",
                *ZERO_CALL_MENTION_HOLD_REASON_CODES,
            }
            and slot_status.owner_head_sha is not None
            and (
                (
                    fresh_pull_request_review
                    and slot_status.owner_head_sha != config.head_sha
                )
                # Explicit @reviewsensei rescan inspects held predecessors on either the
                # same head (prior analysis stop) or a moved head (stale-head recovery).
                or explicit_full_rescan
                or (
                    same_head_review_remaining
                    and slot_status.owner_head_sha == config.head_sha
                )
                or (
                    same_head_maintainer_command
                    and slot_status.owner_head_sha == config.head_sha
                    and slot_status.last_reason_code
                    in {
                        "v6_lease_hold",
                        "v6_lease_reconciliation_evidence_invalid",
                        "v6_lease_slot_continuity_unproved",
                        *ZERO_CALL_MENTION_HOLD_REASON_CODES,
                    }
                )
                or (
                    slot_status.last_reason_code in ZERO_CALL_MENTION_HOLD_REASON_CODES
                    and slot_status.owner_head_sha == config.head_sha
                )
            )
        )

        if current_state in {"ACTIVE", "DRAINING"} or (
            current_state == "RECONCILING" and not token_cleared
        ):
            try:
                drain_res = self.coordinator.drain(
                    slot_key=slot_key,
                    expected_generation=current_generation,
                    expected_lease_epoch=current_epoch,
                    predecessor_anchor_comment_id=anchor_comment_id,
                )
            except V6CoordinatorError as exc:
                diag = exc.diagnostic or "v6_lease_draining"
                self._emit_hold_summary(
                    config,
                    slot_key=slot_key,
                    blocker=diag,
                    missing_evidence=(str(exc),),
                )
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold",
                        slot_key=slot_key,
                        coordinator_state=current_state,
                        generation=current_generation,
                        lease_epoch=current_epoch,
                        diagnostic=diag,
                    ),
                )
            current_state = drain_res.state
            current_generation = drain_res.generation
            current_epoch = drain_res.lease_epoch
            token_cleared = drain_res.token_cleared
            if current_state == "HOLD" or not token_cleared:
                diag = (
                    "v6_lease_hold"
                    if current_state == "HOLD"
                    else "v6_lease_revocation_uncertain"
                )
                self._emit_hold_summary(
                    config,
                    slot_key=slot_key,
                    blocker=diag,
                    missing_evidence=(
                        f"revocation_status:{drain_res.revocation_status}",
                    ),
                )
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold",
                        slot_key=slot_key,
                        coordinator_state=current_state,
                        generation=current_generation,
                        lease_epoch=current_epoch,
                        diagnostic=diag,
                    ),
                )

        # Admission uses the safely drained generation before reconciliation or acquisition.
        throttle_ledger: ThrottleLedger | None = None
        admission_comments: list[Mapping[str, Any]] | None = None
        if (
            workflow_review
            and effective_expected_app_id is not None
            and (
                current_state == "IDLE"
                or (current_state == "RECONCILING" and token_cleared)
                or inspect_held_predecessor
            )
        ):
            try:
                admission_comments = read_only_engine.read_throttle_admission_comments(
                    operation_id=config.operation_id,
                    path=f"/repos/{config.owner}/{config.repo}/issues/{config.pull_request}/comments?per_page=100",
                    event=config.event,
                    visibility=config.visibility,
                    granted_scopes=config.granted_scopes,
                    allow_short_waits=resume is None,
                )
                throttle_ledger = ThrottleLedger.from_comments(
                    config.operation_id,
                    config.head_sha,
                    effective_expected_app_id,
                    admission_comments,
                    expected_bot_login=config.expected_bot_login,
                    expected_bot_user_id=config.expected_bot_user_id,
                    include_prior_batches=operation is not None
                    and not operation.full_rescan,
                )
                route = throttle_ledger.route(
                    resume,
                    generation=current_generation,
                    run_id=config.run_id,
                    run_attempt=config.run_attempt,
                    now=self.clock(),
                )
                if route == "claimed":
                    return self._write_outcome(
                        config,
                        V6PilotRunOutcome(
                            status="skipped",
                            diagnostic="v6_throttle_resume_already_claimed",
                            operation_model_calls_total="unknown",
                        ),
                    )
                if route == "pending":
                    ticket = throttle_ledger.checkpoint
                    assert ticket is not None
                    return self._checkpoint_pause(config, ticket)
            except _ThrottlePausedSignal as paused:
                return self._write_admission_pause(config, paused.outcome)
            except ReviewSenseiError as exc:
                if resume is not None and isinstance(exc, GitHubHTTPRateLimitError):
                    return self._write_admission_pause(
                        config, self._pause_resumed_review(resume, exc)
                    )
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold",
                        diagnostic=getattr(exc, "diagnostic", None)
                        or "v6_throttle_checkpoint_unverified",
                        # Admission spent no calls in this run, but could not
                        # authenticate the prior operation's accounting.
                        operation_model_calls_total="unknown",
                    ),
                )
        elif resume is not None:
            return self._write_outcome(
                config,
                V6PilotRunOutcome(
                    status="hold",
                    diagnostic="v6_throttle_resume_writer_unavailable",
                ),
            )

        if current_state == "HOLD" and not inspect_held_predecessor:
            diag = slot_status.last_reason_code or "v6_lease_hold"
            hold_op_total: int | Literal["unknown"] = "unknown"
            try:
                ro_total, ro_unknown = (
                    read_only_engine.summarize_operation_provider_calls_read_only(
                        owner=config.owner,
                        repo=config.repo,
                        pull_request=config.pull_request,
                        operation_id=config.operation_id,
                        event=config.event,
                        visibility=config.visibility,
                        granted_scopes=config.granted_scopes,
                        expected_app_id=effective_expected_app_id,
                        expected_bot_login=config.expected_bot_login,
                        expected_bot_user_id=config.expected_bot_user_id,
                    )
                )
                hold_op_total = _format_operation_calls(
                    ro_total, ro_unknown, fallback=0
                )
            except Exception:
                hold_op_total = "unknown"
            self._emit_hold_summary(config, slot_key=slot_key, blocker=diag)
            return self._write_outcome(
                config,
                V6PilotRunOutcome(
                    status="hold",
                    slot_key=slot_key,
                    coordinator_state=current_state,
                    generation=current_generation,
                    lease_epoch=current_epoch,
                    diagnostic=diag,
                    model_calls_started=0,
                    operation_model_calls_total=hold_op_total,
                ),
            )

        if current_state == "RECONCILING" or inspect_held_predecessor:

            def publication_context(
                source_was_rescan: bool,
            ) -> V6FreshAnalysisContext | None:
                # Preparation reads frozen GitHub inputs. The proof never invokes the provider.
                loader = _build_fresh_analysis_context_loader(
                    replace(config, expected_app_id=effective_expected_app_id),
                    workflow_token_transport=self.workflow_token_transport,
                    is_ghec=self.is_ghec,
                    clock=self.clock,
                    include_prior_findings=not source_was_rescan,
                )
                return loader() if loader is not None else None

            try:
                _, _, _, takeover_scope = _resolve_current_scope(config)
            except (ReviewSenseiError, OSError, ValueError):
                fallback_base = (
                    config.workflow_operation.base_sha
                    if config.workflow_operation is not None
                    and config.workflow_operation.base_sha is not None
                    else config.base_sha
                )
                takeover_scope = {
                    k: v
                    for k, v in (
                        ("base_sha", fallback_base),
                        ("policy_digest", config.policy_digest),
                        ("configuration_digest", config.configuration_digest),
                    )
                    if v is not None
                }

            try:
                takeover_recon = read_only_engine.reconcile_takeover_read_only(
                    owner=config.owner,
                    repo=config.repo,
                    repository_id=config.repository_id,
                    pull_request=config.pull_request,
                    slot_key=slot_key,
                    event=config.event,
                    visibility=config.visibility,
                    granted_scopes=config.granted_scopes,
                    old_generation=current_generation,
                    old_lease_epoch=current_epoch,
                    expected_app_id=effective_expected_app_id,
                    expected_bot_login=config.expected_bot_login,
                    expected_bot_user_id=config.expected_bot_user_id,
                    mac_verifier=config.mac_verifier,
                    affirmative_non_submission_ops=(
                        (config.operation_id,)
                        if config.affirmative_non_submission
                        else ()
                    ),
                    graphql_query=config.graphql_query,
                    step_summary_sink=config.step_summary_sink,
                    operation_id=config.operation_id,
                    current_head_sha=config.head_sha,
                    provider_rates=config.provider_rates,
                    fresh_pull_request_review=fresh_pull_request_review,
                    allow_same_head_rescan=explicit_full_rescan,
                    allow_same_head_review_remaining=same_head_review_remaining,
                    token_cleared=token_cleared,
                    read_drained_slot=(
                        lambda: self.coordinator.status(
                            pull_request=config.pull_request, slot_key=slot_key
                        )
                    )
                    if slot_status.state in {"ACTIVE", "DRAINING"}
                    or (
                        slot_status.state == "RECONCILING"
                        and not slot_status.token_cleared
                    )
                    else None,
                    inventory_slot=slot_status
                    if workflow_review
                    and operation is not None
                    and not operation.targeted_reassessment
                    and config.effect_kind == "pr_review_publish"
                    else None,
                    publication_context=publication_context
                    if same_head_review_remaining
                    else None,
                    current_scope=takeover_scope or None,
                )
            except _ThrottlePausedSignal as paused:
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="paused",
                        diagnostic=paused.outcome.reason,
                        recovery_outcome=paused.outcome,
                        operation_model_calls_total="unknown",
                        slot_key=slot_key,
                        coordinator_state=current_state,
                    ),
                )
            zero_call_mention_cleared = False
            if (
                takeover_recon.blocker == "unresolved_durable_hold"
                and takeover_recon.unresolved_holds
                and effective_expected_app_id is not None
            ):
                takeover_recon = reconcile_zero_call_mention_binding_hold(
                    dual_client=read_only_client,
                    takeover_recon=takeover_recon,
                    owner=config.owner,
                    repo=config.repo,
                    pull_request=config.pull_request,
                    slot_key=slot_key,
                    current_generation=current_generation,
                    current_epoch=current_epoch,
                    current_operation_id=config.operation_id,
                    event=config.event,
                    visibility=config.visibility,
                    granted_scopes=config.granted_scopes,
                    expected_app_id=effective_expected_app_id,
                    expected_bot_login=config.expected_bot_login,
                    expected_bot_user_id=config.expected_bot_user_id,
                    now_epoch=self.clock(),
                )
                zero_call_mention_cleared = (
                    takeover_recon.blocker is None
                    and takeover_recon.prior_analysis_hold_comment_id is not None
                )
            reconcile_anchor_comment_id = takeover_recon.old_owner_comment_id
            if takeover_recon.old_owner_comment_id is not None:
                anchor_comment_id = takeover_recon.old_owner_comment_id
            elif takeover_recon.anchor_comment_id is not None:
                anchor_comment_id = takeover_recon.anchor_comment_id

            recon_evidence: Mapping[str, Any] = (
                takeover_recon.reconciliation_evidence
                if takeover_recon.reconciliation_evidence is not None
                else {
                    "old_generation": max(1, current_generation),
                    "intent_resolutions": [],
                    **(
                        {"old_owner_comment_id": reconcile_anchor_comment_id}
                        if reconcile_anchor_comment_id is not None
                        else {}
                    ),
                }
            )
            raw_resolutions = recon_evidence.get("intent_resolutions")
            current_gen_intent_anchor_cid = (
                next(
                    (
                        item["intent_comment_id"]
                        for item in raw_resolutions
                        if isinstance(item, Mapping)
                        and type(item.get("intent_comment_id")) is int
                        and item["intent_comment_id"] > 0
                        and item.get("resolution")
                        in {
                            "receipt_present",
                            "adopted_effect",
                            "proved_not_submitted",
                        }
                    ),
                    None,
                )
                if recon_evidence.get("old_generation") == current_generation
                and isinstance(raw_resolutions, Sequence)
                else None
            )
            reconciled_head_sha = config.head_sha
            gen_owners = [
                owner_rec
                for owner_rec in takeover_recon.owner_lineage
                if owner_rec.generation == current_generation
            ]
            if gen_owners:
                reconciled_head_sha = gen_owners[-1].pr_head_sha
            elif (
                slot_status.owner_head_sha is not None
                and _SHA1_40_RE.fullmatch(slot_status.owner_head_sha) is not None
            ):
                reconciled_head_sha = slot_status.owner_head_sha
            elif takeover_recon.adopted_effects and (
                _SHA1_40_RE.fullmatch(takeover_recon.adopted_effects[0][0].pr_head_sha)
                is not None
            ):
                reconciled_head_sha = takeover_recon.adopted_effects[0][0].pr_head_sha

            # Publication and current-head analysis have separate admission checks.
            # Bind the old writer before asking the Worker for a read-only reservation.
            independent_head = (
                fresh_pull_request_review
                and effective_expected_app_id is not None
                and reconciled_head_sha != config.head_sha
                and reconciled_head_sha == slot_status.owner_head_sha
                and len(gen_owners) == 1
                and gen_owners[0].slot_key == slot_key
                and gen_owners[0].lease_epoch == current_epoch
                and gen_owners[0].operation_id != config.operation_id
            )

            rescan_comment_id = (
                operation.source_id
                if (
                    explicit_full_rescan
                    and operation is not None
                    and type(operation.source_id) is int
                    and operation.source_id > 0
                    and token_cleared
                )
                else None
            )
            # A failed pre-plan proof (including a refused Gate 2) is never a
            # fresh budget, a read-only claim, or an instruction to retry.
            inventory_recovery = takeover_recon.recovered_inventory_hold is not None
            inventory_blocked = (
                "inventory_hold_witness" in takeover_recon.missing_evidence
                or any(
                    h.reason_code in PREPLAN_HOLD_REASONS
                    for h in takeover_recon.unresolved_holds
                )
            )
            may_analyze_read_only = not (inventory_blocked or inventory_recovery) and (
                independent_head or rescan_comment_id is not None
            )

            def analyze_while_publication_held(diagnostic: str) -> V6PilotRunOutcome:
                held = V6PilotRunOutcome(
                    status="hold",
                    slot_key=slot_key,
                    coordinator_state=current_state,
                    generation=current_generation,
                    lease_epoch=current_epoch,
                    takeover_reconciliation=takeover_recon,
                    diagnostic=diagnostic,
                )
                stage: V6ReadOnlyAnalysisStage = "event_verification"
                try:
                    assert operation is not None
                    operation.verify()
                    stage = "maintainer_state"
                    if read_maintainer_state().paused:
                        return self._write_outcome(
                            config,
                            replace(
                                held,
                                status="skipped",
                                diagnostic="v6_paused_by_maintainer",
                            ),
                        )
                except ReviewSenseiError as exc:
                    reason = (
                        getattr(exc, "diagnostic", None)
                        or f"v6_read_only_analysis_failed:{stage}"
                    )
                    self._emit_hold_summary(config, slot_key=slot_key, blocker=reason)
                    return self._write_outcome(config, replace(held, diagnostic=reason))
                if rescan_comment_id is not None:
                    return self._analyze_read_only(
                        config,
                        held_publication=held,
                        rescan_comment_id=rescan_comment_id,
                    )
                return self._analyze_read_only(config, held_publication=held)

            try:
                if inventory_blocked:
                    raise V6CoordinatorError(
                        "Inventory evidence could not be proved.",
                        diagnostic=takeover_recon.blocker or "unresolved_durable_hold",
                    )
                if may_analyze_read_only and takeover_recon.blocker is not None:
                    return analyze_while_publication_held(takeover_recon.blocker)
                hold_cid = (
                    takeover_recon.prior_analysis_hold_comment_id
                    or takeover_recon.verified_lost_write_hold_comment_id
                )
                # Ownerless holds use the inherited, digest-bound owner route below.
                # This route retains the current generation's owner anchor.
                stale_head_orphaned_recovery = (
                    inspect_held_predecessor
                    and hold_cid is None
                    and token_cleared
                    and slot_status.last_reason_code == "v6_lease_hold"
                    and len(gen_owners) == 1
                    and anchor_comment_id is not None
                    and reconciled_head_sha == slot_status.owner_head_sha
                    and config.head_sha != slot_status.owner_head_sha
                    and takeover_recon.blocker is None
                )
                if (
                    hold_cid is not None
                    or explicit_full_rescan
                    or same_head_review_remaining
                    or same_head_maintainer_command
                    or stale_head_orphaned_recovery
                    or slot_status.last_reason_code
                    in ZERO_CALL_MENTION_HOLD_REASON_CODES
                ) and operation is not None:
                    operation.verify()
                if inspect_held_predecessor:
                    verified_zero_call_mention_hold = (
                        (
                            takeover_recon.reconciled_zero_call_mention_hold
                            or zero_call_mention_cleared
                        )
                        and hold_cid is not None
                        and hold_cid == takeover_recon.prior_analysis_hold_comment_id
                        and isinstance(recon_evidence, Mapping)
                        and type(recon_evidence.get("old_generation")) is int
                        and recon_evidence.get("old_generation") == current_generation
                        and len(gen_owners) == 1
                        and gen_owners[0].slot_key == slot_key
                        and gen_owners[0].generation == current_generation
                        and gen_owners[0].lease_epoch == current_epoch
                        and gen_owners[0].pr_head_sha == slot_status.owner_head_sha
                        and _MENTION_EFFECT_RE.fullmatch(gen_owners[0].operation_id)
                        is not None
                        and takeover_recon.reconciliation_outcome
                        in {
                            "clean_receipts",
                            "adopted_missing_receipt",
                            "proved_not_submitted",
                        }
                        and not takeover_recon.unresolved_holds
                        and takeover_recon.blocker is None
                    )
                    same_head_command_lease_hold_only = (
                        same_head_maintainer_command
                        and slot_status.last_reason_code == "v6_lease_hold"
                        and not explicit_full_rescan
                        and not same_head_review_remaining
                        and not stale_head_orphaned_recovery
                    )
                    reconcilable_hold_reason = (
                        (
                            slot_status.last_reason_code == "v6_lease_hold"
                            and (
                                not same_head_command_lease_hold_only
                                or verified_zero_call_mention_hold
                            )
                        )
                        or (
                            slot_status.last_reason_code
                            in {
                                "v6_lease_reconciliation_evidence_invalid",
                                "v6_lease_slot_continuity_unproved",
                            }
                            and takeover_recon.reconciliation_outcome
                            in {
                                "clean_receipts",
                                "adopted_missing_receipt",
                                "proved_not_submitted",
                            }
                        )
                        or (
                            slot_status.last_reason_code
                            in ZERO_CALL_MENTION_HOLD_REASON_CODES
                            and verified_zero_call_mention_hold
                        )
                    )
                    verified_owner_anchor_cid = (
                        takeover_recon.old_owner_comment_id
                        if (
                            takeover_recon.old_owner_comment_id is not None
                            and takeover_recon.old_owner_comment_id == anchor_comment_id
                            and len(gen_owners) == 1
                            and gen_owners[0].slot_key == slot_key
                            and gen_owners[0].generation == current_generation
                            and gen_owners[0].lease_epoch == current_epoch
                            and gen_owners[0].pr_head_sha == slot_status.owner_head_sha
                        )
                        else None
                    )
                    ownerless_evidence_invalid_recovery = (
                        hold_cid is None
                        and verified_owner_anchor_cid is None
                        and slot_status.last_reason_code
                        == "v6_lease_reconciliation_evidence_invalid"
                        and token_cleared
                        and takeover_recon.old_owner_comment_id is None
                        and not takeover_recon.unresolved_holds
                        and takeover_recon.blocker is None
                        and reconcilable_hold_reason
                        and reconciled_head_sha == slot_status.owner_head_sha
                        and current_gen_intent_anchor_cid is not None
                    )
                    predecessor_owners = [
                        owner_rec
                        for owner_rec in takeover_recon.owner_lineage
                        if owner_rec.generation == current_generation - 1
                    ]
                    # OwnerMarkerRecord has no comment ID. Its canonical digest
                    # binds to the slot's retained owner ID; the coordinator
                    # independently reads that exact comment. Older generations
                    # remain part of the authenticated lineage.
                    ownerless_prior_owner_recovery = (
                        hold_cid is None
                        and verified_owner_anchor_cid is None
                        and slot_status.last_reason_code
                        in {"v6_lease_slot_continuity_unproved", "v6_lease_hold"}
                        and token_cleared
                        and slot_status.reservation_id is None
                        and slot_status.owner_comment_id is not None
                        and slot_status.owner_record_sha256 is not None
                        and not gen_owners
                        and len(predecessor_owners) == 1
                        and predecessor_owners[0].slot_key == slot_key
                        and predecessor_owners[0].lease_epoch < current_epoch
                        and canonical_sha256(record_to_dict(predecessor_owners[0]))
                        == slot_status.owner_record_sha256
                        and recon_evidence.get("old_generation") == current_generation
                        and raw_resolutions == []
                        and not takeover_recon.unresolved_holds
                        and takeover_recon.blocker is None
                        and reconcilable_hold_reason
                        and reconciled_head_sha == slot_status.owner_head_sha
                        and config.head_sha != slot_status.owner_head_sha
                    )
                    require_durable_hold_cid = (
                        slot_status.last_reason_code
                        in ZERO_CALL_MENTION_HOLD_REASON_CODES
                        or same_head_command_lease_hold_only
                    )
                    resolve_cid = (
                        hold_cid
                        if hold_cid is not None
                        else (
                            None
                            if (
                                require_durable_hold_cid
                                or stale_head_orphaned_recovery
                                or ownerless_evidence_invalid_recovery
                                or ownerless_prior_owner_recovery
                            )
                            else (
                                verified_owner_anchor_cid
                                if not takeover_recon.unresolved_holds
                                and reconcilable_hold_reason
                                else None
                            )
                        )
                    )
                    resolve_anchor_cid = (
                        (
                            slot_status.owner_comment_id
                            if ownerless_prior_owner_recovery
                            else current_gen_intent_anchor_cid
                        )
                        if (
                            ownerless_evidence_invalid_recovery
                            or ownerless_prior_owner_recovery
                        )
                        else (
                            reconcile_anchor_comment_id
                            if hold_cid is not None
                            else anchor_comment_id
                        )
                    )
                    attested_continuity_owner_match = (
                        len(gen_owners) == 1
                        and gen_owners[0].slot_key == slot_key
                        and gen_owners[0].generation == current_generation
                        and gen_owners[0].lease_epoch == current_epoch
                        and slot_status.owner_run_id is not None
                        and gen_owners[0].run_id == slot_status.owner_run_id
                        and slot_status.owner_run_attempt is not None
                        and gen_owners[0].run_attempt == slot_status.owner_run_attempt
                        and slot_status.owner_head_sha is not None
                        and gen_owners[0].pr_head_sha == slot_status.owner_head_sha
                        and slot_status.owner_workflow_sha is not None
                        and gen_owners[0].workflow_sha == slot_status.owner_workflow_sha
                    )
                    active_crash_reservation_match = (
                        attested_continuity_owner_match
                        and slot_status.reservation_id is not None
                        and gen_owners[0].reservation_id == slot_status.reservation_id
                    )
                    post_drain_cleared_continuity_match = (
                        attested_continuity_owner_match
                        and token_cleared
                        and slot_status.reservation_id is None
                        and slot_status.owner_comment_id != resolve_cid
                    )
                    continuity_hold_owner_anchored = (
                        hold_cid is None
                        and verified_owner_anchor_cid is not None
                        and resolve_cid == verified_owner_anchor_cid
                        and (
                            active_crash_reservation_match
                            or post_drain_cleared_continuity_match
                        )
                    )
                    continuity_hold_revokes_on_resolve = (
                        slot_status.last_reason_code
                        == "v6_lease_slot_continuity_unproved"
                        and active_crash_reservation_match
                        and (continuity_hold_owner_anchored or hold_cid is not None)
                    )
                    if (
                        (
                            resolve_cid is None
                            and not stale_head_orphaned_recovery
                            and not ownerless_evidence_invalid_recovery
                            and not ownerless_prior_owner_recovery
                        )
                        or (
                            not token_cleared and not continuity_hold_revokes_on_resolve
                        )
                        or (
                            slot_status.last_reason_code
                            == "v6_lease_slot_continuity_unproved"
                            and hold_cid is None
                            and not continuity_hold_owner_anchored
                            and not ownerless_prior_owner_recovery
                        )
                        or not reconcilable_hold_reason
                        or (hold_cid is None and resolve_anchor_cid is None)
                        or reconciled_head_sha != slot_status.owner_head_sha
                        or takeover_recon.blocker is not None
                        or operation is None
                    ):
                        if may_analyze_read_only:
                            return analyze_while_publication_held(
                                slot_status.last_reason_code or "v6_lease_hold"
                            )
                        raise V6CoordinatorError(
                            "The prior writer still has unresolved evidence.",
                            diagnostic=takeover_recon.blocker
                            or slot_status.last_reason_code
                            or "v6_lease_hold",
                        )
                    transition = self.coordinator.resolve_hold(
                        slot_key=slot_key,
                        generation=current_generation,
                        hold_record_comment_id=resolve_cid,
                        resolution_kind="enter_reconcile",
                        anchor_comment_id=resolve_anchor_cid,
                    )
                    if (
                        transition.slot_key,
                        transition.state,
                        transition.generation,
                        transition.lease_epoch,
                    ) != (slot_key, "RECONCILING", current_generation, current_epoch):
                        raise V6CoordinatorError(
                            "The prior writer changed during hold reconciliation.",
                            diagnostic="v6_lease_slot_continuity_unproved",
                        )
                    if (
                        not token_cleared
                        or slot_status.last_reason_code
                        == "v6_lease_slot_continuity_unproved"
                    ):
                        post_resolve_status = self.coordinator.status(
                            pull_request=config.pull_request,
                            slot_key=slot_key,
                        )
                        if (
                            post_resolve_status.slot_key != slot_key
                            or post_resolve_status.state != "RECONCILING"
                            or post_resolve_status.generation != current_generation
                            or post_resolve_status.lease_epoch != current_epoch
                            or not post_resolve_status.token_cleared
                        ):
                            raise V6CoordinatorError(
                                "The prior writer token was not cleared during hold resolution.",
                                diagnostic="v6_lease_revocation_uncertain",
                            )
                        token_cleared = True
                    current_state = transition.state
                comp = self._complete_reconcile_with_cursor_resume(
                    slot_key=slot_key,
                    generation=current_generation,
                    reconciliation_outcome=takeover_recon.reconciliation_outcome,
                    reconciliation_evidence=recon_evidence,
                    anchor_comment_id=reconcile_anchor_comment_id,
                    head_sha=reconciled_head_sha,
                )
                if inventory_recovery and (
                    comp.slot_key,
                    comp.generation,
                    comp.lease_epoch,
                    comp.state,
                ) != (slot_key, current_generation, current_epoch, "IDLE"):
                    raise V6CoordinatorError(
                        "Inventory reconciliation was not confirmed.",
                        diagnostic="v6_lease_slot_continuity_unproved",
                    )
            except (V6CoordinatorError, ReviewSenseiError) as exc:
                diag = getattr(exc, "diagnostic", None) or "v6_lease_reconciling"
                if (
                    isinstance(exc, V6CoordinatorError)
                    and may_analyze_read_only
                    and diag == "v6_lease_reconciliation_evidence_invalid"
                    and (
                        rescan_comment_id is not None
                        or (
                            independent_head
                            and recon_evidence.get("intent_resolutions")
                        )
                    )
                ):
                    # The coordinator's targeted native read is authoritative for
                    # publication. The new head can still use read-only admission.
                    return analyze_while_publication_held(diag)
                self._emit_hold_summary(
                    config,
                    slot_key=slot_key,
                    blocker=diag,
                    missing_evidence=(str(exc),),
                )
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold",
                        slot_key=slot_key,
                        coordinator_state=current_state,
                        generation=current_generation,
                        lease_epoch=current_epoch,
                        takeover_reconciliation=takeover_recon,
                        diagnostic=diag,
                        model_calls_started=0,
                        operation_model_calls_total=_format_operation_calls(
                            takeover_recon.operation_model_calls_total,
                            takeover_recon.operation_model_calls_unknown,
                            fallback=0,
                        ),
                    ),
                )
            current_state = comp.state
            current_generation = comp.generation
            current_epoch = comp.lease_epoch
            if current_state == "IDLE":
                # After reconciliation returns the slot to IDLE, anchor_comment_id
                # must match the reconciled generation's owner (None when ownerless)
                # rather than keeping an older generation's inherited owner anchor.
                anchor_comment_id = reconcile_anchor_comment_id
            if current_state != "IDLE" or takeover_recon.reconciliation_outcome in {
                "ambiguous_hold",
                "incomplete",
            }:
                diag = takeover_recon.blocker or "v6_lease_hold"
                if may_analyze_read_only and current_state in {"HOLD", "RECONCILING"}:
                    return analyze_while_publication_held(diag)
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold",
                        slot_key=slot_key,
                        coordinator_state=current_state,
                        generation=current_generation,
                        lease_epoch=current_epoch,
                        takeover_reconciliation=takeover_recon,
                        diagnostic=diag,
                        model_calls_started=0,
                        operation_model_calls_total=_format_operation_calls(
                            takeover_recon.operation_model_calls_total,
                            takeover_recon.operation_model_calls_unknown,
                            fallback=0,
                        ),
                    ),
                )

        # Only authenticated acquire can distinguish an in-flight reservation
        # from a pre-mint crash or a mint that needs credential reconciliation.
        if current_state not in {"IDLE", "RESERVED", "MINTING"}:
            diag = f"v6_unexpected_coordinator_state:{current_state}"
            self._emit_hold_summary(config, slot_key=slot_key, blocker=diag)
            return self._write_outcome(
                config,
                V6PilotRunOutcome(
                    status="hold",
                    slot_key=slot_key,
                    coordinator_state=current_state,
                    generation=current_generation,
                    lease_epoch=current_epoch,
                    takeover_reconciliation=takeover_recon,
                    diagnostic=diag,
                    model_calls_started=0,
                    operation_model_calls_total=(
                        _format_operation_calls(
                            takeover_recon.operation_model_calls_total,
                            takeover_recon.operation_model_calls_unknown,
                            fallback=0,
                        )
                        if takeover_recon is not None
                        else 0
                    ),
                ),
            )

        pre_loaded_maintainer_state: V6MaintainerState | None = None
        if (
            config.event == GitHubEventKind.PULL_REQUEST
            or resume is not None
            or config.require_published_verdict
            or same_head_review_remaining
        ):
            try:
                pre_loaded_maintainer_state = read_maintainer_state(
                    admission_comments if takeover_recon is None else None
                )
            except ReviewSenseiError as exc:
                if resume is not None and isinstance(exc, GitHubHTTPRateLimitError):
                    return self._write_admission_pause(
                        config, self._pause_resumed_review(resume, exc)
                    )
                diag = (
                    getattr(exc, "diagnostic", None)
                    or "v6_maintainer_state_load_failed"
                )
                self._emit_hold_summary(
                    config,
                    slot_key=slot_key,
                    blocker=diag,
                    missing_evidence=(redact_secrets(str(exc)),),
                )
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold",
                        slot_key=slot_key,
                        coordinator_state=current_state,
                        generation=current_generation,
                        lease_epoch=current_epoch,
                        takeover_reconciliation=takeover_recon,
                        diagnostic=diag,
                    ),
                )
            if pre_loaded_maintainer_state.paused:
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="skipped",
                        slot_key=slot_key,
                        coordinator_state=current_state,
                        generation=current_generation,
                        lease_epoch=current_epoch,
                        takeover_reconciliation=takeover_recon,
                        diagnostic="v6_paused_by_maintainer",
                    ),
                )

        if config.workflow_operation is not None:
            try:
                config.workflow_operation.verify()
            except ReviewSenseiError as exc:
                if resume is not None and isinstance(exc, GitHubHTTPRateLimitError):
                    return self._write_admission_pause(
                        config, self._pause_resumed_review(resume, exc)
                    )
                reason = getattr(exc, "diagnostic", None) or "v6_event_binding_invalid"
                self._emit_hold_summary(config, slot_key=slot_key, blocker=reason)
                return self._write_outcome(
                    config,
                    V6PilotRunOutcome(
                        status="hold",
                        slot_key=slot_key,
                        diagnostic=reason,
                        operation_model_calls_total=_format_operation_calls(
                            takeover_recon.operation_model_calls_total,
                            takeover_recon.operation_model_calls_unknown,
                            fallback=0,
                        )
                        if takeover_recon is not None
                        else 0,
                    ),
                )
        try:
            grant = self.coordinator.acquire(
                pull_request=config.pull_request,
                head_sha=config.head_sha,
                capabilities=config.capabilities,
                operation_id=config.operation_id,
                predecessor_anchor_comment_id=anchor_comment_id,
            )
        except V6CoordinatorError as exc:
            diag = exc.diagnostic or "v6_lease_acquire_refused"
            reported_state = exc.slot_state.get("state") if exc.slot_state else None
            if (
                not isinstance(reported_state, str)
                or reported_state not in COORDINATOR_STATES
            ):
                reported_state = None
            self._emit_hold_summary(
                config, slot_key=slot_key, blocker=diag, missing_evidence=(str(exc),)
            )
            return self._write_outcome(
                config,
                V6PilotRunOutcome(
                    status="hold",
                    slot_key=slot_key,
                    coordinator_state=reported_state,
                    generation=current_generation,
                    lease_epoch=current_epoch,
                    takeover_reconciliation=takeover_recon,
                    diagnostic=diag,
                ),
            )

        lease_released = False
        final_state = grant.state
        outcome_status = "hold"
        diag_code: str | None = None
        recovery_outcome: RecoveryOutcome | None = None
        current_gen_owner_cid: int | None = None
        current_gen_resolutions: list[dict[str, Any]] = []
        receipt_verified_before_release = False
        post_check_run_id: int | None = None
        post_check_conclusion: str | None = None
        published_verdict: int | None = None
        post_approval_review_id: int | None = None
        post_resolved_thread_ids: tuple[str, ...] = ()
        post_delivery_diagnostics: tuple[str, ...] = ()
        captured_delivery_integrity: list[dict[str, Any]] = []
        post_integrity_verified = False
        clear_delivery_observation: Callable[[], None] | None = None
        approval_writer: V6ApprovalWriter | None = None
        post_delivery_client: DualCredentialGitHubClient | None = None
        post_maintainer_state: V6MaintainerState | None = pre_loaded_maintainer_state
        post_reassessed_fps: tuple[str, ...] = ()
        post_review_payloads: Sequence[Mapping[str, Any]] | None = None
        post_extra_resolved_fps: tuple[str, ...] = ()
        post_inventory_sha256: str | None = None

        def preserve_completed_calls(
            paused: RecoveryPaused, prior: RecoveryOutcome | None
        ) -> RecoveryPaused:
            if isinstance(prior, RecoveryCompleted):
                return replace(
                    paused,
                    model_calls_started=prior.model_calls_started,
                    provider_usage=prior.provider_usage,
                    operation_model_calls_total=prior.operation_model_calls_total,
                    operation_model_calls_unknown=prior.operation_model_calls_total
                    is None,
                )
            return paused

        skip_post_delivery = False
        current_binding: V6ReviewBinding | None = None
        effective_configuration = default_configuration()
        pending_usage_overflow: dict[str, Callable[[], Mapping[str, Any]]] = {}
        try:
            app_transport = self.app_transport_factory(grant)
            dual_client = DualCredentialGitHubClient(
                workflow_token_transport=self.workflow_token_transport,
                broker_app_transport=app_transport,
                is_ghec=self.is_ghec,
            )
            post_delivery_client = dual_client
            if observe_quota is not None:
                observe_quota(dual_client.workflow_quota)
            fence_verifier = (
                self.broker_fence_verifier
                if self.broker_fence_verifier is not None
                else self._default_fence_verifier(
                    config=config, grant=grant, client=dual_client
                )
            )
            adopted_count = (
                len(takeover_recon.adopted_effects) if takeover_recon is not None else 0
            )
            engine = V6RecoveryEngine(
                dual_client,
                throttle_ledger=throttle_ledger,
                sleeper=self.sleeper,
                now_fn=self.clock,
                broker_fence_verifier=fence_verifier,
                usage_caller_allowance=config.usage_caller_allowance,
                usage_coordinator_requests=lambda: max(
                    4, int(getattr(self.coordinator, "observed_exchange_requests", 0))
                ),
                mutation_bound=MutationSanityBound(
                    # Accommodate up to ~250 batches (2 ledger writes each) plus
                    # owner, plan, result, intent, and receipt writes.
                    max_writes=max(
                        DEFAULT_MUTATION_SANITY_MAX_WRITES,
                        512 + (adopted_count * 2),
                    )
                ),
            )
            analysis_config = replace(
                config, expected_app_id=effective_expected_app_id or grant.app_id
            )
            is_full_rescan = (
                config.workflow_operation is not None
                and config.workflow_operation.full_rescan
            )
            fresh_context_loader = _build_fresh_analysis_context_loader(
                analysis_config,
                workflow_token_transport=self.workflow_token_transport,
                is_ghec=self.is_ghec,
                clock=self.clock,
                include_prior_findings=not is_full_rescan,
            )
            fresh_context_loader_no_prior = (
                _build_fresh_analysis_context_loader(
                    analysis_config,
                    workflow_token_transport=self.workflow_token_transport,
                    is_ghec=self.is_ghec,
                    clock=self.clock,
                    include_prior_findings=False,
                )
                if not is_full_rescan
                else None
            )
            (
                effective_configuration,
                resolved_policy_digest,
                resolved_config_digest,
                _,
            ) = _resolve_current_scope(config)

            current_binding = V6ReviewBinding(
                config.workflow_operation.base_sha
                if config.workflow_operation
                else config.base_sha,
                resolved_policy_digest,
                resolved_config_digest,
            )

            now_ms = int(self.clock() * 1000)
            owner_marker = OwnerMarkerRecord(
                record_id=(
                    f"owner:{config.operation_id}:{grant.generation}:{grant.lease_epoch}"
                ),
                slot_key=grant.slot_key,
                generation=grant.generation,
                lease_epoch=grant.lease_epoch,
                reservation_id=grant.reservation_id,
                operation_id=config.operation_id,
                run_id=str(config.run_id),
                run_attempt=config.run_attempt,
                pr_head_sha=grant.head_sha,
                workflow_sha=config.workflow_sha,
                acquired_at=_iso_utc_from_ms(now_ms),
                expires_at=_iso_utc_from_ms(grant.token_expires_at_ms),
                coordinator_attestation_mac=grant.coordinator_attestation_mac,
            )
            proof = grant.to_ownership_proof(
                operation_id=config.operation_id,
                run_id=config.run_id,
                run_attempt=config.run_attempt,
            )
            delivery_integrity_transform: Callable[[Any], Any] | None = None
            if config.delivery_integrity_contract is not None:
                di_base_sha = config.base_sha or (
                    config.workflow_operation.base_sha
                    if config.workflow_operation is not None
                    else None
                )
                if di_base_sha is None or (
                    config.delivery_integrity_repo_path is None
                    and not config.delivery_integrity_use_github_api
                ):
                    # Caught by run()'s fail-closed (ReviewSenseiError, V6CoordinatorError)
                    # handler, emitting a fenced RecoveryHold outcome without releasing lease.
                    raise ReviewInputError(
                        "hosted delivery integrity requires base_sha and "
                        "delivery_integrity_repo_path or delivery_integrity_use_github_api",
                        diagnostic="v6_delivery_integrity_inputs_missing",
                    )
                from review_sensei.delivery_integrity import (
                    build_git_diff_tree_inventory,
                )

                from .v6_delivery_integrity import (
                    _input_fingerprint,
                    apply_v6_delivery_integrity_to_review,
                    build_github_api_diff_tree_inventory,
                    fetch_github_ci_receipts,
                )

                di_contract = config.delivery_integrity_contract
                di_repo_path = config.delivery_integrity_repo_path
                di_expected_app_id = effective_expected_app_id or grant.app_id
                di_workflow_transport = self.workflow_token_transport

                # This cache belongs to this invocation, never to the runner.
                # The assessment and its digest share one observation. Before
                # finalization we clear it even if the same runner will retry.
                @cache
                def _di_inputs() -> tuple[
                    Mapping[str, Any], Sequence[Mapping[str, Any]], str
                ]:
                    di_ci_receipts: Sequence[Mapping[str, Any]] = tuple(
                        config.delivery_integrity_ci_receipts
                    )
                    if di_repo_path is not None:
                        di_inventory = build_git_diff_tree_inventory(
                            di_repo_path,
                            base_sha=di_base_sha,
                            head_sha=config.head_sha,
                            include_working_tree=config.delivery_integrity_include_working_tree,
                        )
                    else:
                        # All delivery-integrity inventory and CI reads are bulk
                        # read-only WORKFLOW_GITHUB_TOKEN endpoints per
                        # v6_credential_matrix; forbid App broker fallback here.
                        class _ReadOnlyNoBrokerTransport:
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
                                    "app broker transport is forbidden for read-only delivery-integrity reads",
                                    diagnostic="v6_app_fallback_forbidden",
                                )

                        di_client = DualCredentialGitHubClient(
                            workflow_token_transport=di_workflow_transport,
                            broker_app_transport=_ReadOnlyNoBrokerTransport(),
                            is_ghec=self.is_ghec,
                        )
                        di_inventory = build_github_api_diff_tree_inventory(
                            dual_client=di_client,
                            owner=config.owner,
                            repo=config.repo,
                            pull_number=config.pull_request,
                            base_sha=di_base_sha,
                            head_sha=config.head_sha,
                            event=config.event,
                            visibility=config.visibility,
                            granted_scopes=config.granted_scopes,
                        )
                        # GitHub Checks API is the sole authoritative CI source
                        # on head_sha for the hosted API path; caller-supplied
                        # CI receipts are intentionally ignored here.
                        di_ci_receipts = fetch_github_ci_receipts(
                            dual_client=di_client,
                            owner=config.owner,
                            repo=config.repo,
                            head_sha=config.head_sha,
                            event=config.event,
                            visibility=config.visibility,
                            granted_scopes=config.granted_scopes,
                            expected_app_id=di_expected_app_id,
                        )
                    # Check-run pagination order is immaterial. Preserve multiplicity,
                    # identity and status, including non-mandatory failures.
                    digest = _input_fingerprint(
                        repository=f"{config.owner}/{config.repo}",
                        pr_number=config.pull_request,
                        base_sha=di_base_sha,
                        head_sha=config.head_sha,
                        inventory=di_inventory,
                        contract=di_contract,
                        claims=config.delivery_integrity_claims,
                        ci_receipts=sorted(di_ci_receipts, key=canonical_sha256),
                        qa_receipts=config.delivery_integrity_qa_receipts,
                        pstack_receipts=config.delivery_integrity_pstack_receipts,
                        review_receipt=None,  # Authenticated separately by the native ledger.
                    )
                    return di_inventory, di_ci_receipts, digest

                def _apply_di(review_result: Any) -> Any:
                    di_inventory, di_ci_receipts, _ = _di_inputs()
                    updated, di_summary = apply_v6_delivery_integrity_to_review(
                        review_result,
                        repository=f"{config.owner}/{config.repo}",
                        base_sha=di_base_sha,
                        head_sha=config.head_sha,
                        inventory=di_inventory,
                        contract=di_contract,
                        operation_id=config.operation_id,
                        claims=config.delivery_integrity_claims,
                        ci_receipts=di_ci_receipts,
                        qa_receipts=config.delivery_integrity_qa_receipts,
                        pstack_receipts=config.delivery_integrity_pstack_receipts,
                        include_working_tree=config.delivery_integrity_include_working_tree,
                    )
                    captured_delivery_integrity.append(di_summary)
                    return updated

                delivery_integrity_transform = _apply_di
                clear_delivery_observation = _di_inputs.cache_clear
                current_binding = replace(
                    current_binding, delivery_integrity_digest=lambda: _di_inputs()[2]
                )

            request = RecoveryRequest(
                owner=config.owner,
                repo=config.repo,
                repository_id=config.repository_id,
                pull_request=config.pull_request,
                operation_id=config.operation_id,
                provider_rates=config.provider_rates,
                defer_usage_overflow=pending_usage_overflow.__setitem__,
                ownership_proof=proof,
                event=config.event,
                visibility=config.visibility,
                granted_scopes=config.granted_scopes,
                effect_kind=config.effect_kind,
                effect_endpoint_id=config.effect_endpoint_id,
                effect_path=config.effect_path,
                expected_app_id=effective_expected_app_id or grant.app_id,
                expected_bot_login=config.expected_bot_login,
                expected_bot_user_id=config.expected_bot_user_id,
                observed_evidence_digests=config.observed_evidence_digests,
                graphql_query=config.graphql_query,
                slot_key=grant.slot_key,
                generation=grant.generation,
                token_expires_at_ms=grant.token_expires_at_ms,
                clock_margin_ms=config.clock_margin_ms,
                owner_marker=owner_marker,
                mac_verifier=config.mac_verifier,
                affirmative_non_submission=config.affirmative_non_submission,
                has_active_write_lease=True,
                fresh_pull_request_review=fresh_pull_request_review,
                requests_changes=partial(
                    finding_review_requests_changes,
                    head_sha=config.head_sha,
                    repository_id=config.repository_id,
                    configuration=effective_configuration,
                    current_binding=current_binding,
                    maintainer_state=pre_loaded_maintainer_state,
                    author=config.workflow_operation.review_author
                    if config.workflow_operation
                    else None,
                    expected_bot_login=config.expected_bot_login,
                    expected_bot_user_id=config.expected_bot_user_id,
                    live_exception_scope=lambda envelope, base: _live_settlement_scope(
                        dual_client,
                        owner=config.owner,
                        repo=config.repo,
                        repository_id=config.repository_id,
                        pull_request=config.pull_request,
                        head_sha=config.head_sha,
                        base_sha=base,
                        envelope=envelope,
                        event=config.event,
                        visibility=config.visibility,
                        granted_scopes=config.granted_scopes,
                        now_epoch=self.clock(),
                    ),
                )
                if config.require_published_verdict
                else None,
                emit_durable_hold_on_pr=True,
                step_summary_sink=config.step_summary_sink,
                part_result_loader=config.part_result_loader,
                initial_result_loader=(
                    None
                    if fresh_context_loader is not None
                    else _build_initial_result_loader(
                        analysis_config,
                        workflow_token_transport=self.workflow_token_transport,
                        is_ghec=self.is_ghec,
                        clock=self.clock,
                    )
                ),
                pre_publish_head_verifier=(
                    config.pre_publish_head_verifier
                    if config.pre_publish_head_verifier is not None
                    else (
                        (
                            lambda: verify_live_pr_head(
                                owner=config.owner,
                                repo=config.repo,
                                pull_request=config.pull_request,
                                expected_head_sha=config.head_sha,
                                workflow_token_transport=self.workflow_token_transport,
                                event=config.event,
                                visibility=config.visibility,
                                granted_scopes=config.granted_scopes,
                                is_ghec=self.is_ghec,
                                clock=self.clock,
                            )
                        )
                        if config.analyze_fresh_pr
                        else None
                    )
                ),
                targeted_reassessment=(
                    config.workflow_operation.targeted_reassessment
                    if config.workflow_operation is not None
                    else False
                ),
                verify_targeted_reassessment=(
                    config.workflow_operation.verify_targeted_result
                    if config.workflow_operation is not None
                    else None
                ),
                base_sha=config.base_sha,
                policy_digest=resolved_policy_digest,
                configuration_digest=resolved_config_digest,
                current_scope={
                    "base_sha": current_binding.base_sha,
                    "policy_digest": resolved_policy_digest,
                    "configuration_digest": resolved_config_digest,
                },
                recovered_inventory_hold=(
                    takeover_recon.recovered_inventory_hold
                    if takeover_recon is not None
                    else None
                ),
                recovered_publication_hold=(
                    takeover_recon.recovered_publication_hold
                    if takeover_recon is not None
                    else None
                ),
                remaining_disposed_instances=_historical_remaining_dispositions(
                    config,
                    pre_loaded_maintainer_state,
                    eligible=same_head_review_remaining,
                ),
                fresh_analysis_context_loader=fresh_context_loader,
                fresh_analysis_context_loader_no_prior=fresh_context_loader_no_prior,
                required_throttle_checkpoint=resume,
                review_remaining=(
                    config.review_remaining
                    or (
                        config.workflow_operation is not None
                        and config.workflow_operation.review_remaining
                    )
                ),
                full_rescan=(
                    config.workflow_operation is not None
                    and config.workflow_operation.full_rescan
                ),
                post_analysis_transform=delivery_integrity_transform,
                delivery_integrity_digest=current_binding.delivery_integrity_digest,
            )

            checkpoint_fence = (
                self.broker_fence_verifier
                or self._default_fence_verifier(
                    config=config,
                    grant=grant,
                    client=dual_client,
                    checkpoint=True,
                )
            )
            binding_sha = canonical_sha256(
                [
                    config.repository_id,
                    config.pull_request,
                    config.operation_id,
                    config.head_sha,
                    config.workflow_sha,
                    current_binding.base_sha,
                    resolved_policy_digest,
                    resolved_config_digest,
                ]
            )
            if resume is not None:
                if (
                    grant.generation != resume.generation + 1
                    or binding_sha != resume.binding_sha256
                ):
                    raise ReviewInputError(
                        "throttle resume inputs or writer changed",
                        diagnostic="v6_throttle_checkpoint_superseded",
                    )
                # Re-read under the exclusive successor lease, including the path
                # that adopts a reconciled native effect without entering analysis.
                live_comments = self._paginate_workflow_get(
                    dual_client,
                    config=config,
                    endpoint_id="pr_issue_comments",
                    initial_path=f"/repos/{config.owner}/{config.repo}/issues/{config.pull_request}/comments?per_page=100",
                )
                engine.verify_throttle_claim(
                    replace(request, base_sha=current_binding.base_sha),
                    resume,
                    live_comments,
                    app_id=grant.app_id,
                )
                engine.post_throttle_record(
                    request,
                    replace(resume, claimed=True),
                    fence_verifier=checkpoint_fence,
                )

            def verify_post_write(
                effect_kind: str,
                endpoint: str,
                path: str,
                *,
                allow_head_mismatch: bool = False,
            ) -> None:
                nonlocal current_gen_owner_cid
                engine.mutation_bound.consume(endpoint, effect_kind)
                engine._make_write_pre_attempt_hook(
                    request=request,
                    guard=NoProgressGuard(operation_id=request.operation_id),
                    prior_durable_hint=None,
                    endpoint_id=endpoint,
                    target_path=path,
                    allow_head_mismatch=allow_head_mismatch,
                )()
                if (
                    not allow_head_mismatch
                    and current_gen_owner_cid is None
                    and request.owner_marker is not None
                ):
                    owner_key = (
                        request.owner_marker.slot_key,
                        request.owner_marker.generation,
                        request.owner_marker.lease_epoch,
                        request.owner_marker.reservation_id,
                    )
                    known_cid = engine._known_owner_comment_ids.get(owner_key)
                    if known_cid is not None:
                        current_gen_owner_cid = known_cid
                    else:
                        current_gen_owner_cid = engine._persist_owner_marker_if_needed(
                            request=request,
                            guard=NoProgressGuard(operation_id=request.operation_id),
                            prior_hint=None,
                            existing_owners=(
                                takeover_recon.owner_lineage
                                if takeover_recon is not None
                                else ()
                            ),
                        )

            approval_writer = V6ApprovalWriter(
                grant.generation,
                grant.lease_epoch,
                lambda endpoint, path: verify_post_write(
                    "pr_approval_publish", endpoint, path
                ),
                slot_key=grant.slot_key,
                check_before_write=lambda endpoint, path: verify_post_write(
                    "check_run", endpoint, path
                ),
                thread_before_write=lambda: verify_post_write(
                    "thread_resolve", "review_thread_mutation", "/graphql"
                ),
                non_submission_before_write=lambda endpoint, path: verify_post_write(
                    "non_submission_proof", endpoint, path, allow_head_mismatch=True
                ),
            )
            if takeover_recon is not None and takeover_recon.adopted_effects:
                guard = NoProgressGuard(operation_id=config.operation_id)
                current_gen_owner_cid = engine._persist_owner_marker_if_needed(
                    request=request,
                    guard=guard,
                    prior_hint=None,
                    existing_owners=takeover_recon.owner_lineage,
                )
                adopted_receipt: CompletionReceiptRecord | None = None
                adopted_effect_id: str | int | None = None
                adopted_receipt_cid: int | None = None
                for (
                    adopted_intent,
                    effect_id,
                ) in takeover_recon.adopted_effects:
                    rec, _, rcpt_cid = engine._persist_completion_receipt(
                        request=request,
                        operation_id=adopted_intent.operation_id,
                        effect_writer_epoch=adopted_intent.writer_epoch,
                        guard=guard,
                        prior_hint=None,
                        github_effect_id=effect_id,
                        payload_sha256=adopted_intent.payload_sha256,
                    )
                    if adopted_intent.operation_id == config.operation_id:
                        adopted_receipt = rec
                        adopted_effect_id = effect_id
                        adopted_receipt_cid = rcpt_cid
                if adopted_receipt is not None and adopted_effect_id is not None:
                    adopted_payloads = next(
                        (
                            ur.findings_payload
                            for ur in takeover_recon.pending_unresolved_results
                            if ur.operation_id == config.operation_id
                            and ur.pr_head_sha == grant.head_sha
                            and ur.payload_sha256 == adopted_receipt.payload_sha256
                        ),
                        (),
                    )
                    # The predecessor spent these calls. Adopting its native
                    # effect starts zero new calls but does not erase that spend.
                    recovery_outcome = RecoveryCompleted(
                        operation_id=config.operation_id,
                        pr_head_sha=grant.head_sha,
                        receipt=adopted_receipt,
                        github_effect_id=adopted_effect_id,
                        reconciled_from_existing_effect=True,
                        used_pr_resident_result=False,
                        readback_gets_emitted=0,
                        model_calls_started=0,
                        owner_comment_id=current_gen_owner_cid,
                        receipt_comment_id=adopted_receipt_cid,
                        published_payloads=adopted_payloads,
                        operation_model_calls_total=takeover_recon.operation_model_calls_total,
                        provider_usage=takeover_recon.provider_usage,
                    )
                    receipt_verified_before_release = adopted_receipt_cid is not None

            # Preserve any predecessor's receipt and fence the hold check before
            # rejecting a stale subject, without dispatching fresh analysis.
            if (
                recovery_outcome is None
                and config.delivery_integrity_contract is not None
            ):
                subject = config.delivery_integrity_contract.get("subject")
                if (
                    not isinstance(subject, Mapping)
                    or subject.get("repository") != f"{config.owner}/{config.repo}"
                    or subject.get("base_sha") != di_base_sha
                    or subject.get("head_sha") != config.head_sha
                ):
                    raise ReviewInputError(
                        "Delivery contract does not match this repository, base and head",
                        diagnostic="v6_delivery_integrity_subject_mismatch",
                    )

            if _is_command_operation(config) and config.workflow_operation is not None:
                (
                    recovery_outcome,
                    outcome_status,
                    diag_code,
                    current_gen_owner_cid,
                    current_gen_resolutions,
                    receipt_verified_before_release,
                    post_maintainer_state,
                    post_review_payloads,
                    post_extra_resolved_fps,
                    post_inventory_sha256,
                ) = self._execute_maintainer_command(
                    owner_comment_id=current_gen_owner_cid,
                    current_binding=current_binding,
                    configuration=effective_configuration,
                    config=config,
                    grant=grant,
                    dual_client=dual_client,
                    engine=engine,
                    request=request,
                    expected_app_id=effective_expected_app_id or grant.app_id,
                    verify_post_write=verify_post_write,
                )
                skip_post_delivery = (
                    recovery_outcome is None and post_review_payloads is None
                ) or (
                    outcome_status == "hold"
                    and post_review_payloads is None
                    and isinstance(recovery_outcome, RecoveryHold)
                    and recovery_outcome.blocker
                    in {
                        "ambiguous_write_outcome",
                        "contradictory_effect_match",
                        "v6_ledger_write_unconfirmed",
                        "v6_command_reply_rejected",
                    }
                )
            else:
                reaction_id = self._best_effort_add_mention_reaction(
                    dual_client=dual_client,
                    config=config,
                )
                try:
                    if recovery_outcome is None:
                        recovery_outcome = engine.recover_and_publish(
                            request,
                            progress_guard=NoProgressGuard.from_advisory_hint(
                                resume.progress
                            )
                            if resume is not None
                            else None,
                        )
                        if isinstance(recovery_outcome, RecoveryCompleted):
                            if recovery_outcome.owner_comment_id is not None:
                                current_gen_owner_cid = (
                                    recovery_outcome.owner_comment_id
                                )
                            if recovery_outcome.detail_resolutions:
                                current_gen_resolutions.extend(
                                    dict(item)
                                    for item in recovery_outcome.detail_resolutions
                                )
                            if (
                                recovery_outcome.intent_record is not None
                                and recovery_outcome.intent_record.generation
                                == grant.generation
                            ):
                                if (
                                    recovery_outcome.intent_comment_id is not None
                                    and recovery_outcome.receipt_comment_id is not None
                                ):
                                    current_gen_resolutions.append(
                                        {
                                            "operation_id": recovery_outcome.operation_id,
                                            "intent_comment_id": recovery_outcome.intent_comment_id,
                                            "resolution": "receipt_present",
                                            "receipt_comment_id": recovery_outcome.receipt_comment_id,
                                        }
                                    )
                                    receipt_verified_before_release = True
                                else:
                                    receipt_verified_before_release = False
                            else:
                                receipt_verified_before_release = (
                                    recovery_outcome.receipt_comment_id is not None
                                )
                finally:
                    if reaction_id is not None:
                        self._best_effort_remove_mention_reaction(
                            dual_client=dual_client,
                            config=config,
                            reaction_id=reaction_id,
                        )

                if isinstance(recovery_outcome, RecoveryCompleted):
                    outcome_status = "completed"
                    diag_code = None
                    if _is_reply_operation(config):
                        cleared_fps = _extract_reassessment_cleared_fingerprints(
                            recovery_outcome.published_payloads,
                            head_sha=config.head_sha,
                        )
                        if cleared_fps:
                            current_ms_state = load_v6_maintainer_state(
                                dual_client=dual_client,
                                owner=config.owner,
                                repo=config.repo,
                                pull_request=config.pull_request,
                                head_sha=config.head_sha,
                                include_head_history=True,
                                event=config.event,
                                visibility=config.visibility,
                                granted_scopes=config.granted_scopes,
                                expected_app_id=effective_expected_app_id
                                or grant.app_id,
                                expected_bot_login=config.expected_bot_login,
                                expected_bot_user_id=config.expected_bot_user_id,
                                now_epoch=self.clock(),
                            )
                            payload = (
                                recovery_outcome.published_payloads[0]
                                if recovery_outcome.published_payloads
                                else None
                            )
                            payload_targeted = (
                                isinstance(payload, Mapping)
                                and isinstance(
                                    reassessment := payload.get("reassessment"),
                                    Mapping,
                                )
                                and "target" in reassessment
                            )
                            payload_fair = (
                                isinstance(payload, Mapping)
                                and isinstance(
                                    block := payload.get("reassessment"), Mapping
                                )
                                and "progress" in block
                            )
                            operation = config.workflow_operation
                            op_targeted = (
                                operation is not None
                                and operation.targeted_reassessment
                            )
                            payload_authority = (
                                isinstance(payload, Mapping)
                                and isinstance(
                                    block := payload.get("reassessment"), Mapping
                                )
                                and "authority_sha256" in block
                            )
                            if (
                                payload_targeted
                                or op_targeted
                                or payload_fair
                                or payload_authority
                            ):
                                if (
                                    payload_targeted != op_targeted
                                    or payload is None
                                    or operation is None
                                    or operation.verify_targeted_result is None
                                ):
                                    diag_code = (
                                        "v6_reassessment_target_result_unverified"
                                    )
                                    skip_post_delivery = True
                                    post_delivery_diagnostics = (diag_code,)
                                else:
                                    try:
                                        # Delivery is not permission to activate a stale
                                        # target or one whose source has been revoked.
                                        operation.verify()
                                        operation.verify_targeted_result(payload)
                                    except ReviewInputError as exc:
                                        if not exc.diagnostic:
                                            raise
                                        # Keep the confirmed delivery receipt and its call
                                        # accounting, but do not activate any clearance.
                                        diag_code = exc.diagnostic
                                        skip_post_delivery = True
                                        post_delivery_diagnostics = (diag_code,)
                            elif operation is not None:
                                try:
                                    operation.verify()
                                except ReviewInputError as exc:
                                    if not exc.diagnostic:
                                        raise
                                    diag_code = exc.diagnostic
                                    skip_post_delivery = True
                                    post_delivery_diagnostics = (diag_code,)
                            # Verify the latest review envelope and its visible continuations before
                            # persisting human reassessment clearances so unverified details never activate them.
                            if not skip_post_delivery:
                                try:
                                    post_review_payloads, post_inventory_sha256 = (
                                        load_latest_v6_review_envelope(
                                            current_binding=current_binding,
                                            dual_client=dual_client,
                                            owner=config.owner,
                                            repo=config.repo,
                                            repository_id=config.repository_id,
                                            pull_request=config.pull_request,
                                            head_sha=config.head_sha,
                                            event=config.event,
                                            visibility=config.visibility,
                                            granted_scopes=config.granted_scopes,
                                            expected_app_id=effective_expected_app_id
                                            or grant.app_id,
                                            expected_bot_login=config.expected_bot_login,
                                            expected_bot_user_id=config.expected_bot_user_id,
                                            now_epoch=self.clock(),
                                        )
                                    )
                                except ReviewInputError as exc:
                                    if not exc.diagnostic:
                                        raise
                                    diag_code = exc.diagnostic
                                    skip_post_delivery = True
                                    post_delivery_diagnostics = (diag_code,)
                            if not skip_post_delivery:
                                state_rec, updated_ms_state = (
                                    record_reassessed_human_fingerprints(
                                        previous_state=current_ms_state,
                                        operation_id=config.operation_id,
                                        head_sha=config.head_sha,
                                        cleared_fingerprints=cleared_fps,
                                        actor=config.expected_bot_login
                                        or "reviewsensei[bot]",
                                        updated_at=_iso_utc_from_ms(
                                            int(self.clock() * 1000)
                                        ),
                                    )
                                )
                                if state_rec is not None:
                                    state_path = (
                                        f"/repos/{config.owner}/{config.repo}/issues/"
                                        f"{config.pull_request}/comments"
                                    )
                                    verify_post_write(
                                        "maintainer_state",
                                        "write_intent_comment",
                                        state_path,
                                    )
                                    dual_client.execute(
                                        "write_intent_comment",
                                        method="POST",
                                        path=state_path,
                                        event=config.event,
                                        visibility=config.visibility,
                                        granted_scopes=config.granted_scopes,
                                        credential_kind=CredentialKind.APP_BROKER,
                                        body={
                                            "body": format_maintainer_state_comment(
                                                state_rec
                                            )
                                        },
                                        now_epoch=self.clock(),
                                    )
                                post_maintainer_state = updated_ms_state
                                post_reassessed_fps = cleared_fps
                    elif post_maintainer_state is None:
                        try:
                            post_maintainer_state = load_v6_maintainer_state(
                                dual_client=dual_client,
                                owner=config.owner,
                                repo=config.repo,
                                pull_request=config.pull_request,
                                head_sha=config.head_sha,
                                event=config.event,
                                visibility=config.visibility,
                                granted_scopes=config.granted_scopes,
                                expected_app_id=effective_expected_app_id
                                or grant.app_id,
                                expected_bot_login=config.expected_bot_login,
                                expected_bot_user_id=config.expected_bot_user_id,
                                now_epoch=self.clock(),
                            )
                        except ReviewSenseiError:
                            post_maintainer_state = None
                elif isinstance(recovery_outcome, RecoveryPaused):
                    outcome_status = "paused"
                    diag_code = recovery_outcome.reason
                    if (
                        recovery_outcome.throttled_credential is not None
                        and throttle_ledger is not None
                    ):
                        skip_post_delivery = (
                            resume is not None
                            or recovery_outcome.throttled_credential
                            == CredentialKind.APP_BROKER.value
                        )
                        if (
                            recovery_outcome.can_checkpoint_with_app
                            and throttle_ledger.writes_verified
                            and throttle_ledger.checkpoint is None
                        ):
                            try:
                                if owner_marker not in throttle_ledger.owners:
                                    engine.post_throttle_record(
                                        request,
                                        owner_marker,
                                        fence_verifier=checkpoint_fence,
                                    )
                                through = max(throttle_ledger.evidence, default=0)
                                ticket = GitHubThrottleCheckpoint(
                                    operation_id=config.operation_id,
                                    pr_head_sha=config.head_sha,
                                    binding_sha256=binding_sha,
                                    generation=grant.generation,
                                    run_id=config.run_id,
                                    run_attempt=config.run_attempt,
                                    paused_at=math.ceil(self.clock()),
                                    eligible_at=math.ceil(
                                        recovery_outcome.resume_after_epoch
                                    ),
                                    through_comment_id=through,
                                    evidence_sha256=throttle_ledger.digest_through(
                                        through
                                    ),
                                    progress=recovery_outcome.checkpoint_state,
                                )
                                engine.post_throttle_record(
                                    request, ticket, fence_verifier=checkpoint_fence
                                )
                                recovery_outcome = replace(
                                    recovery_outcome, workflow_checkpoint=ticket
                                )
                            except (
                                ReviewSenseiError,
                                V6CoordinatorError,
                                OSError,
                            ) as exc:
                                # Do not rescan with the limited credential or replay a lost POST.
                                skip_post_delivery = True
                                diag_code = (
                                    getattr(exc, "diagnostic", None)
                                    or "v6_throttle_checkpoint_unverified"
                                )
                else:
                    outcome_status = "hold"
                    diag_code = recovery_outcome.blocker
        except _ThrottlePausedSignal as paused:
            recovery_outcome = preserve_completed_calls(
                paused.outcome, recovery_outcome
            )
            outcome_status = "paused"
            diag_code = recovery_outcome.reason
            skip_post_delivery = True
        except (ReviewSenseiError, V6CoordinatorError) as exc:
            if resume is not None and isinstance(exc, GitHubHTTPRateLimitError):
                recovery_outcome = self._pause_resumed_review(resume, exc)
                outcome_status = "paused"
                diag_code = recovery_outcome.reason
                skip_post_delivery = True
            else:
                diag_code = (
                    getattr(exc, "diagnostic", None) or "v6_runner_failed_closed"
                )
                started = (
                    exc.provider_calls
                    if isinstance(exc, V6FreshAnalysisError)
                    and exc.provider_calls is not None
                    else 0
                )
                self._emit_hold_summary(
                    config,
                    slot_key=grant.slot_key,
                    blocker=str(diag_code),
                    missing_evidence=(redact_secrets(str(exc)),),
                    model_calls=started,
                )
                recovery_outcome = RecoveryHold(
                    operation_id=config.operation_id,
                    blocker=str(diag_code),
                    missing_evidence=(redact_secrets(str(exc)),),
                    model_calls_started=started,
                    zero_model_calls_started=started == 0,
                )
                outcome_status = "hold"
            receipt_verified_before_release = False
        finally:
            if isinstance(recovery_outcome, RecoveryHold) and (
                recovery_outcome.missing_evidence == ("inventory_hold_witness",)
                or (
                    takeover_recon is not None
                    and takeover_recon.recovered_inventory_hold is not None
                    and recovery_outcome.blocker
                    in {"unresolved_durable_hold", "corrupted_app_ledger_marker"}
                )
            ):
                # A failed recheck grants no authority for a replacement status check.
                skip_post_delivery = True
            if (
                post_delivery_client is not None
                and not skip_post_delivery
                and (throttle_ledger is None or throttle_ledger.writes_verified)
            ):
                post_pause = None
                try:
                    # CI can change after the finding-bearing review is posted.
                    # Read it again before deciding on a check or approval.
                    if clear_delivery_observation is not None:
                        clear_delivery_observation()
                    post_outcome = run_v6_post_delivery(
                        dual_client=post_delivery_client,
                        owner=config.owner,
                        repo=config.repo,
                        repository_id=config.repository_id,
                        pull_request=config.pull_request,
                        head_sha=config.head_sha,
                        event=config.event,
                        visibility=config.visibility,
                        granted_scopes=config.granted_scopes,
                        capabilities=config.capabilities,
                        outcome_status=outcome_status,
                        recovery_outcome=recovery_outcome,
                        configuration=effective_configuration,
                        effect_kind=config.effect_kind,
                        effect_endpoint_id=config.effect_endpoint_id,
                        expected_app_id=effective_expected_app_id or grant.app_id,
                        expected_bot_login=config.expected_bot_login,
                        expected_bot_user_id=config.expected_bot_user_id,
                        now_epoch=self.clock(),
                        maintainer_state=post_maintainer_state,
                        reassessed_human_fingerprints=post_reassessed_fps,
                        inventory_sha256=post_inventory_sha256,
                        review_published_payloads=post_review_payloads,
                        extra_resolved_fingerprints=post_extra_resolved_fps,
                        approval_writer=approval_writer,
                        current_binding=current_binding,
                        require_published_verdict=config.require_published_verdict,
                    )
                    published_verdict = post_outcome.published_review_verdict
                    post_integrity_verified = post_outcome.delivery_integrity_verified
                    post_check_run_id = post_outcome.check_run_id
                    post_check_conclusion = post_outcome.check_conclusion
                    post_approval_review_id = post_outcome.approval_review_id
                    post_resolved_thread_ids = post_outcome.resolved_thread_ids
                    post_delivery_diagnostics = post_outcome.diagnostics
                    post_pause = post_outcome.throttle_pause
                except _ThrottlePausedSignal as paused:
                    post_pause = paused.outcome
                except Exception:
                    post_delivery_diagnostics = ("post_delivery_unavailable",)
                if post_pause is not None:
                    recovery_outcome = preserve_completed_calls(
                        post_pause, recovery_outcome
                    )
                    outcome_status = "paused"
                    diag_code = recovery_outcome.reason
                if post_review_payloads == () and diag_code:
                    post_delivery_diagnostics = tuple(
                        dict.fromkeys((diag_code, *post_delivery_diagnostics))
                    )
            if approval_writer is not None:
                if approval_writer.check_resolution is not None:
                    current_gen_resolutions.append(approval_writer.check_resolution)
                if approval_writer.check_unresolved:
                    receipt_verified_before_release = False
                    diag_code = diag_code or "v6_check_intent_unresolved"
                if approval_writer.resolution is not None:
                    current_gen_resolutions.append(approval_writer.resolution)
                if approval_writer.unresolved_intent:
                    receipt_verified_before_release = False
                    diag_code = diag_code or "v6_approval_intent_unresolved"
            if throttle_ledger is not None and not throttle_ledger.writes_verified:
                receipt_verified_before_release = False
                if (
                    isinstance(recovery_outcome, RecoveryPaused)
                    and recovery_outcome.workflow_checkpoint is not None
                ):
                    recovery_outcome = replace(
                        recovery_outcome, workflow_checkpoint=None
                    )
                    diag_code = "v6_ledger_write_unconfirmed"
                elif outcome_status == "completed":
                    diag_code = diag_code or "v6_ledger_write_unconfirmed"
            try:
                try:
                    # The lease still fences optional reporting after normal
                    # publication. The initial summary survives an append failure.
                    if recovery_outcome is not None:
                        flush_usage = pending_usage_overflow.get(
                            recovery_outcome.operation_id
                        )
                        if flush_usage is not None:
                            recovery_outcome = replace(
                                recovery_outcome, provider_usage=flush_usage()
                            )
                except Exception:
                    pass
                finally:
                    rel = self.coordinator.release(
                        slot_key=grant.slot_key,
                        generation=grant.generation,
                        lease_epoch=grant.lease_epoch,
                        reservation_id=grant.reservation_id,
                    )
                final_state = rel.state
                if (
                    isinstance(recovery_outcome, RecoveryPaused)
                    and recovery_outcome.workflow_checkpoint is not None
                    and (
                        not rel.token_cleared
                        or rel.state not in {"RECONCILING", "IDLE"}
                    )
                ):
                    recovery_outcome = replace(
                        recovery_outcome, workflow_checkpoint=None
                    )
                    diag_code = "v6_throttle_release_unconfirmed"
                if (
                    outcome_status == "completed"
                    and receipt_verified_before_release
                    and rel.state == "RECONCILING"
                    and rel.token_cleared
                ):
                    clean_evidence: dict[str, Any] = {
                        "old_generation": grant.generation,
                        "intent_resolutions": current_gen_resolutions,
                    }
                    if current_gen_owner_cid is not None:
                        clean_evidence["old_owner_comment_id"] = current_gen_owner_cid
                    comp2 = self._complete_reconcile_with_cursor_resume(
                        slot_key=grant.slot_key,
                        generation=grant.generation,
                        reconciliation_outcome=(
                            "proved_not_submitted"
                            if any(
                                item.get("resolution") == "proved_not_submitted"
                                for item in current_gen_resolutions
                            )
                            else "clean_receipts"
                        ),
                        reconciliation_evidence=clean_evidence,
                        anchor_comment_id=current_gen_owner_cid,
                        head_sha=grant.head_sha,
                    )
                    final_state = comp2.state
                    lease_released = comp2.state == "IDLE"
                else:
                    lease_released = False
                    if outcome_status == "completed":
                        outcome_status = "hold"
                        diag_code = diag_code or "v6_lease_revocation_uncertain"
            except (V6CoordinatorError, ReviewSenseiError, OSError, ValueError) as exc:
                lease_released = False
                if (
                    isinstance(recovery_outcome, RecoveryPaused)
                    and recovery_outcome.workflow_checkpoint is not None
                ):
                    recovery_outcome = replace(
                        recovery_outcome, workflow_checkpoint=None
                    )
                    diag_code = "v6_throttle_release_unconfirmed"
                if outcome_status == "completed":
                    outcome_status = "hold"
                    if diag_code is None:
                        diag_code = (
                            getattr(exc, "diagnostic", None)
                            or "v6_lease_revocation_uncertain"
                        )
                elif diag_code is None:
                    diag_code = getattr(exc, "diagnostic", None)

        model_calls_started: int | Literal["unknown"] = 0
        operation_model_calls_total: int | Literal["unknown"] = 0
        if isinstance(recovery_outcome, RecoveryHold):
            model_calls_started = (
                recovery_outcome.model_calls_started
                if recovery_outcome.model_calls_started is not None
                else "unknown"
            )
            if model_calls_started == "unknown":
                operation_model_calls_total = "unknown"
            elif (
                recovery_outcome.operation_model_calls_total is not None
                or recovery_outcome.operation_model_calls_unknown
            ):
                operation_model_calls_total = _format_operation_calls(
                    recovery_outcome.operation_model_calls_total,
                    recovery_outcome.operation_model_calls_unknown,
                    fallback=model_calls_started,
                )
            elif takeover_recon is not None:
                if takeover_recon.operation_model_calls_unknown:
                    operation_model_calls_total = "unknown"
                elif type(takeover_recon.operation_model_calls_total) is int:
                    operation_model_calls_total = (
                        takeover_recon.operation_model_calls_total + model_calls_started
                    )
                else:
                    operation_model_calls_total = "unknown"
            elif resume is not None:
                operation_model_calls_total = "unknown"
            else:
                try:
                    ro_total, ro_unknown = (
                        read_only_engine.summarize_operation_provider_calls_read_only(
                            owner=config.owner,
                            repo=config.repo,
                            pull_request=config.pull_request,
                            operation_id=config.operation_id,
                            event=config.event,
                            visibility=config.visibility,
                            granted_scopes=config.granted_scopes,
                            expected_app_id=effective_expected_app_id,
                            expected_bot_login=config.expected_bot_login,
                            expected_bot_user_id=config.expected_bot_user_id,
                        )
                    )
                    if ro_unknown:
                        operation_model_calls_total = "unknown"
                    elif type(ro_total) is int and ro_total >= 0:
                        operation_model_calls_total = max(ro_total, model_calls_started)
                    else:
                        operation_model_calls_total = model_calls_started
                except Exception:
                    operation_model_calls_total = "unknown"
        elif isinstance(recovery_outcome, RecoveryCompleted):
            model_calls_started = recovery_outcome.model_calls_started
            operation_model_calls_total = (
                recovery_outcome.operation_model_calls_total
                if recovery_outcome.operation_model_calls_total is not None
                else "unknown"  # This run's count is not the cost of a recovered operation.
            )
        elif isinstance(recovery_outcome, RecoveryPaused):
            model_calls_started = recovery_outcome.model_calls_started
            if (
                recovery_outcome.operation_model_calls_total is not None
                or recovery_outcome.operation_model_calls_unknown
            ):
                operation_model_calls_total = _format_operation_calls(
                    recovery_outcome.operation_model_calls_total,
                    recovery_outcome.operation_model_calls_unknown,
                    fallback=model_calls_started,
                )
            elif takeover_recon is not None:
                operation_model_calls_total = _format_operation_calls(
                    takeover_recon.operation_model_calls_total,
                    takeover_recon.operation_model_calls_unknown,
                    fallback=model_calls_started,
                )
            elif (
                resume is not None or recovery_outcome.throttled_credential is not None
            ):
                # A diagnostic scan with the just-throttled token is also a retry.
                operation_model_calls_total = "unknown"
            else:
                try:
                    ro_total, ro_unknown = (
                        read_only_engine.summarize_operation_provider_calls_read_only(
                            owner=config.owner,
                            repo=config.repo,
                            pull_request=config.pull_request,
                            operation_id=config.operation_id,
                            event=config.event,
                            visibility=config.visibility,
                            granted_scopes=config.granted_scopes,
                            expected_app_id=effective_expected_app_id,
                            expected_bot_login=config.expected_bot_login,
                            expected_bot_user_id=config.expected_bot_user_id,
                        )
                    )
                    operation_model_calls_total = _format_operation_calls(
                        ro_total, ro_unknown, fallback=model_calls_started
                    )
                except Exception:
                    operation_model_calls_total = "unknown"
        # Reconcile the completed write and its spend even when a later read
        # cannot establish that the saved assessment still applies.
        if (
            config.delivery_integrity_contract is not None
            and outcome_status == "completed"
            and not post_integrity_verified
            and (
                (
                    isinstance(recovery_outcome, RecoveryCompleted)
                    and not _is_reply_operation(config)
                )
                or post_review_payloads is not None
            )
        ):
            published_verdict = None
            outcome_status = "hold"
            diag_code = diag_code or next(
                iter(post_delivery_diagnostics),
                "v6_delivery_integrity_replay_unverified",
            )
        if config.require_published_verdict and outcome_status == "completed":
            if (
                published_verdict is not None
                and lease_released
                and diag_code is None
                and config.workflow_operation is not None
            ):
                try:
                    config.workflow_operation.verify()
                except (ReviewSenseiError, OSError) as exc:
                    published_verdict = None
                    diag_code = (
                        getattr(exc, "diagnostic", None)
                        or "v6_review_binding_unverified"
                    )
            else:
                published_verdict = None
            if published_verdict is None:
                diag_code = diag_code or "v6_published_verdict_unverified"
                outcome_status = "hold"
        delivery_integrity_summary: dict[str, Any] | None = None
        if outcome_status == "completed":
            if captured_delivery_integrity:
                delivery_integrity_summary = captured_delivery_integrity[-1]
            elif (
                post_integrity_verified
                and isinstance(recovery_outcome, RecoveryCompleted)
                and (
                    recovery_outcome.reconciled_from_existing_effect
                    or recovery_outcome.used_pr_resident_result
                )
            ):
                # A saved result may have been published for the first time
                # on this run, after interruption before the original intent.
                from .v6_delivery_integrity import extract_v6_delivery_integrity_summary

                try:
                    existing_reviews = self._paginate_workflow_get(
                        dual_client,
                        endpoint_id="pr_reviews",
                        initial_path=(
                            f"/repos/{config.owner}/{config.repo}/pulls/"
                            f"{config.pull_request}/reviews?per_page=100"
                        ),
                        config=config,
                    )
                    matched_reviews = [
                        rev
                        for rev in existing_reviews
                        if str(rev.get("id")) == str(recovery_outcome.github_effect_id)
                        and rev.get("commit_id") == config.head_sha
                        and verify_app_authored_record(
                            rev,
                            expected_app_id=effective_expected_app_id or grant.app_id,
                            expected_bot_login=config.expected_bot_login,
                            expected_bot_user_id=config.expected_bot_user_id,
                        )
                    ]
                    delivery_integrity_summary = extract_v6_delivery_integrity_summary(
                        matched_reviews,
                        expected_operation_id=recovery_outcome.operation_id,
                        expected_head_sha=config.head_sha,
                    )
                except (ReviewSenseiError, V6CoordinatorError, OSError):
                    delivery_integrity_summary = None
        return self._write_outcome(
            config,
            V6PilotRunOutcome(
                status=outcome_status,
                slot_key=grant.slot_key,
                coordinator_state=final_state,
                generation=grant.generation,
                lease_epoch=grant.lease_epoch,
                recovery_outcome=recovery_outcome,
                takeover_reconciliation=takeover_recon,
                diagnostic=diag_code,
                lease_released=lease_released,
                model_calls_started=model_calls_started,
                operation_model_calls_total=operation_model_calls_total,
                check_run_id=post_check_run_id,
                check_conclusion=post_check_conclusion,
                published_review_verdict=published_verdict
                if outcome_status == "completed"
                else None,
                approval_review_id=post_approval_review_id,
                resolved_thread_ids=post_resolved_thread_ids,
                post_delivery_diagnostics=post_delivery_diagnostics,
                delivery_integrity=delivery_integrity_summary,
            ),
        )


def run_v6_pilot(
    config: V6PilotRunConfig,
    *,
    coordinator: V6CoordinatorClient,
    workflow_token_transport: DualCredentialTransport,
    app_transport_factory: Callable[[V6LeaseGrant], DualCredentialTransport]
    | None = None,
    clock: Callable[[], float] = time.time,
    sleeper: Callable[[float], None] = time.sleep,
    broker_fence_verifier: Callable[[WriterOwnershipProof], Mapping[str, Any]]
    | None = None,
    is_ghec: bool = False,
    github_api_url: str = "https://api.github.com",
) -> V6PilotRunOutcome:
    """Convenience entry point running :class:`V6PilotRunner`."""

    runner = V6PilotRunner(
        coordinator=coordinator,
        workflow_token_transport=workflow_token_transport,
        app_transport_factory=app_transport_factory,
        clock=clock,
        sleeper=sleeper,
        broker_fence_verifier=broker_fence_verifier,
        is_ghec=is_ghec,
        github_api_url=github_api_url,
    )
    task_id = f"{config.owner}/{config.repo}#{config.pull_request}:{config.head_sha}:{config.operation_id}"
    workspace_enabled = config.sensei_dir is not None or "SENSEI_DIR" in os.environ
    observed: list[CredentialQuotaTracker] = []
    with sanitization_scope(task_id=task_id, surface="primary_review"):
        outcome = (
            runner.run(config, observe_quota=observed.append)
            if workspace_enabled
            else runner.run(config)
        )
        paused = outcome.recovery_outcome
        if (
            isinstance(paused, RecoveryPaused)
            and paused.workflow_checkpoint is not None
        ):
            ticket = paused.workflow_checkpoint
            wait = workflow_wait_seconds(ticket, clock())
            if wait is not None:
                if wait:
                    sleeper(wait)
                if clock() >= ticket.eligible_at:
                    # An early exit on resume cannot reuse the prior run's budget.
                    observed.clear()
                    resumed = (
                        runner.run(config, resume=ticket, observe_quota=observed.append)
                        if workspace_enabled
                        else runner.run(config, resume=ticket)
                    )
                    before, after = (
                        outcome.model_calls_started,
                        resumed.model_calls_started,
                    )
                    calls: int | Literal["unknown"] = (
                        before + after
                        if isinstance(before, int) and isinstance(after, int)
                        else "unknown"
                    )
                    operation_total = resumed.operation_model_calls_total
                    if isinstance(operation_total, int) and isinstance(
                        outcome.operation_model_calls_total, int
                    ):
                        operation_total = max(
                            operation_total, outcome.operation_model_calls_total
                        )
                    outcome = replace(
                        resumed,
                        workflow_resume_attempted=True,
                        model_calls_started=calls,
                        operation_model_calls_total=operation_total,
                    )
                    outcome.write(config.outcome_path)
    if workspace_enabled:
        from review_sensei.workspace_checkpoint import resolve_sensei_root

        from .v6_workspace_projection import SummaryReason, project_v6_pilot_outcome

        resolved_ws = resolve_sensei_root(
            cli_sensei_dir=config.sensei_dir,
            env=os.environ,
            check_filesystem=True,
        )
        if resolved_ws["configured"] and resolved_ws["root"] is not None:
            try:
                quota = observed.pop() if observed else None
                if (
                    quota is not None
                    and config.effect_kind == "pr_review_publish"
                    and outcome.lease_released
                    and outcome.slot_key is not None
                ):
                    from .v6_workspace_readback import rebuild_after_v6_review

                    rebuild_after_v6_review(
                        resolved_ws["root"],
                        config=config,
                        outcome=outcome,
                        client=DualCredentialGitHubClient(
                            workflow_token_transport=workflow_token_transport,
                            broker_app_transport=_FailClosedReadOnlyAppTransport(),
                            workflow_quota=quota,
                            is_ghec=is_ghec,
                        ),
                        coordinator=coordinator,
                    )
                else:
                    if config.effect_kind != "pr_review_publish":
                        reason = SummaryReason.OTHER_EFFECT
                    elif not outcome.lease_released:
                        reason = SummaryReason.LEASE_PENDING
                    elif outcome.slot_key is None:
                        reason = SummaryReason.NO_SLOT
                    else:
                        reason = SummaryReason.NO_READER
                    print(
                        f"review-sensei: workspace summary only ({reason.value})",
                        file=sys.stderr,
                    )
                    project_v6_pilot_outcome(
                        resolved_ws["root"],
                        repository=f"{config.owner}/{config.repo}",
                        pull_request=config.pull_request,
                        operation_id=config.operation_id,
                        head_sha=config.head_sha,
                        base_sha=config.base_sha,
                        outcome=outcome,
                        summary_reason=reason,
                        workspace_id=config.workspace_id,
                        correlation_id=config.correlation_id,
                        story_id=config.story_id,
                    )
            except Exception as exc:
                print(
                    f"review-sensei: warning: workspace projection skipped: {redact_secrets(str(exc))[:256]}",
                    file=sys.stderr,
                )
    return outcome


class _OrdinaryRetryRequests:
    """Share the caller's remaining requests across GitHub and the coordinator."""

    def __init__(self, remaining: int, api_url: str) -> None:
        self.remaining = remaining
        self.api_url = api_url
        self.opener = build_opener(_NoRedirect())
        self.release_reserved = False

    def reserve(self, count: int) -> None:
        if count > self.remaining:
            raise ReviewInputError(
                "Retry request limit exhausted.", diagnostic="v6_retry_request_limit"
            )
        self.remaining -= count

    def open(self, request: Request, *, timeout: float) -> Any:
        self.reserve(1)
        return self.opener.open(request, timeout=timeout)

    def reserve_exchange(self, route: str) -> None:
        # Each exchange needs one OIDC GET and one Worker POST. Protect a
        # single release before acquiring a writer, even if review runs out.
        if route == "/github/v6/lease/release" and self.release_reserved:
            self.release_reserved = False
            return
        acquiring = route == "/github/v6/lease/acquire"
        try:
            self.reserve(4 if acquiring else 2)
        except ReviewInputError as exc:
            raise V6CoordinatorError(
                "Retry request limit exhausted.", diagnostic=exc.diagnostic
            ) from None
        if acquiring:
            self.release_reserved = True

    def app_transport(self, grant: V6LeaseGrant) -> DualCredentialTransport:
        return UrllibGitHubTransport(
            token=grant.token, api_url=self.api_url, opener=self.open
        )

    def bind(self, operation: WorkflowOperation) -> WorkflowOperation:
        def verify() -> None:
            # The event reader can repeat its live PR read on transient 5xx.
            self.reserve(EVENT_READ_ATTEMPTS)
            operation.verify()

        return replace(operation, verify=verify)


def run_v6_pilot_cli(argv: Sequence[str]) -> int:
    """CLI handler for ``review-sensei-github v6-pilot-run``."""

    refuse_opaque_outbound()
    parser = argparse.ArgumentParser(prog="review-sensei-github v6-pilot-run")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--repository-id", type=int, required=True)
    parser.add_argument("--pull-request", type=int, required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--operation-id", default=None)
    parser.add_argument(
        "--event",
        choices=tuple(event.value for event in GitHubEventKind),
        default="pull_request",
    )
    parser.add_argument(
        "--visibility",
        choices=("public", "private", "fork_pull_request"),
        default="public",
    )
    parser.add_argument("--coordinator-url", default=DEFAULT_COORDINATOR_BASE_URL)
    parser.add_argument(
        "--github-api-url",
        default=os.environ.get("GITHUB_API_URL") or "https://api.github.com",
    )
    parser.add_argument("--run-id", type=int, default=None)
    parser.add_argument("--run-attempt", type=int, default=None)
    parser.add_argument("--workflow-sha", default=None)
    parser.add_argument("--effect-kind", default="pr_review_publish")
    parser.add_argument(
        "--outcome", "--publication-outcome", dest="outcome", type=Path, default=None
    )
    parser.add_argument(
        "--provider-rates",
        type=Path,
        help="Optional local JSON rate table for estimates in the V6 outcome.",
    )
    parser.add_argument("--step-summary-path", type=Path, default=None)
    parser.add_argument("--initial-findings-json", type=Path, default=None)
    parser.add_argument("--analyze-fresh-pr", action="store_true", default=False)
    parser.add_argument(
        "--require-published-verdict",
        action="store_true",
        help="Require a verified native outcome for hosted review operations.",
    )
    parser.add_argument("--workflow-event-path", type=Path)
    parser.add_argument("--policy-root", type=Path, default=None)
    parser.add_argument("--provider", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--provider-base-url", default=None)
    parser.add_argument("--allow-custom-endpoint", action="store_true", default=False)
    parser.add_argument("--expected-bot-login", default=None)
    parser.add_argument("--expected-app-id", type=int, default=None)
    parser.add_argument(
        "--affirmative-non-submission", action="store_true", default=False
    )
    parser.add_argument("--delivery-integrity-contract", type=Path, default=None)
    parser.add_argument("--delivery-integrity-repo-path", type=Path, default=None)
    parser.add_argument(
        "--delivery-integrity-github-api",
        action="store_true",
        default=False,
        help="Build delivery-integrity diff inventory and CI receipts via read-only GitHub API.",
    )
    parser.add_argument("--delivery-integrity-claims", type=Path, default=None)
    parser.add_argument("--delivery-integrity-ci-receipts", type=Path, default=None)
    parser.add_argument("--delivery-integrity-qa-receipts", type=Path, default=None)
    parser.add_argument("--delivery-integrity-pstack-receipts", type=Path, default=None)
    parser.add_argument(
        "--delivery-integrity-include-working-tree",
        action="store_true",
        default=False,
    )
    parser.add_argument("--sensei-dir", action="append", default=None)
    parser.add_argument("--workspace-id", default=None)
    parser.add_argument("--correlation-id", default=None)
    parser.add_argument("--story-id", default=None)
    options = parser.parse_args(list(argv))
    try:
        provider_rates = (
            ProviderRateTable.read(options.provider_rates)
            if options.provider_rates is not None
            else None
        )
    except ReviewInputError as exc:
        parser.error(str(exc))

    event_path = options.workflow_event_path
    actions_name = os.environ.get("GITHUB_EVENT_NAME")
    if actions_name in COMMENT_EVENTS or options.event in COMMENT_EVENTS:
        actions = os.environ.get("GITHUB_ACTIONS") == "true"
        actions_event = os.environ.get("GITHUB_EVENT_PATH")
        if actions and (
            not actions_event or event_path is None or Path(actions_event) != event_path
        ):
            raise ReviewInputError("v6_actions_context_mismatch")
        # A missing or ambiguous comment cannot establish a non-autofix route.
        try:
            payload = read_event_payload(event_path) if event_path is not None else {}
        except ReviewInputError:
            payload = {}
        comment = payload.get("comment")
        if not isinstance(comment, dict) or not isinstance(comment.get("body"), str):
            raise ReviewInputError(
                "v6_autofix_reserved", diagnostic="v6_autofix_reserved"
            )
        refuse_reserved(payload)
        if actions and actions_name != options.event:
            raise ReviewInputError("v6_actions_context_mismatch")
    elif event_path is not None and event_path.is_file():
        refuse_reserved(read_event_payload(event_path))

    if _REPO_SLUG_RE.fullmatch(options.repository) is None:
        raise ReviewInputError("repository slug is invalid")
    if options.repository_id <= 0 or options.pull_request <= 0:
        raise ReviewInputError("repository_id and pull_request must be positive")
    if options.expected_app_id is not None and options.expected_app_id <= 0:
        raise ReviewInputError("expected_app_id must be positive")
    if (
        options.head_sha or options.workflow_event_path is None
    ) and _SHA1_40_RE.fullmatch(options.head_sha) is None:
        raise ReviewInputError("head_sha must be a 40-hex SHA-1")

    owner, repo = options.repository.split("/", 1)
    run_id = (
        options.run_id
        if options.run_id is not None
        else int(os.environ.get("GITHUB_RUN_ID", "1"))
    )
    run_attempt = (
        options.run_attempt
        if options.run_attempt is not None
        else int(os.environ.get("GITHUB_RUN_ATTEMPT", "1"))
    )
    workflow_sha = (
        options.workflow_sha
        or os.environ.get("REVIEW_SENSEI_WORKFLOW_SHA")
        or os.environ.get("GITHUB_SHA")
        or ("0" * 40)
    )
    if _SHA1_40_RE.fullmatch(workflow_sha) is None:
        raise ReviewInputError("workflow_sha must be a 40-hex SHA-1")

    gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not gh_token:
        raise ReviewInputError(
            "GITHUB_TOKEN is required for read-only PR bulk scans",
            diagnostic="v6_missing_github_token",
        )
    wf_transport = UrllibGitHubTransport(
        token=gh_token,
        api_url=options.github_api_url,
    )
    operation = None
    if options.require_published_verdict and options.workflow_event_path is None:
        raise ReviewInputError(
            "--require-published-verdict requires a verified workflow event"
        )
    downstream = bool(
        options.workflow_event_path is not None
        and options.require_published_verdict
        and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_REPOSITORY") != consumer_approval.REPO
    )
    retry_limit = 0
    retry_requests = None
    if options.workflow_event_path is not None:
        if (
            options.policy_root is None
            or not options.analyze_fresh_pr
            or options.initial_findings_json
            or options.affirmative_non_submission
        ):
            raise ReviewInputError(
                "installed workflow requires trusted fresh-analysis configuration"
            )
        retry_policy = None
        if downstream and options.event == "pull_request" and run_attempt > 1:
            retry_policy = _load_trusted_configuration(options.policy_root)
            # Reserve all attempts for the initial live PR read and the
            # verification just before returning an approval-only result.
            retry_limit = retry_policy.api_request_limit - 2 * EVENT_READ_ATTEMPTS
            if retry_limit <= 0:
                raise ReviewInputError(
                    "Recovery request limit exhausted.",
                    diagnostic="v6_retry_approval_unverified",
                )
        operation = read_workflow_event(
            options.workflow_event_path,
            event=GitHubEventKind(options.event),
            repository=options.repository,
            repository_id=options.repository_id,
            pull_request=options.pull_request,
            expected_head=options.head_sha,
            api_url=options.github_api_url,
            token=gh_token,
            workflow_token_transport=wf_transport,
            visibility=RepositoryVisibility(options.visibility),
        )
        options.head_sha = operation.head_sha
        if (
            "V6_EXPECTED_PLAN_SHA" in os.environ
            or "V6_EXPECTED_POLICY_COMMIT" in os.environ
        ):
            trusted = retry_policy or _load_trusted_configuration(options.policy_root)
            current = bind_routes(
                trusted,
                stages=_resolve_trusted_v6_stages(
                    trusted, policy_root=options.policy_root
                ),
                cli_provider=options.provider,
                cli_model=options.model,
                environ=filtered_hosted_environ(),
            )
            effective_base_url = (
                options.provider_base_url.strip()
                if isinstance(options.provider_base_url, str)
                and options.provider_base_url.strip()
                else current.base_url
            )
            effective_allow_custom = (
                bool(options.allow_custom_endpoint) or current.allow_custom_endpoint
            )
            effective_current = replace(
                current,
                base_url=effective_base_url,
                allow_custom_endpoint=effective_allow_custom,
            )
            verify_workflow_plan(effective_current)
    operation_id = options.operation_id or default_v6_operation_id(
        repository_id=options.repository_id,
        pull_request=options.pull_request,
        head_sha=options.head_sha,
        effect_kind=options.effect_kind,
    )

    if operation is not None:
        if options.effect_kind != "pr_review_publish":
            raise ReviewInputError(
                "installed workflow effects are derived from the event"
            )
        operation_id = default_v6_operation_id(
            repository_id=options.repository_id,
            pull_request=options.pull_request,
            head_sha=options.head_sha,
        )
        scope = f"v6:{options.repository_id}:{options.pull_request}"
        if operation.conversation is not None:
            operation_id = f"{scope}:{operation.operation}:{operation.source_id}"
        elif operation.operation == "command" and operation.source_id is not None:
            operation_id = f"{scope}:command:{operation.source_id}"
        elif options.event == "workflow_dispatch":
            operation_id = f"{scope}:dispatch:{run_id}"
        elif operation.source_id is not None:
            operation_id = f"{scope}:rescan:{operation.source_id}"
        if options.operation_id and options.operation_id != operation_id:
            raise ReviewInputError(
                "installed workflow operation identity differs from the event"
            )
    # The canonical consumer already invokes this installed entry point after
    # reading its trusted policy. Do not ask the coordinator for a lease or
    # contact a provider to verify a result the App has already published.
    if downstream:
        if (
            options.repository != os.environ.get("GITHUB_REPOSITORY")
            or str(options.repository_id) != os.environ.get("GITHUB_REPOSITORY_ID")
            or options.event != os.environ.get("GITHUB_EVENT_NAME")
            or options.github_api_url.rstrip("/") != "https://api.github.com"
            or str(run_id) != os.environ.get("GITHUB_RUN_ID")
            or str(run_attempt) != os.environ.get("GITHUB_RUN_ATTEMPT")
        ):
            raise ReviewInputError(
                "consumer workflow identity differs",
                diagnostic="v6_retry_context_unverified",
            )
    if (
        downstream
        and options.event == "pull_request"
        and (
            operation is None
            or not isinstance(operation.base_sha, str)
            or not re.fullmatch(r"[0-9a-f]{40}", operation.base_sha)
        )
    ):
        raise ReviewInputError(
            "Consumer PR base is required for a bound review.",
            diagnostic="v6_retry_context_unverified",
        )
    if (
        downstream
        and operation is not None
        and options.event == "pull_request"
        and run_attempt > 1
    ):
        try:
            verified = consumer_approval.probe(
                options.repository,
                options.repository_id,
                options.pull_request,
                operation.head_sha,
                request_limit=retry_limit,
                retry=(
                    run_id,
                    run_attempt,
                    os.environ["GITHUB_TRIGGERING_ACTOR"],
                    operation.base_sha,
                ),
            )
            if verified["mode"] == "approved":
                operation.verify()
                receipt = {
                    "protocol": "v6",
                    "status": "skipped",
                    "reason": "existing_native_approval_verified",
                    "approval_review_id": verified["native_review"],
                    "analyzed_head_sha": operation.head_sha,
                    "model_calls_started": 0,
                    "publication_writes": 0,
                    "original_run": verified["original_run"],
                }
                if "rescan_run" in verified:
                    receipt["rescan_run"] = verified["rescan_run"]
                    receipt["original_job"] = verified["original_job"]
                rendered = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
                if options.outcome is not None:
                    options.outcome.write_text(rendered, encoding="utf-8")
                summary = os.environ.get("GITHUB_STEP_SUMMARY")
                if summary:
                    with Path(summary).open("a", encoding="utf-8") as sink:
                        print(consumer_approval.describe(verified), file=sink)
                sys.stdout.write(rendered)
                return 0
            if verified["mode"] != "review":
                raise consumer_approval.Ineligible("Unknown consumer retry mode.")
            used = verified["requests_used"]
            if type(used) is not int or not 0 < used <= retry_limit:
                raise consumer_approval.Ineligible("Invalid retry request accounting.")
            # The initial PR read is already reserved. Carry the other
            # reservation into ordinary review for its first event recheck.
            retry_requests = _OrdinaryRetryRequests(
                retry_limit - used + EVENT_READ_ATTEMPTS, options.github_api_url
            )
            operation = retry_requests.bind(operation)
            wf_transport = UrllibGitHubTransport(
                token=gh_token,
                api_url=options.github_api_url,
                opener=retry_requests.open,
            )
        except consumer_approval.READ_ERRORS as error:
            reason = (
                str(error)
                if isinstance(error, consumer_approval.Ineligible)
                else "Original Actions attempt could not be verified."
            )
            raise ReviewInputError(
                reason, diagnostic="v6_retry_approval_unverified"
            ) from None

    coordinator = V6CoordinatorClient(
        base_url=options.coordinator_url,
        reserve_exchange=retry_requests.reserve_exchange if retry_requests else None,
    )
    writes_enabled = True
    usage_caller_allowance: Callable[[], int] | None = None
    if options.policy_root is not None:
        try:
            trusted_policy = _load_trusted_configuration(options.policy_root)
            writes_enabled = trusted_policy.github.writes
            if downstream and options.event == "pull_request":
                # Ordinary consumer retries share a caller allowance with the
                # App and coordinator. Keep event verification reserved
                # when sizing the ledger retained by the first run.
                future_allowance = (
                    trusted_policy.api_request_limit - 2 * EVENT_READ_ATTEMPTS
                )

                def review_caller_allowance() -> int:
                    if retry_requests is None:
                        return future_allowance
                    return min(
                        future_allowance, retry_requests.remaining - EVENT_READ_ATTEMPTS
                    )

                usage_caller_allowance = review_caller_allowance
        except ReviewInputError:
            writes_enabled = False

    cli_capabilities: tuple[str, ...] = ("review_publish",)
    if writes_enabled:
        if options.effect_kind == "inline_reply":
            cli_capabilities = ("inline_reply", "thread_resolve")
        elif options.effect_kind == "issue_reply":
            cli_capabilities = ("issue_reply",)
        else:
            cli_capabilities = ("review_publish", "check_publish", "thread_resolve")

    di_contract: Mapping[str, Any] | None = None
    di_claims: tuple[Mapping[str, Any], ...] = ()
    di_ci_receipts: tuple[Mapping[str, Any], ...] = ()
    di_qa_receipts: tuple[Mapping[str, Any], ...] = ()
    di_pstack_receipts: tuple[Mapping[str, Any], ...] = ()

    def _load_di_json(path: Path, *, expect_list: bool, flag: str) -> Any:
        from review_sensei.review_decision_contract import strict_json
        from review_sensei.validation import read_bounded_utf8

        target_path = path
        if path.is_symlink():
            raise ReviewInputError(
                f"symlink rejected for {flag}",
                diagnostic="v6_delivery_integrity_invalid_cli_input",
            )
        if options.policy_root is not None:
            policy_root_resolved = options.policy_root.resolve(strict=True)
            resolved_target = path.resolve(strict=True)
            try:
                rel_parts = resolved_target.relative_to(policy_root_resolved).parts
            except ValueError as exc:
                raise ReviewInputError(
                    f"{flag} path escapes trusted policy root",
                    diagnostic="v6_delivery_integrity_invalid_cli_input",
                ) from exc
            cur = policy_root_resolved
            for part in rel_parts:
                cur = cur / part
                if cur.is_symlink():
                    raise ReviewInputError(
                        f"symlink rejected inside trusted policy root for {flag}",
                        diagnostic="v6_delivery_integrity_invalid_cli_input",
                    )
            if not resolved_target.is_file():
                raise ReviewInputError(
                    f"{flag} must be a regular file",
                    diagnostic="v6_delivery_integrity_invalid_cli_input",
                )
            target_path = resolved_target

        try:
            raw_text = read_bounded_utf8(target_path, maximum=1_048_576)
            parsed = strict_json(raw_text)
        except (OSError, ValueError, ReviewInputError) as exc:
            raise ReviewInputError(
                f"invalid JSON for {flag}: {exc}",
                diagnostic="v6_delivery_integrity_invalid_cli_input",
            ) from exc
        if expect_list:
            if not isinstance(parsed, list) or not all(
                isinstance(item, Mapping) for item in parsed
            ):
                raise ReviewInputError(
                    f"{flag} must be a JSON array of objects",
                    diagnostic="v6_delivery_integrity_invalid_cli_input",
                )
            return tuple(dict(item) for item in parsed)
        if not isinstance(parsed, Mapping):
            raise ReviewInputError(
                f"{flag} must be a JSON object",
                diagnostic="v6_delivery_integrity_invalid_cli_input",
            )
        return dict(parsed)

    if options.delivery_integrity_contract is not None:
        di_contract = _load_di_json(
            options.delivery_integrity_contract,
            expect_list=False,
            flag="--delivery-integrity-contract",
        )
    if options.delivery_integrity_claims is not None:
        di_claims = _load_di_json(
            options.delivery_integrity_claims,
            expect_list=True,
            flag="--delivery-integrity-claims",
        )
    if options.delivery_integrity_ci_receipts is not None:
        di_ci_receipts = _load_di_json(
            options.delivery_integrity_ci_receipts,
            expect_list=True,
            flag="--delivery-integrity-ci-receipts",
        )
    if options.delivery_integrity_qa_receipts is not None:
        di_qa_receipts = _load_di_json(
            options.delivery_integrity_qa_receipts,
            expect_list=True,
            flag="--delivery-integrity-qa-receipts",
        )
    if options.delivery_integrity_pstack_receipts is not None:
        di_pstack_receipts = _load_di_json(
            options.delivery_integrity_pstack_receipts,
            expect_list=True,
            flag="--delivery-integrity-pstack-receipts",
        )

    resolved_sensei_dir: Path | None = None
    if options.sensei_dir is not None or "SENSEI_DIR" in os.environ:
        from review_sensei.workspace_checkpoint import resolve_sensei_root

        ws_resolution = resolve_sensei_root(
            explicit_roots=options.sensei_dir,
            env=os.environ,
            check_filesystem=True,
        )
        if ws_resolution["configured"] and ws_resolution["root"] is not None:
            resolved_sensei_dir = Path(ws_resolution["root"])

    config = V6PilotRunConfig(
        owner=owner,
        repo=repo,
        repository_id=options.repository_id,
        pull_request=options.pull_request,
        head_sha=options.head_sha,
        operation_id=operation_id,
        event=GitHubEventKind(options.event),
        visibility=RepositoryVisibility(options.visibility),
        capabilities=cli_capabilities,
        run_id=run_id,
        run_attempt=run_attempt,
        workflow_sha=workflow_sha,
        expected_app_id=options.expected_app_id,
        expected_bot_login=options.expected_bot_login,
        effect_kind=options.effect_kind,
        affirmative_non_submission=options.affirmative_non_submission,
        step_summary_sink=options.step_summary_path,
        outcome_path=options.outcome,
        provider_rates=provider_rates,
        usage_caller_allowance=usage_caller_allowance,
        initial_findings_path=options.initial_findings_json,
        analyze_fresh_pr=options.analyze_fresh_pr,
        require_published_verdict=bool(
            options.require_published_verdict
            and operation
            and operation.operation == "review"
        ),
        policy_root=options.policy_root,
        policy_commit=os.environ.get("V6_EXPECTED_POLICY_COMMIT"),
        provider=options.provider,
        model=options.model,
        provider_base_url=options.provider_base_url,
        allow_custom_endpoint=options.allow_custom_endpoint,
        delivery_integrity_contract=di_contract,
        delivery_integrity_repo_path=options.delivery_integrity_repo_path,
        delivery_integrity_use_github_api=options.delivery_integrity_github_api,
        delivery_integrity_claims=di_claims,
        delivery_integrity_ci_receipts=di_ci_receipts,
        delivery_integrity_qa_receipts=di_qa_receipts,
        delivery_integrity_pstack_receipts=di_pstack_receipts,
        delivery_integrity_include_working_tree=options.delivery_integrity_include_working_tree,
        sensei_dir=resolved_sensei_dir,
        workspace_id=options.workspace_id,
        correlation_id=options.correlation_id,
        story_id=options.story_id,
    )
    if operation is not None:
        config = replace(
            config,
            workflow_operation=operation,
            pre_publish_head_verifier=operation.verify,
            review_remaining=operation.review_remaining,
        )
        if operation.operation == "command":
            reply_cap = (
                "inline_reply" if operation.command_kind == "inline" else "issue_reply"
            )
            cmd_capabilities: tuple[str, ...] = (
                (reply_cap, "review_publish", "check_publish", "thread_resolve")
                if writes_enabled
                else (reply_cap,)
            )
            config = replace(
                config,
                effect_kind="command",
                effect_endpoint_id="command",
                capabilities=cmd_capabilities,
                source_comment_id=operation.source_id,
                source_kind=operation.command_kind,
            )
        elif operation.conversation is not None:
            target = (
                f"/repos/{options.repository}/issues/{options.pull_request}/comments"
                if operation.operation == "issue_reply"
                else f"/repos/{options.repository}/pulls/{options.pull_request}/comments/{operation.root_id}/replies"
            )
            mention = operation
            mention_capabilities: tuple[str, ...] = (
                (
                    mention.operation,
                    "review_publish",
                    "check_publish",
                    "thread_resolve",
                )
                if writes_enabled
                else (mention.operation,)
            )

            def load_mention(
                journal: PartJournal | None = None,
            ) -> tuple[tuple[dict[str, Any], ...], tuple[str, ...]]:
                return analyze_mention(
                    mention,
                    _load_trusted_configuration(options.policy_root),
                    provider=options.provider,
                    model=options.model,
                    provider_base_url=options.provider_base_url,
                    allow_custom_endpoint=options.allow_custom_endpoint,
                    journal=journal,
                )

            config = replace(
                config,
                effect_kind=mention.operation,
                # Validate saved reply evidence against the same verified base
                # as the live analysis, before any published clearance.
                base_sha=mention.base_sha,
                effect_endpoint_id=mention.operation,
                effect_path=target,
                capabilities=mention_capabilities,
                observed_evidence_digests=(mention.source_digest or "",),
                source_comment_id=mention.source_id,
                source_kind="inline"
                if mention.operation == "inline_reply"
                else "issue",
                initial_result_loader=load_mention,
                part_result_loader=load_mention
                if mention.targeted_reassessment
                else None,
            )
    outcome = run_v6_pilot(
        config,
        coordinator=coordinator,
        workflow_token_transport=wf_transport,
        app_transport_factory=retry_requests.app_transport if retry_requests else None,
        github_api_url=options.github_api_url,
    )
    payload = outcome.to_dict()
    if downstream and operation is not None:
        # The runner can attest to its own publication, never another job's
        # result. It has no remaining caller allowance for discovery reads.
        if (
            run_attempt == 1
            and options.event in consumer_approval.RESCAN_EVENTS
            and operation.base_sha
        ):
            command_scope = dict(
                consumer_approval.attestation(
                    options.repository_id,
                    options.pull_request,
                    operation.head_sha,
                    operation.base_sha,
                    run_id,
                ),
                event=options.event,
            )
            if (
                consumer_approval.settled_publication(payload)
                and isinstance(outcome.recovery_outcome, RecoveryCompleted)
                and outcome.recovery_outcome.receipt.github_effect_id
                == payload["github_effect_id"]
            ):
                publication_receipt = outcome.recovery_outcome.receipt
                # Derive the expected trailer from the confirmed receipt,
                # never from a later live review or command-supplied text.
                payload["consumer_marker_sha256"] = canonical_sha256_bytes(
                    effect_tag(
                        publication_receipt.operation_id,
                        publication_receipt.payload_sha256,
                    ).encode()
                )
                payload["consumer_command_scope"] = command_scope
                if (
                    operation.operation == "review"
                    and operation.full_rescan
                    and not operation.review_remaining
                    and consumer_approval.settled_rescan(payload)
                ):
                    payload["consumer_rescan_intent"] = consumer_approval.rescan_intent(
                        command_scope, payload
                    )
            elif consumer_approval.confirmed_nonpublication(payload):
                payload["consumer_nonpublication_scope"] = command_scope
        if options.event == "pull_request" and run_attempt == 1:
            # Printed by the frozen runner itself, not a workflow step in customer YAML.
            payload["consumer_retry_binding"] = consumer_approval.attestation(
                options.repository_id,
                options.pull_request,
                operation.head_sha,
                operation.base_sha,
                run_id,
            )
            if outcome.diagnostic in consumer_approval.PROVIDER_FAILURES:
                # Job-specific retries use the original signed runner. Old jobs
                # must never be advertised as supporting this recovery mode.
                payload["consumer_provider_retry_version"] = 1
        elif (
            options.event
            in ("issue_comment", "pull_request_review_comment", "workflow_dispatch")
            and outcome.status == "completed"
            and outcome.diagnostic is None
            and outcome.lease_released
            and outcome.approval_review_id
        ):
            # Only the standalone inspector can recommend a retry. Do not
            # start another GitHub request or read an archive after settlement.
            notice = (
                "Original Actions job unchanged. After both workflows finish, "
                "use inspect-consumer to check eligibility."
            )
            if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
                try:
                    with Path(summary).open("a", encoding="utf-8") as sink:
                        print(notice, file=sink)
                except OSError:
                    pass
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    if config.require_published_verdict:
        if outcome.status == "completed":
            return 0 if outcome.published_review_verdict in (0, 1, 2) else 1
        if outcome.status == "paused":
            return 0 if _has_confirmed_non_passing_pause_check(outcome) else 1
        return 0 if outcome.status in {"analyzed", "skipped"} else 1
    return 0 if outcome.status in {"analyzed", "completed", "paused", "skipped"} else 1
