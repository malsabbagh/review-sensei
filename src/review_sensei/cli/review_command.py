"""ReviewSensei CLI subpackage module."""

# mypy: disable-error-code=override

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from collections.abc import Callable
from dataclasses import replace
from datetime import timezone
from pathlib import Path
from typing import Any

from ..baseline import (
    RECOVERABLE_FALLBACK_REASONS,
    BaselinePersistenceError,
    admission_context_document,
)
from ..configuration import (
    load_configuration,
)
from ..context import (
    ContextSnapshot,
    RepositoryContextStore,
    ReviewContextSelection,
    SymbolAwareContextPolicy,
)
from ..diff import analyze_diff
from ..document_context import (
    VERSION_ONLY_ACTION_POLICY,
    DocumentSelectionReport,
    SupplementalDocumentPolicy,
)
from ..errors import ContextLoadError, ReviewInputError, ReviewSenseiError
from ..failure_observation import (
    exception_kind as _exception_kind,
)
from ..failure_observation import (
    notify_cli_failure as _notify_cli_failure,
)
from ..learnings import (
    load_repository_learnings,
)
from ..local_decision_route import resolve_local_decision_model
from ..models import (
    LearningEntry,
    ReviewRequest,
    ReviewResult,
    ReviewTransaction,
    transaction_stage_identity,
)
from ..outbound_privacy import (
    OutboundPrivacyRefused,
    privacy_run,
    refuse_opaque_outbound,
    require_outbound_clean,
)
from ..outcomes import (
    REVIEW_EXIT_INCOMPLETE,
    RecoveryArtifact,
    RunOutcome,
    recovery_expires_at,
)
from ..planning import DEFAULT_TOTAL_WORK_BUDGET, related_paths_for_change
from ..presentation import render_review
from ..providers.profiles import get_provider_profile
from ..sanitization import sanitization_scope
from ..service import ReviewRun, same_admitted_primary
from ..session import (
    SESSION_LEDGER_ENV,
    LocalSessionLedger,
    SessionRecord,
    has_unconsumed_successor_grant,
)
from ..validation import read_bounded_utf8
from ..workflow import prepare_diff
from .inference_config import (
    _env_flag,
    _explicit_cli_value,
    _facade,
    _plan_primary_stage_routes,
    _review_exit_status,
    resolve_review_inference,
)
from .parsers import (
    _evaluate_parser,
    _parser,
    _prepare_diff_parser,
)
from .replay_and_session import (
    _checkpoint_cache_request,
    _operational_exit_semantics,
    _package_version,
    _prepare_local_session,
    _transaction_provider_identity,
)
from .subcommands import (
    _MOVED_TO_GITHUB_CLI,
    _OFFLINE_COMMANDS,
    _configure_standard_streams,
    _delegate_moved_command,
    _note_cleanup_failure,
    _print_cli_error,
    _reconcile_hosted_result,
    _report_broker_failure,
    _run_evaluate,
    _run_promotion,
    _sigterm_as_keyboard_interrupt,
    _work_recovery_from_cli,
)


def _resolve_cli_workspace_root(
    args: Any, work_configuration: Any
) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve optional Sensei workspace root without altering unset defaults."""
    explicit_roots = getattr(args, "sensei_dir", None)
    cfg_ws_root = getattr(getattr(work_configuration, "workspace", None), "root", None)
    has_env = "SENSEI_DIR" in os.environ
    if explicit_roots is None and not has_env and cfg_ws_root is None:
        return None, None
    from ..workspace_checkpoint import resolve_sensei_root

    cfg_path = getattr(args, "config", None)
    if cfg_path is None and work_configuration.source is not None:
        cfg_path = Path(work_configuration.source)
    cfg_data = {"workspace": {"root": cfg_ws_root}} if cfg_ws_root is not None else None
    resolved = resolve_sensei_root(
        explicit_roots=explicit_roots,
        env=os.environ,
        config_path=cfg_path,
        config_data=cfg_data,
        check_filesystem=True,
    )
    if not resolved["configured"]:
        return None, None
    return resolved, getattr(args, "workspace_id", None)


def _project_cli_local_workspace(
    *,
    workspace_root: str | None,
    workspace_id: str | None,
    authority_mode: str,
    adopted_from: str | None,
    ledger_root: Path | None,
    repository: str | None,
    pull_request: int | None,
    base_sha: str | None,
    head_sha: str | None,
    provider_calls: int | None,
) -> None:
    if (
        workspace_root is None
        or ledger_root is None
        or not repository
        or pull_request is None
        or not head_sha
    ):
        return
    from ..session import LocalSessionLedger, SessionIdentity
    from ..workspace_checkpoint import project_local_session_run

    project_local_session_run(
        workspace_root,
        ledger=LocalSessionLedger(ledger_root),
        identity=SessionIdentity(repository=repository, pull_request=pull_request),
        base_sha=base_sha,
        head_sha=head_sha,
        workspace_id=workspace_id,
        authority_mode=authority_mode,
        adopted_from=adopted_from,
        provider_calls=provider_calls,
    )


def _write_review_result(args: argparse.Namespace, result: ReviewResult) -> None:
    rendered = render_review(result, output_format=args.format)
    if privacy_run() is not None:
        require_outbound_clean(result.to_dict(), surface="review_result")
        require_outbound_clean(rendered, surface="rendered_review")
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def _unqualified_ollama_outcome(outcome: RunOutcome) -> RunOutcome:
    return replace(
        outcome,
        status="action_required",
        diagnostic=outcome.diagnostic or "qualification_unverified",
        provider_completion="unqualified",
    )


def _replay_unqualified_checkpoint(
    args: argparse.Namespace,
    ledger: object,
    record: SessionRecord | None,
    outcome: RunOutcome,
    *,
    provider_name: str,
    model: str | None,
    policy_digest: str,
) -> RunOutcome:
    if not args.local_session or not isinstance(ledger, LocalSessionLedger):
        return outcome
    transaction = record.transaction if record is not None else None
    if (
        record is None
        or transaction is None
        or transaction.result_sha256 is None
        or record.last_committed_reservation_id != transaction.reservation_id
        or transaction.base_sha != outcome.base_sha
        or transaction.head_sha != outcome.head_sha
        or transaction.policy_digest != policy_digest
    ):
        return outcome
    retained = ledger.load_retained_checkpoint_result(
        record.identity(), transaction=transaction, head_sha=outcome.head_sha
    )
    if (
        retained is None
        or retained.provider != provider_name
        or retained.model != model
        or retained.provider_completion != "unqualified"
        or retained.transaction is None
        or not retained.transaction.logical_identity_matches(transaction)
        or retained.content_digest() != transaction.result_sha256
    ):
        return outcome
    _write_review_result(args, replace(retained, transaction=None))
    if outcome.diagnostic == "already_published":
        outcome = replace(outcome, diagnostic=None)
    return _unqualified_ollama_outcome(outcome)


def main(argv: list[str] | None = None, *, hosted_hooks: object | None = None) -> int:
    """Normalize cancellation after command-specific cleanup has unwound."""
    try:
        with (
            sanitization_scope(task_id=f"cli:{secrets.token_hex(8)}"),
            _sigterm_as_keyboard_interrupt(),
        ):
            return _facade()._main(argv, hosted_hooks=hosted_hooks)
    except OutboundPrivacyRefused as exc:
        _print_cli_error("review-sensei:", exc)
        return REVIEW_EXIT_INCOMPLETE
    except KeyboardInterrupt:
        _print_cli_error("review-sensei: cancelled")
        return 130


def _main(argv: list[str] | None = None, *, hosted_hooks: object | None = None) -> int:
    _configure_standard_streams()
    args_list = list(argv) if argv is not None else sys.argv[1:]
    if args_list and not args_list[0].startswith("-"):
        refuse_opaque_outbound()
    if args_list and args_list[0] == "knowledge-snapshot":
        from .knowledge_snapshot import main as snapshot_main

        return snapshot_main(args_list[1:])
    if args_list and args_list[0] == "architecture-audit":
        from ..architecture_audit.command import main as audit_main

        return audit_main(args_list[1:])
    if args_list and args_list[0] in _MOVED_TO_GITHUB_CLI:
        return _delegate_moved_command(args_list)
    # The default review command is flag-based, so optional commands cannot be
    # required argparse subparsers. config/doctor/plan/learnings/
    # evaluate-convergence use the same first-token command map as prepare-diff,
    # evaluate, github, and promotion.
    if args_list and args_list[0] in _OFFLINE_COMMANDS:
        return _OFFLINE_COMMANDS[args_list[0]](args_list[1:])
    if args_list and args_list[0] == "config":
        return _facade()._run_config_command(args_list[1:])
    if args_list and args_list[0] == "promotion":
        try:
            return _run_promotion(args_list[1:])
        except (
            OSError,
            ValueError,
            KeyError,
            IndexError,
            ReviewSenseiError,
        ) as exc:
            print(f"review-sensei: {exc}", file=sys.stderr)
            return 1
    if args_list and args_list[0] == "prepare-diff":
        args = _prepare_diff_parser().parse_args(args_list[1:])
        if args.version:
            print(_package_version())
            return 0
        try:
            if not args.base_ref or not args.head_ref:
                raise ReviewInputError("--base-ref and --head-ref are required")
            prepare_diff(
                base_ref=args.base_ref,
                head_ref=args.head_ref,
                head_repository=args.head_repository,
                repository=args.repository,
                output=args.output,
                max_diff_bytes=args.max_diff_bytes,
                max_diff_lines=args.max_diff_lines,
                max_diff_files=args.max_diff_files,
                max_diff_hunks=args.max_diff_hunks,
            )
            return 0
        except (OSError, ValueError, ReviewSenseiError) as exc:
            print(f"review-sensei: {exc}", file=sys.stderr)
            return 1
    if args_list and args_list[0] == "evaluate":
        evaluate_argv = args_list[1:]
        try:
            args = _evaluate_parser().parse_args(evaluate_argv)
        except ReviewInputError as exc:
            print(f"review-sensei: {exc}", file=sys.stderr)
            return 1
        try:
            return _run_evaluate(args, argv=evaluate_argv)
        except (OSError, ValueError, ReviewSenseiError) as exc:
            print(f"review-sensei: {exc}", file=sys.stderr)
            return 1
    try:
        args = _parser(include_hosted=hosted_hooks is not None).parse_args(args_list)
    except ReviewInputError as exc:
        print(f"review-sensei: {exc}", file=sys.stderr)
        if _operational_exit_semantics(args_list):
            return 1
        print("review-sensei: reason=invalid-input", file=sys.stderr)
        return REVIEW_EXIT_INCOMPLETE
    if args.review_evidence is not None or args.evidence_request is not None:
        refuse_opaque_outbound()
        from .review_evidence import run_evidence

        try:
            if hosted_hooks is not None:
                raise ReviewInputError("typed evidence requires the local CLI")
            return run_evidence(args, args_list)
        except (OSError, ValueError, ReviewSenseiError, RecursionError):
            _print_cli_error(
                "review-sensei: reason=invalid-or-incomplete-review-evidence"
            )
            return REVIEW_EXIT_INCOMPLETE
    analysis_cleanup: Callable[[BaseException, bool], None] | None = None
    try:
        if args.version:
            print(_package_version())
            return 0
        core_profile = getattr(args, "core_profile", None)
        core_mode = getattr(args, "core_mode", None)
        core_explain = bool(getattr(args, "core_explain", False))
        if core_explain or core_profile is not None or core_mode is not None:
            from ..core_enablement import (
                CoreActivationOptions,
                format_review_activation_human,
                resolve_review_activation,
            )

            as_json = bool(getattr(args, "as_json", False)) or args.format == "json"
            selected_provider = getattr(args, "provider", None)
            if selected_provider in ("codex", "muse-cli", "gemini-cli", "ollama-cli"):
                route_class = "native_cli"
            elif selected_provider == "fixture" or selected_provider is None:
                route_class = "offline"
            else:
                route_class = "api"
            fingerprints: list[tuple[str, str]] = []
            source_state = "unspecified"
            if args.diff is not None:
                if args.diff.is_file():
                    import hashlib

                    source_state = "verified"
                    fingerprints.append(
                        (
                            "diff_sha256",
                            hashlib.sha256(args.diff.read_bytes()).hexdigest(),
                        )
                    )
                else:
                    source_state = "stale"
            hosted_requested = hosted_hooks is not None or bool(
                getattr(args, "github_session_ledger", False)
            )
            outcome = resolve_review_activation(
                workflow="review",
                options=CoreActivationOptions(
                    profile_path=core_profile,
                    mode=core_mode,
                    explain=core_explain,
                    as_json=as_json,
                ),
                route_class=route_class,
                source_state=source_state,
                input_fingerprints=tuple(fingerprints),
                hosted=hosted_requested,
            )
            if core_explain:
                if as_json:
                    sys.stdout.write(
                        json.dumps(outcome.explanation, sort_keys=True, indent=2) + "\n"
                    )
                else:
                    sys.stdout.write(
                        format_review_activation_human(outcome.explanation)
                    )
                return outcome.exit_code
            if not outcome.is_ready:
                if as_json:
                    sys.stdout.write(
                        json.dumps(outcome.explanation, sort_keys=True, indent=2) + "\n"
                    )
                else:
                    sys.stdout.write(
                        format_review_activation_human(outcome.explanation)
                    )
                return outcome.exit_code
            if outcome.effective_mode == "preview":
                preview_doc = {
                    "schema": "review-sensei.review-preview/1",
                    "mode": "preview",
                    "status": "ready" if source_state != "stale" else "hold",
                    "activation": outcome.explanation,
                    "grants_approval": False,
                    "publication_authorized": False,
                    "effects_occurred": False,
                }
                if as_json:
                    sys.stdout.write(
                        json.dumps(preview_doc, sort_keys=True, indent=2) + "\n"
                    )
                else:
                    sys.stdout.write(
                        format_review_activation_human(outcome.explanation)
                    )
                return 0 if source_state != "stale" else 1
        if not args.diff:
            raise ReviewInputError("--diff is required")
        _facade()._validate_live_profile_gates(args, args_list)
        hosted_session_ledger = bool(getattr(args, "github_session_ledger", False))
        local_session = bool(getattr(args, "local_session", False))
        transaction_requested = (
            bool(getattr(args, "transaction", False))
            or local_session
            or args.configuration_context_output is not None
            or args.admission_context_output is not None
        )
        if (
            transaction_requested
            or getattr(args, "session_ledger", None) is not None
            or os.getenv(SESSION_LEDGER_ENV, "").strip()
            or hosted_hooks is not None
            or any(
                getattr(args, name, None) is not None
                for name in (
                    "recovery_artifact",
                    "context_selection_output",
                    "work_recovery_dir",
                    "work_recovery_key_file",
                    "recovery_context_dir",
                    "recovery_context_key_file",
                )
            )
        ):
            refuse_opaque_outbound()
        if not transaction_requested and (
            args.checkpoint_evidence_output is not None
            or args.checkpoint_diagnostics_output is not None
        ):
            raise ReviewInputError(
                "checkpoint diagnostics require an identity-bound transaction"
            )
        if local_session:
            _prepare_local_session(args, hosted_session_ledger=hosted_session_ledger)
        explicit_session_ledger_arg = "--session-ledger" in getattr(
            args, "_explicit_cli_options", ()
        )
        if not hosted_session_ledger:
            for flag, value in (
                ("--oidc-token", getattr(args, "oidc_token", None)),
                ("--repository-id", getattr(args, "repository_id", None)),
            ):
                if value is not None:
                    raise ReviewInputError(f"{flag} requires --github-session-ledger")
        elif not transaction_requested:
            raise ReviewInputError(
                "--github-session-ledger requires an identity-bound transaction"
            )
        if transaction_requested:
            from ..convergence import (
                OPERATOR_REVIEW_MODES,
                resolve_review_convergence_policy,
            )

            if (
                resolve_review_convergence_policy(
                    mode=getattr(args, "review_mode", None)
                ).mode
                not in OPERATOR_REVIEW_MODES
            ):
                raise ReviewInputError("--transaction requires an operator review mode")
            if (
                (args.session_ledger is None and not hosted_session_ledger)
                or not args.repository
                or args.pull_request is None
                or (hosted_session_ledger and not isinstance(args.repository_id, int))
                or not isinstance(args.base_sha, str)
                or len(args.base_sha) != 40
                or any(
                    character not in "0123456789abcdef" for character in args.base_sha
                )
                or not isinstance(args.head_sha, str)
                or len(args.head_sha) != 40
                or any(
                    character not in "0123456789abcdef" for character in args.head_sha
                )
            ):
                raise ReviewInputError(
                    "--transaction requires a session ledger "
                    "(--session-ledger or --github-session-ledger), "
                    "repository/PR identity, and 40-character base/head SHAs"
                )
        use_local_llm_routes = hosted_hooks is None and not hosted_session_ledger
        work_configuration = load_configuration(
            getattr(args, "config", None),
            include_shared_routing=use_local_llm_routes,
        )
        if use_local_llm_routes:
            # Respect the union of exact Decision and shadow option names;
            # neither source can replace a key, endpoint or permission.
            from ..configuration import ProviderEnvironment
            from ..llm_routing import review_route_environment_names

            decision_environment = ProviderEnvironment(
                os.environ,
                review_route_environment_names("decision")
                | review_route_environment_names("decision-shadow"),
            )
            decision = resolve_local_decision_model(
                work_configuration, environ=decision_environment
            )
            if decision != work_configuration.decision:
                if (
                    transaction_requested
                    or getattr(args, "work_recovery_dir", None) is not None
                ):
                    raise ReviewInputError(
                        "llm_route_incompatible: local Decision overrides do not change "
                        "an existing transaction or recovery identity",
                        diagnostic="llm_route_incompatible",
                    )
                work_configuration = replace(work_configuration, decision=decision)
        explicit_provider = _explicit_cli_value(args, args_list, "provider")
        explicit_model = _explicit_cli_value(args, args_list, "model")
        provider_settings, api_key = resolve_review_inference(
            args,
            args_list,
            include_shared_routing=use_local_llm_routes,
            allow_reasoning=(
                not transaction_requested
                and getattr(args, "work_recovery_dir", None) is None
                and getattr(args, "work_recovery_key_file", None) is None
            ),
            configuration=work_configuration,
        )
        if provider_settings.name == "ollama-cli" and (
            args.recovery_artifact is not None
            or args.configuration_context_output is not None
            or args.admission_context_output is not None
            or (args.transaction and not local_session)
        ):
            raise ReviewInputError(
                "Ollama CLI cannot produce publication artifacts without a stop reason"
            )
        if args.stages_dir and args.stage_overlays_dir:
            raise ReviewInputError(
                "--stages-dir and --stage-overlays-dir cannot both be specified"
            )
        if args.categories_dir and not (args.stages_dir or args.stage_overlays_dir):
            raise ReviewInputError(
                "--categories-dir requires --stages-dir or --stage-overlays-dir"
            )
        limits = _facade().DEFAULT_REVIEW_LIMITS
        workspace_info, workspace_id = _resolve_cli_workspace_root(
            args, work_configuration
        )
        if workspace_info is not None:
            refuse_opaque_outbound()
        workspace_root: str | None = (
            workspace_info["root"] if workspace_info is not None else None
        )
        workspace_authority_mode = "native_authoritative"
        workspace_adopted_from: str | None = None
        if (
            workspace_root is not None
            and not hosted_session_ledger
            and transaction_requested
            and args.repository
            and args.pull_request is not None
        ):
            from ..workspace_checkpoint import (
                PRODUCT_NAME as _WS_PRODUCT,
            )
            from ..workspace_checkpoint import (
                derive_run_namespace as _ws_derive_ns,
            )
            from ..workspace_checkpoint import (
                run_directory as _ws_run_dir,
            )

            _ws_repo_id = (
                args.repository
                if ":" in args.repository
                else f"local:{args.repository}"
            )
            _ws_ns = _ws_derive_ns(f"pr-{args.pull_request}", _ws_repo_id)
            _ws_rdir = _ws_run_dir(workspace_root, _WS_PRODUCT, _ws_ns)
            if not explicit_session_ledger_arg:
                _ws_ledger = _ws_rdir / "checkpoints" / "native-ledger"
                _ws_ledger.mkdir(parents=True, exist_ok=True)
                args.session_ledger = _ws_ledger
                workspace_authority_mode = "native_authoritative"
            else:
                workspace_authority_mode = "adopted_native"
                workspace_adopted_from = str(
                    Path(args.session_ledger).resolve(strict=False)
                )
        if (
            getattr(args, "profile", None)
            and get_provider_profile(args.profile).endpoint_scope == "local"
            and work_configuration.decision.enabled
            and work_configuration.decision.provider != "ollama"
        ):
            raise ReviewInputError(
                "a local-only review profile cannot enable remote decisions"
            )
        work_budgets = work_configuration.advanced.review_work
        work_recovery = _work_recovery_from_cli(args, work_configuration)
        resource_budget = _facade()._configured_resource_budget(
            replace(
                _facade().ResourceBudget.for_limits(limits),
                max_prompt_bytes=work_budgets.prompt_resource_limit(limits),
            ),
            work_configuration,
        )
        orchestrate = (
            bool(getattr(args, "orchestrate_large_changes", False))
            or work_budgets.mode == "unified"
        )
        # Read and preflight before loading any provider adapter.  The helper
        # performs a bounded ``maximum + 1`` read and strict UTF-8
        # decoding; the shared analysis validates all diff/path dimensions.
        work_budget = DEFAULT_TOTAL_WORK_BUDGET
        if (
            work_budgets.mode == "unified"
            and resource_budget.max_provider_calls > work_budget.max_provider_calls
        ):
            work_budget = replace(
                work_budget,
                max_chunks=resource_budget.max_provider_calls,
                max_provider_calls=resource_budget.max_provider_calls,
            )
        if orchestrate:
            from ..planning import plan_change

            diff = read_bounded_utf8(
                args.diff,
                maximum=work_budget.max_total_diff_bytes,
                label="diff",
            )
            if work_budgets.mode == "unified":
                analysis = analyze_diff(
                    diff,
                    limits=limits,
                    allow_incomplete=True,
                    max_bytes=work_budget.max_total_diff_bytes,
                    max_lines=work_budget.max_total_diff_lines,
                    max_files=work_budget.max_total_files,
                    max_hunks=work_budget.max_total_hunks,
                )
            else:
                analysis = plan_change(
                    diff, limits=limits, orchestrate=True, work_budget=work_budget
                ).analysis
        else:
            diff = read_bounded_utf8(
                args.diff,
                maximum=limits.max_diff_bytes,
                label="diff",
            )
            analysis = analyze_diff(diff, limits=limits)
        changed_paths = analysis.changed_paths
        learnings: tuple[LearningEntry, ...] = ()
        if args.learning_root:
            learning_store = load_repository_learnings(
                args.learning_root,
                directory=args.learning_directory,
            )
            learnings = learning_store.for_paths(changed_paths)
        stages = None
        if args.stages_dir or args.stage_overlays_dir:
            from ..stages import load_stages_with_overlays

            stages = load_stages_with_overlays(
                stages_dir=args.stages_dir,
                stage_overlays_dir=args.stage_overlays_dir,
                categories_dir=args.categories_dir,
            )
        stage_models = {}
        stage_efforts = {}
        stage_limits = {}
        if use_local_llm_routes:
            routes = _plan_primary_stage_routes(
                work_configuration,
                stages=stages if stages is not None else _facade().DEFAULT_STAGES,
                backend=args._sensei_backend,
                model=provider_settings.model,
                explicit_provider=explicit_provider
                if isinstance(explicit_provider, str)
                else None,
                explicit_model=explicit_model
                if isinstance(explicit_model, str)
                else None,
                explicit_reasoning=args.reasoning,
                explicit_options=getattr(args, "_sensei_provider_options", None),
                explicit_limits=getattr(args, "_sensei_limits", None),
                primary_limits=provider_settings.stage_limits,
                run_profile=provider_settings.profile,
                endpoint=args.base_url,
            )
            for name, route in routes.items():
                if (route.backend, route.model, route.reasoning_effort) != (
                    args._sensei_backend,
                    provider_settings.model,
                    provider_settings.reasoning_effort,
                ) or route.limits != provider_settings.stage_limits:
                    stage_models[name] = route.model
                    stage_efforts[name] = route.reasoning_effort
                    stage_limits[name] = route.limits
            if stage_models and (transaction_requested or work_recovery is not None):
                raise ReviewInputError(
                    "llm_route_incompatible: stage overrides cannot change a transaction or recovery identity",
                    diagnostic="llm_route_incompatible",
                )
        from ..convergence import (
            OPERATOR_REVIEW_MODES,
            resolve_review_convergence_policy,
        )
        from ..session import (
            SessionIdentity,
            SessionLedger,
            admission_diagnostic,
            checkpoint_baseline_capacity,
            checkpoint_review_analysis,
            has_irrecoverable_transaction_grant,
            prepare_review_transaction,
            prepare_session_round,
            record_session_failed_attempt,
            resolve_local_session_ledger,
            review_analysis_checkpoint_eligible,
            session_reservation_id,
            should_skip_automation,
        )

        policy = resolve_review_convergence_policy(
            mode=getattr(args, "review_mode", None),
            quality=work_configuration.review.quality,
        )
        # Normalize the caller-supplied snapshot identity once.  The live
        # inference request intentionally remains unbound; these values are
        # the trusted identity used only for session admission, checkpoint
        # cache keys, and public outcome metadata.
        resolved_base_sha = (args.base_sha or "").strip().lower() or None
        resolved_head_sha = (args.head_sha or "").strip().lower() or None
        effective_profile = (
            get_provider_profile(provider_settings.profile).name
            if provider_settings.profile
            else "default"
        )
        transaction_provider_identity, transaction_model = (
            _transaction_provider_identity(provider_settings)
        )
        ledger: SessionLedger | None = resolve_local_session_ledger(
            getattr(args, "session_ledger", None)
        )
        if ledger is not None:
            from ..session import LocalSessionLedger
            from ..session_phases import AnalysisSessionPhases

            if isinstance(ledger, LocalSessionLedger):
                local_root = ledger.root
                local_phases = AnalysisSessionPhases(
                    lambda budget: LocalSessionLedger(
                        local_root, evidence_budget=budget
                    ),
                    ledger.evidence_budget,
                )
                ledger = local_phases.admission
        if ledger is None and hosted_session_ledger:
            assert resolved_head_sha is not None
            assert isinstance(args.repository_id, int)
            if hosted_hooks is None or not hasattr(hosted_hooks, "resolve_ledger"):
                raise ReviewInputError(
                    "hosted session ledger requires review-sensei-github"
                )
            ledger = hosted_hooks.resolve_ledger(  # type: ignore[attr-defined]
                args, resolved_head_sha=resolved_head_sha
            )
        rescan_request = None
        remaining_requested = getattr(args, "review_remaining", False)
        if getattr(args, "rescan", False) or remaining_requested:
            requested_operation = (
                "--review-remaining" if remaining_requested else "--rescan"
            )
            if not hosted_session_ledger or not transaction_requested or ledger is None:
                raise ReviewInputError(
                    f"{requested_operation} requires a hosted identity-bound transaction"
                )
            if hosted_hooks is None or not hasattr(hosted_hooks, "resolve_rescan"):
                raise ReviewInputError(
                    f"{requested_operation} requires verified hosted event authority"
                )
            rescan_request = hosted_hooks.resolve_rescan(args, ledger)
            if rescan_request is not None and (
                (getattr(rescan_request, "mode", "full") == "remaining")
                != bool(remaining_requested)
            ):
                raise ReviewInputError(
                    "authenticated remaining/full review mode differs from requested operation"
                )
        identity = None
        reservation = None
        held_reservation: str | None = None
        prepared_round = None
        prepared_transaction = None
        prior_committed_transaction = (
            rescan_request.source
            if rescan_request is not None
            and getattr(rescan_request, "source", None) is not None
            else None
        )
        transaction_configuration_digest: str | None = None
        transaction_configuration_context: dict[str, object] | None = None
        transaction_evidence_digest: str | None = None

        analysis_cleanup_started = False

        def cleanup_analysis_reservation(
            *, charge_failed_attempt: bool
        ) -> SessionRecord | None:
            """Clean up only while this invocation still owns the reservation.

            A ledger write can be durable even when its adapter reports an
            exception after the replacement.  In that case checkpointing has
            already advanced the transaction to ``publication_pending`` and
            cleared the reservation; charging a failed attempt would both
            obscure the committed result and risk mutating a later retry.
            Re-read the record before cleanup and preserve any state that no
            longer carries this reservation.
            """

            if (
                ledger is None
                or identity is None
                or held_reservation is None
                or policy.mode not in OPERATOR_REVIEW_MODES
            ):
                return None
            nonlocal analysis_cleanup_started
            if analysis_cleanup_started:
                return None
            analysis_cleanup_started = True
            claim = getattr(ledger, "claim_analysis_cleanup", None)
            if callable(claim) and not claim(identity, held_reservation):
                return None
            loaded = ledger.load(identity)
            if loaded.status not in {"ok", "migrated"} or loaded.record is None:
                raise ReviewInputError(f"session ledger load failed: {loaded.status}")
            current = loaded.record
            if current.reservation_id != held_reservation:
                # The checkpoint may have committed despite an adapter error,
                # or another writer may now own the identity.  Neither state
                # is an analysis reservation this invocation may charge.
                return None
            if charge_failed_attempt:
                return record_session_failed_attempt(
                    ledger,
                    identity,
                    reservation_id=held_reservation,
                    head_sha=head_sha,
                    expected_generation=current.generation,
                )
            else:
                can_mark_direct_abort = hasattr(
                    ledger, "_direct_final_abort"
                ) or hasattr(ledger, "__dict__")
                previous_direct_abort = getattr(ledger, "_direct_final_abort", False)
                if can_mark_direct_abort:
                    setattr(ledger, "_direct_final_abort", True)
                try:
                    return ledger.abort(
                        identity,
                        reservation_id=held_reservation,
                        expected_generation=current.generation,
                    )
                finally:
                    if can_mark_direct_abort:
                        setattr(ledger, "_direct_final_abort", previous_direct_abort)

        def cleanup_analysis_error(
            analysis_error: BaseException, charge_failed_attempt: bool
        ) -> None:
            if (
                ledger is None
                or identity is None
                or held_reservation is None
                or policy.mode not in OPERATOR_REVIEW_MODES
            ):
                return
            try:
                cleanup_analysis_reservation(
                    charge_failed_attempt=charge_failed_attempt
                )
            except BaseException as cleanup_error:
                _note_cleanup_failure(analysis_error, cleanup_error)

        analysis_cleanup = cleanup_analysis_error

        def emit_durable_baseline_recovery(reason: str) -> int:
            cleanup_analysis_reservation(charge_failed_attempt=False)
            outcome = RunOutcome(
                "action_required",
                repository=args.repository,
                pull_request_number=args.pull_request,
                base_sha=resolved_base_sha,
                head_sha=resolved_head_sha,
                diagnostic="durable_baseline_recovery_required",
                stage_summary={"baseline_recovery": reason},
                provider_calls=0,
            )
            _facade().emit_host_outcome(outcome, output_path=args.outcome)
            return _review_exit_status(args, outcome)

        if (
            ledger is not None
            and args.repository
            and args.pull_request is not None
            and policy.mode in OPERATOR_REVIEW_MODES
        ):
            preflight = ledger.load(
                SessionIdentity(
                    repository=args.repository,
                    pull_request=args.pull_request,
                    repository_id=args.repository_id if hosted_session_ledger else None,
                )
            )
            if preflight.status == "expired":
                raise ReviewInputError(
                    "session ledger load failed: expired; authenticated recovery is "
                    "required: re-enroll the session or explicitly replace the "
                    "expired session marker"
                )
            if preflight.status not in {"ok", "migrated", "missing"}:
                raise ReviewInputError(
                    f"session ledger load failed: {preflight.status}"
                )
            if resolved_head_sha is None:
                raise ReviewInputError(
                    "operator-mode session admission requires --head-sha"
                )
            if transaction_requested and preflight.record is not None:
                from ..convergence import evaluate_round_admission

                preflight_decision = evaluate_round_admission(
                    preflight.record.to_round_state(
                        head_sha=resolved_head_sha,
                        paused=(
                            preflight.record.operator_paused
                            or preflight.record.reservation_id is not None
                        ),
                    ),
                    policy,
                )
                # The later atomic reservation repeats these fences after
                # context construction; refusal never constructs a provider.
                if should_skip_automation(preflight_decision, inference=True):
                    skipped = getattr(hosted_hooks, "skip_completed_analysis", None)
                    if callable(skipped):
                        skipped(ledger, preflight.record, preflight_decision)
                    outcome = RunOutcome(
                        "action_required"
                        if preflight_decision.handoff
                        else "skipped_policy",
                        repository=args.repository,
                        pull_request_number=args.pull_request,
                        base_sha=resolved_base_sha,
                        head_sha=resolved_head_sha,
                        diagnostic=admission_diagnostic(preflight_decision),
                        provider_calls=0,
                    )
                    outcome = _replay_unqualified_checkpoint(
                        args,
                        ledger,
                        preflight.record,
                        outcome,
                        provider_name=provider_settings.name,
                        model=provider_settings.model,
                        policy_digest=policy.digest(),
                    )
                    _facade().emit_host_outcome(outcome, output_path=args.outcome)
                    return _review_exit_status(args, outcome)
            if not transaction_requested:
                # Keep legacy unbound reviews' admission before provider
                # construction; only transactions need the full context key.
                head_sha = resolved_head_sha
                identity = SessionIdentity(
                    repository=args.repository,
                    pull_request=args.pull_request,
                    repository_id=args.repository_id if hosted_session_ledger else None,
                )
                reservation = session_reservation_id(
                    repository=args.repository,
                    pull_request=args.pull_request,
                    head_sha=head_sha,
                    kind="publish",
                )
                prepared_round = prepare_session_round(
                    ledger,
                    identity,
                    policy,
                    reservation_id=reservation,
                    head_sha=head_sha,
                )
                held_reservation = (
                    prepared_round.reservation_id
                    if prepared_round.decision.admit
                    else None
                )
                if should_skip_automation(prepared_round.decision, inference=True):
                    outcome = RunOutcome(
                        "action_required"
                        if prepared_round.decision.handoff
                        else "skipped_policy",
                        repository=args.repository,
                        pull_request_number=args.pull_request,
                        base_sha=resolved_base_sha,
                        head_sha=head_sha,
                        diagnostic=admission_diagnostic(prepared_round.decision),
                        provider_calls=0,
                    )
                    _facade().emit_host_outcome(outcome, output_path=args.outcome)
                    return _review_exit_status(args, outcome)

        provider, stage_providers = _facade().bind_stage_providers(
            registry=_facade().default_registry(),
            settings=provider_settings,
            stages=stages if stages is not None else _facade().DEFAULT_STAGES,
            **(
                {
                    "stage_models": stage_models,
                    "stage_efforts": stage_efforts,
                    "stage_limits": stage_limits,
                }
                if stage_models
                else {}
            ),
        )

        service = _facade().ReviewService(
            provider,
            stages=stages,
            stage_providers=stage_providers,
            work_budgets=work_budgets,
            budget=resource_budget,
            decision_configuration=work_configuration.decision,
            decision_provider=_facade()
            .default_decision_registry()
            .create(work_configuration.decision, os.environ),
            generated_mirrors=work_configuration.advanced.generated_mirrors,
        )
        context_root = args.context_root or args.learning_root
        context_store = (
            RepositoryContextStore(context_root) if context_root is not None else None
        )
        symbol_context_enabled = bool(args.enable_symbol_context) or _env_flag(
            "REVIEWSENSEI_ENABLE_SYMBOL_CONTEXT"
        )
        source_policy = SymbolAwareContextPolicy(enabled=False)
        snapshot = None
        untrusted_head_sha = None
        if symbol_context_enabled:
            allowed_paths = tuple(args.symbol_context_allowed_path) or ("**",)
            source_policy = SymbolAwareContextPolicy(
                enabled=True,
                allowed_paths=allowed_paths,
                max_files=args.symbol_context_max_files,
                max_bytes=args.symbol_context_max_bytes,
                max_depth=args.symbol_context_max_depth,
            )
            base_sha = resolved_base_sha or ""
            if not base_sha:
                raise ReviewInputError(
                    "--enable-symbol-context requires --base-sha for the trusted "
                    "base snapshot"
                )
            snapshot = ContextSnapshot(base_sha, kind="base")
            untrusted_head_sha = resolved_head_sha
        document_policy = SupplementalDocumentPolicy.from_configuration(
            work_configuration
        )
        context_selection = _facade().build_review_context_selection(
            service.review_categories,
            changed_paths=changed_paths,
            learnings=learnings,
            context_store=context_store,
            source_context_policy=source_policy,
            snapshot=snapshot,
            changed_lines=analysis.changed_lines,
            diff_analysis=analysis,
            document_policy=document_policy,
        )

        def _collect_document_reports(
            selection: ReviewContextSelection,
        ) -> list[dict[str, object]]:
            reports: list[dict[str, object]] = []
            for lens in selection.lens_contexts:
                report = lens.document_selection
                if isinstance(report, DocumentSelectionReport):
                    metadata = report.to_prompt_dict()
                    reports.append(
                        {
                            "category_id": lens.category_id,
                            **metadata,
                            "inventory": [item.to_dict() for item in report.decisions],
                        }
                    )
            return reports

        def _uses_version_only_document_scope(
            selection: ReviewContextSelection,
        ) -> bool:
            return any(
                isinstance(lens.document_selection, DocumentSelectionReport)
                and lens.document_selection.policy == VERSION_ONLY_ACTION_POLICY
                for lens in selection.lens_contexts
            )

        document_reports = _collect_document_reports(context_selection)
        for report_entry in document_reports:
            if report_entry["omitted"] or report_entry["summarized"]:
                print(
                    "review-sensei: document-context "
                    + json.dumps(
                        {
                            "category_id": report_entry["category_id"],
                            **{
                                key: report_entry[key]
                                for key in (
                                    "policy",
                                    "discovered",
                                    "selected",
                                    "summarized",
                                    "omitted",
                                    "inventory_sha256",
                                    "omission_reasons",
                                )
                            },
                        },
                        ensure_ascii=True,
                        sort_keys=True,
                    ),
                    file=sys.stderr,
                )
        if args.context_selection_output is not None:
            args.context_selection_output.write_text(
                json.dumps(document_reports, ensure_ascii=True, indent=2) + "\n",
                encoding="utf-8",
            )

        from ..generated_mirrors import (
            VerifiedMirrorAttestation,
            load_pinned_mirror_rules,
            verify_generated_mirrors,
        )

        verified_mirrors: tuple[VerifiedMirrorAttestation, ...] = ()
        if (
            work_configuration.advanced.generated_mirrors
            and resolved_base_sha
            and resolved_head_sha
        ):
            import subprocess

            mirror_candidate = (
                args.context_root
                or args.learning_root
                or (
                    work_configuration.root
                    if work_configuration.source is not None
                    else None
                )
                or Path.cwd()
            )
            top = subprocess.run(
                [
                    "git",
                    "-C",
                    str(mirror_candidate),
                    "-c",
                    "core.hooksPath=",
                    "rev-parse",
                    "--show-toplevel",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if top.returncode == 0 and top.stdout.strip():
                mirror_root = Path(top.stdout.strip())
                verified_mirrors = verify_generated_mirrors(
                    mirror_root,
                    rules=load_pinned_mirror_rules(
                        mirror_root,
                        Path(work_configuration.source),
                        resolved_base_sha,
                    )
                    if work_configuration.source is not None
                    else (),
                    base_sha=resolved_base_sha,
                    head_sha=resolved_head_sha,
                    policy_commit=resolved_base_sha,
                    changed_paths=changed_paths,
                )

        effective_model = provider_settings.model or provider.model or args.model
        request = ReviewRequest(
            diff=diff,
            repository=args.repository,
            pull_request_number=args.pull_request,
            title=args.title,
            instructions=args.instructions,
            model=effective_model,
            learnings=learnings,
            active_category_ids=context_selection.active_category_ids,
            lens_contexts=context_selection.lens_contexts,
            propose_learnings=args.propose_learnings,
            limits=limits,
            source_context=context_selection.source_context,
            untrusted_head_sha=untrusted_head_sha,
            orchestrate_large_changes=orchestrate,
            work_budget=work_budget,
            work_policy_digest=service.work_policy_digest,
            verified_mirrors=verified_mirrors,
        )
        current_key = service.context_cache_key(
            _checkpoint_cache_request(
                request, base_sha=resolved_base_sha, head_sha=resolved_head_sha
            ),
            profile=effective_profile,
        )
        if (
            ledger is not None
            and args.repository
            and args.pull_request is not None
            and policy.mode in OPERATOR_REVIEW_MODES
            and transaction_requested
        ):
            if resolved_head_sha is None:
                raise ReviewInputError(
                    "operator-mode session admission requires --head-sha"
                )
            head_sha = resolved_head_sha
            identity = SessionIdentity(
                repository=args.repository,
                pull_request=args.pull_request,
                repository_id=(
                    getattr(args, "repository_id", None)
                    if hosted_session_ledger
                    else None
                ),
            )
            reservation = session_reservation_id(
                repository=args.repository,
                pull_request=args.pull_request,
                head_sha=head_sha,
                kind="publish",
            )
            if transaction_requested:
                effective_base_sha = resolved_base_sha or ""
                effective_stages = (
                    stages if stages is not None else _facade().DEFAULT_STAGES
                )
                stage_identity, category_policy = transaction_stage_identity(
                    effective_stages
                )
                transaction_configuration_context = (
                    _facade().build_transaction_configuration_context(
                        provider=transaction_provider_identity,
                        model=transaction_model,
                        stages=stage_identity,
                        category_policy=category_policy,
                        publication_mode=policy.mode,
                        orchestration_enabled=orchestrate,
                        work_policy_digest=service.work_policy_digest,
                    )
                )
                transaction_configuration_digest = (
                    ReviewTransaction.compute_configuration_digest(
                        transaction_configuration_context
                    )
                )
                # The analysis CLI produces the compatible single-pass result
                # contract only. Confirmed evidence is a separate publication
                # gate and requires a reviewed snapshot plus candidate
                # verification, so it cannot be represented by this path.
                transaction_evidence_digest = ReviewTransaction.compute_evidence_digest(
                    {"evidence_policy": "legacy", "snapshot_sha256": None}
                )
                if current_key is not None:
                    # One deterministic attempt per exact trusted snapshot and
                    # context. A changed base on the same head is new work;
                    # retries keep the same id and cannot charge another pass.
                    reservation = session_reservation_id(
                        repository=args.repository,
                        pull_request=args.pull_request,
                        head_sha=head_sha,
                        kind=(
                            "publish:"
                            + current_key.digest()
                            + ":"
                            + policy.digest()
                            + ":"
                            + transaction_configuration_digest
                            + ":"
                            + transaction_evidence_digest
                        ),
                    )
                    loaded = ledger.load(identity)
                    if (
                        loaded.status in {"ok", "migrated"}
                        and loaded.record is not None
                    ):
                        prior = loaded.record
                        if (
                            (rescan_request is None or remaining_requested)
                            and document_policy.version_only_action_updates
                            and _uses_version_only_document_scope(context_selection)
                            and prior.transaction is not None
                            and prior.transaction.base_sha == effective_base_sha
                            and prior.transaction.head_sha == head_sha
                            and prior.transaction.policy_digest == policy.digest()
                            and prior.transaction.configuration_digest
                            == transaction_configuration_digest
                            and prior.transaction.evidence_digest
                            == transaction_evidence_digest
                        ):
                            tx_prior = prior.transaction
                            try:
                                prior_baseline = _facade().read_session_baseline(
                                    ledger, prior
                                )
                            except ReviewInputError:
                                prior_baseline = None

                            def _matches_prior_reservation(
                                candidate_key: object,
                                candidate_reservation: str,
                                candidate_prefix: str,
                            ) -> bool:
                                matched = (
                                    tx_prior.reservation_id == candidate_reservation
                                    or (
                                        prior.last_committed_reservation_id
                                        == candidate_reservation
                                    )
                                    or (
                                        prior_baseline is not None
                                        and prior_baseline.cache_key == candidate_key
                                    )
                                )
                                if not matched and prior.rescan_state is not None:
                                    raw_receipts = prior.rescan_state.get("receipts")
                                    if isinstance(raw_receipts, list):
                                        matched = any(
                                            isinstance(item, dict)
                                            and item.get("ordinary_reservation")
                                            == candidate_reservation
                                            and item.get("reservation")
                                            == tx_prior.reservation_id
                                            for item in raw_receipts
                                        )
                                if (
                                    not matched
                                    and prior.failed_attempts > 0
                                    and prior.failed_attempts_head_sha == head_sha
                                ):
                                    base_gen = min(
                                        prior.generation, tx_prior.generation
                                    )
                                    top_gen = max(prior.generation, tx_prior.generation)
                                    candidate_generations = tuple(
                                        range(max(0, base_gen - 3), top_gen + 1)
                                    )
                                    matched = any(
                                        session_reservation_id(
                                            repository=args.repository,
                                            pull_request=args.pull_request,
                                            head_sha=head_sha,
                                            kind=(
                                                candidate_prefix
                                                + f":partial-continue:{failed_idx}:{gen}"
                                            ),
                                        )
                                        in {
                                            tx_prior.reservation_id,
                                            prior.last_committed_reservation_id,
                                        }
                                        for failed_idx in range(
                                            1, prior.failed_attempts + 1
                                        )
                                        for gen in candidate_generations
                                    )
                                return matched

                            current_prefix = (
                                "publish:"
                                + current_key.digest()
                                + ":"
                                + policy.digest()
                                + ":"
                                + transaction_configuration_digest
                                + ":"
                                + transaction_evidence_digest
                            )
                            current_matched = _matches_prior_reservation(
                                current_key, reservation, current_prefix
                            )
                            if not current_matched:
                                try:
                                    legacy_selection = _facade().build_review_context_selection(
                                        service.review_categories,
                                        changed_paths=changed_paths,
                                        learnings=learnings,
                                        context_store=context_store,
                                        source_context_policy=source_policy,
                                        snapshot=snapshot,
                                        changed_lines=analysis.changed_lines,
                                        diff_analysis=None,
                                        document_policy=SupplementalDocumentPolicy(
                                            version_only_action_updates=False,
                                            guidance_paths=document_policy.guidance_paths,
                                        ),
                                    )
                                except ContextLoadError:
                                    legacy_selection = None
                                if legacy_selection is not None:
                                    legacy_request = replace(
                                        request,
                                        active_category_ids=legacy_selection.active_category_ids,
                                        lens_contexts=legacy_selection.lens_contexts,
                                        source_context=legacy_selection.source_context,
                                    )
                                    legacy_key = service.context_cache_key(
                                        _checkpoint_cache_request(
                                            legacy_request,
                                            base_sha=resolved_base_sha,
                                            head_sha=resolved_head_sha,
                                        ),
                                        profile=effective_profile,
                                    )
                                    if legacy_key is not None:
                                        legacy_prefix = (
                                            "publish:"
                                            + legacy_key.digest()
                                            + ":"
                                            + policy.digest()
                                            + ":"
                                            + transaction_configuration_digest
                                            + ":"
                                            + transaction_evidence_digest
                                        )
                                        legacy_reservation = session_reservation_id(
                                            repository=args.repository,
                                            pull_request=args.pull_request,
                                            head_sha=head_sha,
                                            kind=legacy_prefix,
                                        )
                                        legacy_matched = _matches_prior_reservation(
                                            legacy_key,
                                            legacy_reservation,
                                            legacy_prefix,
                                        )
                                        if legacy_matched:
                                            context_selection = legacy_selection
                                            request = legacy_request
                                            current_key = legacy_key
                                            reservation = legacy_reservation
                                            if (
                                                args.context_selection_output
                                                is not None
                                            ):
                                                args.context_selection_output.write_text(
                                                    json.dumps(
                                                        _collect_document_reports(
                                                            context_selection
                                                        ),
                                                        ensure_ascii=True,
                                                        indent=2,
                                                    )
                                                    + "\n",
                                                    encoding="utf-8",
                                                )
                        if prior_committed_transaction is None:
                            prior_committed_transaction = prior.transaction
                        history = prior.convergence_history
                        is_completed_local_checkpoint = (
                            bool(getattr(args, "local_session", False))
                            and prior.transaction is not None
                            and prior.transaction.phase == "publication_pending"
                            and prior.transaction.result_sha256 is not None
                            and prior.last_committed_reservation_id
                            == prior.transaction.reservation_id
                        )
                        if (
                            provider_settings.native_cli_binding is not None
                            and prior.transaction is not None
                            and prior.transaction.head_sha == head_sha
                            and (
                                (
                                    prior.transaction.phase
                                    not in {
                                        "publication_succeeded",
                                        "publication_suppressed",
                                    }
                                    and not is_completed_local_checkpoint
                                )
                                or (
                                    prior.failed_attempts > 0
                                    and prior.failed_attempts_head_sha == head_sha
                                )
                            )
                        ):
                            raise ReviewInputError(
                                "unfinished native CLI review transactions cannot be "
                                "resumed because external operator account and "
                                "administrator policy state cannot be independently "
                                "verified"
                            )
                        # Preserve idempotency for an unchanged legacy attempt
                        # whose current context is proved by its full baseline.
                        if prior.transaction is not None and isinstance(history, dict):
                            try:
                                previous = _facade().read_session_baseline(
                                    ledger, prior
                                )
                            except ReviewInputError:
                                previous = None
                            tx = prior.transaction
                            if (
                                previous is not None
                                and previous.cache_key == current_key
                                and tx.base_sha == effective_base_sha
                                and tx.head_sha == head_sha
                                and tx.policy_digest == policy.digest()
                                and tx.configuration_digest
                                == transaction_configuration_digest
                                and tx.evidence_digest == transaction_evidence_digest
                                and prior.last_committed_reservation_id
                                == tx.reservation_id
                            ):
                                reservation = tx.reservation_id
                        elif (
                            rescan_request is None
                            and (
                                not hosted_session_ledger
                                or has_unconsumed_successor_grant(
                                    prior, head_sha, policy_digest=policy.digest()
                                )
                                is not None
                            )
                            and prior.transaction is not None
                            and prior.transaction.phase == "publication_succeeded"
                            and prior.transaction.head_sha == head_sha
                            and prior.failed_attempts > 0
                            and prior.failed_attempts_head_sha == head_sha
                            and prior.last_committed_reservation_id == reservation
                        ):
                            reservation = session_reservation_id(
                                repository=args.repository,
                                pull_request=args.pull_request,
                                head_sha=head_sha,
                                kind=(
                                    "publish:"
                                    + current_key.digest()
                                    + ":"
                                    + policy.digest()
                                    + ":"
                                    + transaction_configuration_digest
                                    + ":"
                                    + transaction_evidence_digest
                                    + f":partial-continue:{prior.failed_attempts}:{prior.generation}"
                                ),
                            )
                prepared_round = prepare_review_transaction(
                    ledger,
                    identity,
                    policy,
                    reservation_id=reservation,
                    base_sha=effective_base_sha,
                    head_sha=head_sha,
                    configuration_digest=transaction_configuration_digest,
                    evidence_digest=transaction_evidence_digest,
                    rescan_request=rescan_request,
                )
                prepared_transaction = prepared_round.transaction
            else:
                prepared_round = prepare_session_round(
                    ledger,
                    identity,
                    policy,
                    reservation_id=reservation,
                    head_sha=head_sha,
                )
            held_reservation = (
                prepared_round.reservation_id if prepared_round.decision.admit else None
            )
            if should_skip_automation(prepared_round.decision, inference=True):
                skipped = getattr(hosted_hooks, "skip_completed_analysis", None)
                if callable(skipped):
                    skipped(ledger, prepared_round.record, prepared_round.decision)
                from ..rescan import (
                    PUBLICATION_RECOVERY_PHASES,
                    rescan_publication_recovery,
                )

                transaction = prepared_round.record.transaction
                # Ordinary duplicates of a successful rescan stay suppressed.
                # Recovery is only publication_pending/publication_failed for
                # this same reservation. A new rescan_request is not required:
                # that request was consumed, and the retry republishes the
                # result that already exists.
                publication_recovery_required = False
                if (
                    not getattr(args, "local_session", False)
                    and not prepared_round.decision.handoff
                    and prepared_round.reservation_id is None
                    and transaction is not None
                    and transaction.phase in PUBLICATION_RECOVERY_PHASES
                    and prepared_round.record.last_committed_reservation_id
                    == transaction.reservation_id
                    and (
                        transaction.reservation_id == reservation
                        or rescan_publication_recovery(prepared_round.record, head_sha)
                    )
                ):
                    publication_recovery_required = True
                status = (
                    "action_required"
                    if prepared_round.decision.handoff or publication_recovery_required
                    else "skipped_policy"
                )
                outcome = RunOutcome(
                    status,
                    repository=args.repository,
                    pull_request_number=args.pull_request,
                    base_sha=resolved_base_sha,
                    head_sha=head_sha,
                    diagnostic=(
                        "publication_recovery_required"
                        if publication_recovery_required
                        else admission_diagnostic(prepared_round.decision)
                    ),
                    provider_calls=0,
                )
                outcome = _replay_unqualified_checkpoint(
                    args,
                    ledger,
                    prepared_round.record,
                    outcome,
                    provider_name=provider_settings.name,
                    model=provider_settings.model,
                    policy_digest=policy.digest(),
                )
                _facade().emit_host_outcome(outcome, output_path=args.outcome)
                _project_cli_local_workspace(
                    workspace_root=workspace_root,
                    workspace_id=workspace_id,
                    authority_mode=workspace_authority_mode,
                    adopted_from=workspace_adopted_from,
                    ledger_root=(
                        Path(args.session_ledger)
                        if args.session_ledger is not None and not hosted_session_ledger
                        else None
                    ),
                    repository=args.repository,
                    pull_request=args.pull_request,
                    base_sha=resolved_base_sha,
                    head_sha=head_sha,
                    provider_calls=outcome.provider_calls,
                )
                if publication_recovery_required:
                    print(
                        "review-sensei: analysis already committed; publication "
                        "requires the original validated result and trusted "
                        "configuration/admission contexts; do not rerun inference",
                        file=sys.stderr,
                    )
                print(f"review-sensei: {outcome.status}", file=sys.stderr)
                return _review_exit_status(args, outcome)
        incremental = None
        verification_scope = None
        admission_baseline = None
        # F3 durable-baseline enforcement is explicitly opted into by the
        # identity-bound transaction/artifact request. Legacy operator runs
        # keep their prior full-review behavior until that flag is selected.
        baseline_enforcement_requested = transaction_requested
        irrecoverable_grant = (
            has_irrecoverable_transaction_grant(
                prepared_round.record, resolved_head_sha
            )
            if prepared_round is not None
            else None
        )
        if (
            ledger is not None
            and identity is not None
            and prepared_round is not None
            and policy.mode in OPERATOR_REVIEW_MODES
            and baseline_enforcement_requested
            and prepared_round.record.completed_initial_reviews > 0
        ):
            history = prepared_round.record.convergence_history
            if not isinstance(history, dict) or history.get("state") != "completed":
                return emit_durable_baseline_recovery("missing-or-unfinished-history")
            try:
                persisted_baseline = _facade().read_session_baseline(
                    ledger, prepared_round.record
                )
            except ReviewInputError:
                return emit_durable_baseline_recovery("malformed-baseline")
            if persisted_baseline is None:
                return emit_durable_baseline_recovery("missing-baseline")
            # Reserving this round advances generation once. Valid prior history
            # precedes that reserved generation; equality denotes future history.
            if (
                persisted_baseline.cache_key.repository != identity.repository
                or persisted_baseline.cache_key.pull_request != identity.pull_request
                or persisted_baseline.generation >= prepared_round.record.generation
            ):
                return emit_durable_baseline_recovery("baseline-identity-mismatch")
            # The complete inherited baseline is authenticated and retained,
            # including all original counters/history. Its findings belong to
            # the unresolved origin, not fresh lifecycle inference. The first
            # new review therefore performs a full pass; the independent hold
            # remains mandatory for every approval consumer.
            consumed_gen = (
                irrecoverable_grant.get("consumed_generation")
                if irrecoverable_grant is not None
                else None
            )
            if (
                isinstance(consumed_gen, int)
                and persisted_baseline.generation == consumed_gen - 1
                and prepared_round.record.completed_initial_reviews == 1
                and prepared_round.record.completed_verification_rounds == 0
            ):
                admission_baseline = None
            else:
                admission_baseline = persisted_baseline
            current_key = service.context_cache_key(
                _checkpoint_cache_request(
                    request,
                    base_sha=resolved_base_sha,
                    head_sha=resolved_head_sha,
                ),
                profile=effective_profile,
            )
            if (
                rescan_request is None or remaining_requested
            ) and irrecoverable_grant is None:
                scope = _facade().plan_verification_scope(
                    policy=policy,
                    baseline=persisted_baseline,
                    current_key=current_key,
                    changed_paths=analysis.changed_paths,
                    baseline_bytes=checkpoint_baseline_capacity(prepared_round.record),
                )
                if scope.status != "verify" or scope.incremental is None:
                    if not (
                        scope.coverage_mode == "fallback-full"
                        and scope.invalidation_reason in RECOVERABLE_FALLBACK_REASONS
                    ):
                        return emit_durable_baseline_recovery(
                            scope.invalidation_reason or "unverifiable-scope"
                        )
                    # Reuse is invalid, not fresh analysis authority. Keep the old
                    # baseline for publication classification but supply no prior
                    # findings, scope, or cache reuse to this bounded full review.
                    print(
                        "review-sensei: baseline refresh: full review required: "
                        + scope.invalidation_reason,
                        file=sys.stderr,
                    )
                verification_scope = scope
                incremental = scope.incremental
                if policy.quality == "high-signal":
                    # Excluded requirements have no retained candidate queue.
                    # Each new review must discover across the complete input,
                    # not clear its verdict through narrowed/no-provider reuse.
                    # The baseline still reconciles prior obligations below.
                    # Partial continuations reuse only their authenticated work
                    # coverage under this same full-input execution identity.
                    incremental = None
        if rescan_request is not None:
            # Reinspect the full snapshot; retain the baseline only for
            # publication classification, never for inference reuse.
            if not remaining_requested:
                verification_scope = None
                incremental = None
            admitted_transaction = (
                prepared_round.record.transaction
                if prepared_round is not None
                else None
            )
            if (
                not isinstance(held_reservation, str)
                or not held_reservation
                or admitted_transaction is None
                or held_reservation != admitted_transaction.reservation_id
            ):
                raise ReviewInputError(
                    "explicit rescan analysis reservation does not match "
                    "the admitted transaction"
                )
        provider_phase_started = False

        def completion_ledger(current):
            phases = getattr(current, "_analysis_phases", None)
            if phases is not None:
                return phases.completion(current)
            transition = getattr(hosted_hooks, "begin_completion_phase", None)
            return (
                transition(current)
                if callable(transition) and current is not None
                else current
            )

        try:
            prior_partial = None
            # An authorized rescan is fresh analysis, not partial-work continuation.
            if (
                (rescan_request is None or remaining_requested)
                and ledger is not None
                and identity is not None
                and resolved_head_sha is not None
                and prior_committed_transaction is not None
                and prior_committed_transaction.result_sha256 is not None
                and prior_committed_transaction.head_sha == resolved_head_sha
            ):
                candidate_partial = None
                if (
                    hosted_session_ledger
                    and hosted_hooks is not None
                    and hasattr(hosted_hooks, "load_retained_checkpoint_result")
                ):
                    candidate_partial = hosted_hooks.load_retained_checkpoint_result(  # type: ignore[attr-defined]
                        args,
                        ledger,
                        identity,
                        transaction=prior_committed_transaction,
                        head_sha=resolved_head_sha,
                    )
                else:
                    load_retained = getattr(
                        ledger, "load_retained_checkpoint_result", None
                    )
                    if callable(load_retained):
                        candidate_partial = load_retained(
                            identity,
                            transaction=prior_committed_transaction,
                            head_sha=resolved_head_sha,
                        )
                if (
                    candidate_partial is not None
                    and getattr(candidate_partial, "review_status", None) == "partial"
                ):
                    if provider_settings.native_cli_binding is not None:
                        raise ReviewInputError(
                            "unfinished native CLI review transactions cannot be "
                            "resumed because external operator account and "
                            "administrator policy state cannot be independently "
                            "verified"
                        )
                    candidate_tx = getattr(candidate_partial, "transaction", None)
                    if candidate_tx is not None and (
                        not candidate_tx.logical_identity_matches(
                            prior_committed_transaction
                        )
                        or (
                            candidate_tx.result_sha256 is not None
                            and candidate_tx.result_sha256
                            != prior_committed_transaction.result_sha256
                        )
                    ):
                        raise ReviewInputError(
                            "retained partial review transaction context does not match current review"
                        )
                    if (
                        candidate_partial.content_digest()
                        != prior_committed_transaction.result_sha256
                    ):
                        raise ReviewInputError(
                            "retained partial review digest does not match transaction"
                        )
                    if (
                        prior_committed_transaction.repository == identity.repository
                        and prior_committed_transaction.pull_request
                        == identity.pull_request
                        and prior_committed_transaction.base_sha
                        == (resolved_base_sha or "")
                        and prior_committed_transaction.head_sha == resolved_head_sha
                        and prior_committed_transaction.configuration_digest
                        == (transaction_configuration_digest or "")
                        and prior_committed_transaction.evidence_digest
                        == (transaction_evidence_digest or "")
                    ):
                        prior_partial = replace(
                            candidate_partial, transaction=prior_committed_transaction
                        )
            if remaining_requested and prior_partial is None:
                raise ReviewInputError(
                    "remaining review requires exact retained source/configuration/evidence; no full-analysis fallback"
                )
            run_provider = (
                hosted_hooks.run_provider  # type: ignore[attr-defined]
                if hosted_hooks is not None and hasattr(hosted_hooks, "run_provider")
                else _facade()._run_review_provider
            )
            provider_ledger = ledger
            phases = getattr(ledger, "_analysis_phases", None)
            transition = getattr(hosted_hooks, "begin_provider_phase", None)
            if phases is not None:
                provider_ledger = phases.begin_provider(ledger)
            elif callable(transition) and ledger is not None:
                provider_ledger = transition(ledger)
            provider_phase_started = True

            def bound_local_evidence():
                from ..decision_evidence_sources import local_decision_evidence_fetcher

                patterns = tuple(args.symbol_context_allowed_path or ()) or (
                    work_configuration.advanced.context.symbol_context.allowed_paths
                    or ("**",)
                )
                return local_decision_evidence_fetcher(
                    Path(context_root) if context_root else Path.cwd(),
                    resolved_head_sha,
                    diff,
                    base_sha=resolved_base_sha,
                    changed_paths=changed_paths,
                    allowed_paths=patterns,
                )

            publication_adjust = _reconcile_hosted_result(
                service,
                admission_baseline=admission_baseline,
                verification_scope=verification_scope,
                convergence_policy=policy,
                changed_lines=analysis.changed_lines,
                deleted_lines=analysis.deleted_lines,
                current_key=current_key,
                changed_paths=tuple(changed_paths),
                prior_partial=prior_partial,
            )

            def local_primary_admission(primary: ReviewResult) -> ReviewResult:
                if (
                    policy.quality != "high-signal"
                    or policy.enforcement != "publication"
                    or not callable(publication_adjust)
                ):
                    return primary
                adjusted = publication_adjust(
                    ReviewRun(outcome=RunOutcome(status="reviewed"), result=primary)
                )
                return (
                    adjusted.result
                    if isinstance(adjusted, ReviewRun) and adjusted.result is not None
                    else primary
                )

            local_exception_kwargs: dict[str, Any] = {}
            if (
                work_configuration.decision.verdict_mode is not None
                and not hosted_session_ledger
            ):
                local_exception_kwargs = {
                    "collect_shadow_snapshot": work_configuration.decision.verdict_mode
                    == "shadow",
                    "unresolved_carried_blockers": False
                    if incremental is None
                    and admission_baseline is None
                    and not transaction_requested
                    else None,
                }
                if work_configuration.decision.verdict_mode == "enforce":
                    local_fetcher = bound_local_evidence()
                    local_exception_kwargs.update(
                        decision_head_sha=local_fetcher.head_sha
                        if local_fetcher
                        else None,
                        evidence_fetcher=local_fetcher,
                        decision_admit_primary=local_primary_admission,
                    )
            run = run_provider(
                service,
                request,
                **local_exception_kwargs,
                incremental=incremental,
                current_key=current_key,
                trusted_base_sha=resolved_base_sha,
                trusted_head_sha=resolved_head_sha,
                profile=effective_profile,
                budget=resource_budget,
                work_recovery=work_recovery,
                prior_partial=prior_partial,
                expected_policy_digest=policy.digest()
                if transaction_requested
                else None,
                expected_configuration_digest=transaction_configuration_digest,
                expected_evidence_digest=transaction_evidence_digest,
                hosted_session_ledger=hosted_session_ledger,
                operation_entry=work_configuration.github.operation_entry,
                ledger=provider_ledger,
                repository=args.repository,
                repository_id=getattr(args, "repository_id", None),
                pull_request=args.pull_request,
                analysis_reservation_id=held_reservation,
                adjust=publication_adjust,
            )
            ledger = completion_ledger(ledger)
        except (KeyboardInterrupt, SystemExit) as analysis_error:
            if provider_phase_started:
                ledger = completion_ledger(ledger)
            cleanup_analysis_error(analysis_error, charge_failed_attempt=False)
            raise
        except Exception as analysis_error:
            if provider_phase_started:
                ledger = completion_ledger(ledger)
            cleanup_analysis_error(analysis_error, charge_failed_attempt=True)
            raise
        if (
            run.result is None
            and ledger is not None
            and identity is not None
            and held_reservation is not None
            and policy.mode in OPERATOR_REVIEW_MODES
        ):
            if run.error is not None:
                cleanup_analysis_error(run.error, charge_failed_attempt=True)
            else:
                try:
                    cleanup_analysis_reservation(charge_failed_attempt=True)
                except (OSError, ValueError, ReviewSenseiError) as cleanup_error:
                    if run.outcome.status != "budget_exhausted":
                        raise
                    # A bounded stop has no run.error. Retain the review()
                    # budget classification and the separate cleanup refusal,
                    # then emit the original non-success outcome below.
                    _notify_cli_failure(
                        ReviewInputError("resource budget exhausted"), cleanup_error
                    )
                    _print_cli_error(
                        "review-sensei: analysis reservation cleanup failed: kind="
                        + _exception_kind(cleanup_error)
                    )
        outcome = replace(
            run.outcome,
            base_sha=resolved_base_sha,
            head_sha=resolved_head_sha,
            stage_summary={
                **run.outcome.stage_summary,
                **(
                    {"baseline_refresh": verification_scope.invalidation_reason}
                    if verification_scope is not None
                    and verification_scope.coverage_mode == "fallback-full"
                    and verification_scope.invalidation_reason is not None
                    else {}
                ),
            },
        )
        if run.result is None:
            if run.error is not None:
                _notify_cli_failure(run.error)
            _facade().emit_host_outcome(outcome, output_path=args.outcome)
            if run.error is not None:
                _print_cli_error("review-sensei:", run.error)
            return _review_exit_status(args, outcome)
        result = run.result
        if (
            prepared_transaction is not None
            and ledger is not None
            and identity is not None
        ):
            if prepared_round is None:
                raise ReviewInputError("review transaction admission is incomplete")
            if held_reservation is None:
                raise ReviewInputError("review transaction reservation is missing")
            if args.checkpoint_evidence_output is not None:
                # Keep every validated finding even if the ledger or
                # result output fails below. This is intentionally not
                # a RecoveryArtifact or an identity-bound publish file.
                args.checkpoint_evidence_output.write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "publishable": False,
                            "result": result.to_dict(),
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
            if not review_analysis_checkpoint_eligible(result):
                # Preserve uncheckpointable output for review-only callers,
                # but never emit identity-bound publication artifacts for it.
                cleanup_analysis_reservation(charge_failed_attempt=True)
                prepared_round = None
                prepared_transaction = None
                if (
                    args.configuration_context_output is not None
                    or args.admission_context_output is not None
                ):
                    # A caller that asks for the identity-bound publication
                    # artifacts publishes from them, so it cannot be told the
                    # round succeeded while they are missing. Fail closed
                    # instead, which is what a partial path must do.
                    raise ReviewInputError(
                        "identity-bound analysis produced a "
                        f"{result.review_status} review that cannot be "
                        "checkpointed or published"
                    )
            elif result.evidence_policy != "legacy":
                # The analysis CLI currently produces only the compatible
                # single-pass evidence contract. Confirmed evidence requires
                # a reviewed snapshot and candidate verification at the
                # publication boundary; do not checkpoint a misleading legacy
                # digest for a future result shape.
                cleanup_analysis_reservation(charge_failed_attempt=True)
                prepared_round = None
                prepared_transaction = None
                raise ReviewInputError(
                    "identity-bound analysis currently supports only legacy evidence"
                )
            else:
                cache_key = service.context_cache_key(
                    _checkpoint_cache_request(
                        request,
                        base_sha=resolved_base_sha,
                        head_sha=resolved_head_sha,
                    ),
                    profile=effective_profile,
                )
                if (
                    args.configuration_context_output is not None
                    or args.admission_context_output is not None
                ):
                    try:
                        if args.configuration_context_output is not None:
                            if transaction_configuration_context is None:
                                raise ReviewInputError(
                                    "configuration context is unavailable"
                                )
                            if (
                                ReviewTransaction.compute_configuration_digest(
                                    transaction_configuration_context
                                )
                                != prepared_transaction.configuration_digest
                            ):
                                raise ReviewInputError(
                                    "configuration context does not match the "
                                    "identity-bound transaction"
                                )
                            args.configuration_context_output.write_text(
                                json.dumps(transaction_configuration_context, indent=2)
                                + "\n",
                                encoding="utf-8",
                            )
                        if args.admission_context_output is not None:
                            # A verification round publishes the exact key it
                            # admitted with, so the artifact can never carry a
                            # key the classification did not see.
                            artifact_key = (
                                current_key if current_key is not None else cache_key
                            )
                            if artifact_key is None:
                                raise ReviewInputError(
                                    "admission context is unavailable"
                                )
                            args.admission_context_output.write_text(
                                json.dumps(
                                    admission_context_document(
                                        admission_baseline, artifact_key
                                    ),
                                    indent=2,
                                )
                                + "\n",
                                encoding="utf-8",
                            )
                        # Persist every trusted artifact before checkpointing
                        # the ledger. A failed write must not leave a durable
                        # transaction that publication cannot reconstruct.
                    except BaseException as cleanup_error:
                        try:
                            cleanup_analysis_reservation(charge_failed_attempt=True)
                        except BaseException as reservation_cleanup_error:
                            cleanup_error.add_note(
                                "analysis reservation cleanup failed: "
                                f"{type(reservation_cleanup_error).__name__}: "
                                f"{str(reservation_cleanup_error).replace(chr(10), ' ')[:160]}"
                            )
                        raise
                try:
                    from ..baseline import baseline_from_review
                    from ..session import next_session_generation

                    if prepared_round.record is None:
                        raise ReviewInputError(
                            "prepared review transaction has no session record"
                        )
                    verification_related_paths = (
                        verification_scope.related_paths
                        if verification_scope is not None
                        else related_paths_for_change(analysis.changed_paths)
                    )
                    checkpoint_baseline = (
                        baseline_from_review(
                            result,
                            cache_key=cache_key,
                            policy=policy,
                            related_paths=verification_related_paths,
                            generation=next_session_generation(prepared_round.record),
                            prior_baseline=(
                                admission_baseline
                                if verification_scope is not None
                                and (
                                    verification_scope.coverage_mode == "incremental"
                                    or verification_scope.invalidation_reason
                                    == "related-context-overflow"
                                )
                                else None
                            ),
                        )
                        if cache_key is not None
                        else None
                    )
                    if checkpoint_baseline is not None and checkpoint_baseline.complete:
                        try:
                            _facade().baseline_history_document(
                                checkpoint_baseline,
                                max_bytes=checkpoint_baseline_capacity(
                                    prepared_round.record
                                ),
                                require_complete=True,
                            )
                        except BaselinePersistenceError as overflow:
                            diagnostics = overflow.persistence_diagnostics
                            print(
                                "review-sensei: checkpoint-overflow: "
                                + json.dumps(diagnostics, sort_keys=True),
                                file=sys.stderr,
                            )
                            if args.checkpoint_diagnostics_output is not None:
                                args.checkpoint_diagnostics_output.write_text(
                                    json.dumps(diagnostics, indent=2) + "\n",
                                    encoding="utf-8",
                                )
                            # Publish the full finding inventory, but do not
                            # claim a complete durable round or replace its
                            # prior baseline with a narrowed projection. The
                            # normal partial checkpoint charges one attempt
                            # and retains exact-result/idempotency fencing.
                            result = replace(
                                result,
                                review_status="partial",
                                persistence_status="capacity-exceeded",
                            )
                            outcome = replace(
                                outcome,
                                status="partial",
                                diagnostic="baseline_capacity_exceeded",
                            )
                            checkpoint_baseline = None
                    pre_checkpoint_validation_failed = False
                    validate_before = getattr(
                        hosted_hooks, "validate_before_checkpoint", None
                    )
                    if callable(validate_before):
                        caller = getattr(ledger, "caller", None)
                        obs_before = (
                            len(caller.observations)
                            if caller is not None and hasattr(caller, "observations")
                            else None
                        )
                        if caller is not None and hasattr(
                            caller, "_pre_checkpoint_validation_failed"
                        ):
                            caller._pre_checkpoint_validation_failed = False
                        try:
                            validate_before(
                                ledger=ledger,
                                identity=identity,
                                result=result,
                                baseline=admission_baseline,
                                current_key=(
                                    current_key
                                    if current_key is not None
                                    else cache_key
                                ),
                                policy=policy,
                                diff=diff,
                                changed_paths=changed_paths,
                            )
                        except BaseException:
                            if (
                                caller is not None
                                and obs_before is not None
                                and len(caller.observations) == obs_before
                                and not getattr(
                                    caller, "_external_business_write_attempted", False
                                )
                                and not getattr(
                                    caller, "_provider_effect_unresolved", False
                                )
                            ):
                                caller._pre_checkpoint_validation_failed = True
                                pre_checkpoint_validation_failed = True
                            elif caller is None:
                                pre_checkpoint_validation_failed = True
                            raise
                    result = checkpoint_review_analysis(
                        ledger,
                        identity,
                        prepared_round,
                        result,
                        baseline=(
                            checkpoint_baseline
                            if checkpoint_baseline is not None
                            and checkpoint_baseline.complete
                            else None
                        ),
                        retain_result=(
                            (
                                lambda pending_result: (
                                    hosted_hooks.retain_checkpoint_result(  # type: ignore[attr-defined]
                                        args,
                                        ledger,
                                        identity,
                                        pending_result,
                                        base_sha=effective_base_sha,
                                        head_sha=head_sha,
                                        configuration_context=transaction_configuration_context,
                                        evidence_context={
                                            "evidence_policy": "legacy",
                                            "snapshot_sha256": None,
                                        },
                                        policy=policy,
                                    )
                                )
                            )
                            if hosted_session_ledger
                            and hosted_hooks is not None
                            and hasattr(hosted_hooks, "retain_checkpoint_result")
                            else None
                        ),
                    )
                    completed = getattr(hosted_hooks, "complete_analysis", None)
                    if callable(completed):
                        completed(
                            ledger=ledger,
                            identity=identity,
                            result=result,
                            baseline=admission_baseline,
                            current_key=current_key
                            if current_key is not None
                            else cache_key,
                            configuration_context=transaction_configuration_context,
                            evidence_context={
                                "evidence_policy": "legacy",
                                "snapshot_sha256": None,
                            },
                            policy=policy,
                            diff=diff,
                            changed_paths=changed_paths,
                        )
                except BaseException as checkpoint_error:
                    if held_reservation is not None:
                        settled_record: SessionRecord | None = None
                        try:
                            settled_record = cleanup_analysis_reservation(
                                charge_failed_attempt=True
                            )
                        except BaseException as cleanup_error:
                            _note_cleanup_failure(checkpoint_error, cleanup_error)
                        else:
                            if (
                                pre_checkpoint_validation_failed
                                and settled_record is not None
                            ):
                                record_settlement = getattr(
                                    hosted_hooks,
                                    "record_pre_external_write_settlement",
                                    None,
                                )
                                if callable(record_settlement):
                                    try:
                                        record_settlement(
                                            ledger=ledger,
                                            identity=identity,
                                            settled_record=settled_record,
                                            base_sha=effective_base_sha,
                                            head_sha=head_sha,
                                        )
                                    except BaseException as witness_error:
                                        _note_cleanup_failure(
                                            checkpoint_error, witness_error
                                        )
                    raise
        elif args.configuration_context_output is not None:
            raise ReviewInputError(
                "configuration context requires an admitted review transaction"
            )
        elif args.admission_context_output is not None:
            raise ReviewInputError(
                "admission context requires an admitted review transaction"
            )
        if result.provider_completion == "unqualified":
            result = replace(result, transaction=None)
        _facade().emit_host_outcome(outcome, output_path=args.outcome)
        _project_cli_local_workspace(
            workspace_root=workspace_root,
            workspace_id=workspace_id,
            authority_mode=workspace_authority_mode,
            adopted_from=workspace_adopted_from,
            ledger_root=(
                Path(args.session_ledger)
                if args.session_ledger is not None and not hosted_session_ledger
                else None
            ),
            repository=args.repository,
            pull_request=args.pull_request,
            base_sha=outcome.base_sha,
            head_sha=outcome.head_sha,
            provider_calls=outcome.provider_calls,
        )
        _write_review_result(args, result)
        if args.recovery_artifact:
            if not args.repository or args.pull_request is None:
                raise ReviewInputError(
                    "recovery artifacts require --repository and --pull-request"
                )
            if not outcome.base_sha or not outcome.head_sha:
                raise ReviewInputError(
                    "recovery artifacts require --base-sha and --head-sha"
                )
            artifact_created_at = _facade().datetime.now(timezone.utc)
            artifact = RecoveryArtifact.create(
                repository=args.repository,
                pull_request_number=args.pull_request,
                base_sha=outcome.base_sha,
                head_sha=outcome.head_sha,
                result=result.to_dict(),
                expires_at=recovery_expires_at(
                    ttl_seconds=args.recovery_ttl_seconds, now=artifact_created_at
                ),
                now=artifact_created_at,
            )
            args.recovery_artifact.write_text(
                json.dumps(artifact.to_dict(), indent=2) + "\n",
                encoding="utf-8",
            )
        final_exit = _review_exit_status(
            args,
            outcome,
            required_fixes=any(comment.blocks_approval for comment in result.comments),
            required_decisions=any(comment.needs_human for comment in result.comments),
        )
        if (
            work_configuration.decision.verdict_mode == "shadow"
            and not hosted_session_ledger
            and isinstance(
                shadow_primary := getattr(run, "shadow_primary", None), ReviewResult
            )
            and service.decision_provider is not None
        ):
            # stdout, durable output, admission status and exit code are
            # already final. No replay result flows back to these values.
            try:
                from ..decision_shadow import (
                    replay_finalized_shadow,
                    shadow_observation,
                )

                local_fetcher = bound_local_evidence()
                if local_fetcher is None:
                    observation = {
                        "status": "unverified_snapshot",
                        "proposed_verdict": "unavailable",
                    }
                else:
                    # Apply the same trusted classification only now on the
                    # immutable shadow copy, never to the real review.
                    classified = local_primary_admission(shadow_primary)
                    eligible = same_admitted_primary(shadow_primary, classified)
                    replay = replay_finalized_shadow(
                        request=replace(
                            request,
                            base_sha=resolved_base_sha,
                            head_sha=local_fetcher.head_sha,
                        ),
                        primary_result=classified if eligible else shadow_primary,
                        finding_classification="validated-inputs-v1"
                        if eligible
                        else None,
                        settings=work_configuration.decision,
                        decision_provider=service.decision_provider,
                        review_provider=provider,
                        primary_complete=run.analysis_complete is True,
                        unresolved_carried_blockers=local_exception_kwargs.get(
                            "unresolved_carried_blockers"
                        ),
                        evidence_fetcher=local_fetcher,
                    )
                    observation = shadow_observation(
                        replay,
                        unresolved_carried_blockers=local_exception_kwargs.get(
                            "unresolved_carried_blockers"
                        ),
                    )
            except Exception:
                observation = {
                    "status": "shadow_replay_unavailable",
                    "proposed_verdict": "unavailable",
                }
            try:
                print(
                    "review-sensei: shadow-evaluation "
                    + json.dumps(observation, sort_keys=True),
                    file=sys.stderr,
                )
            except OSError:
                pass
        return final_exit
    except BaseException as exc:
        if analysis_cleanup is not None:
            analysis_cleanup(exc, not isinstance(exc, (KeyboardInterrupt, SystemExit)))
        _notify_cli_failure(exc)
        if not isinstance(exc, (OSError, ValueError, ReviewSenseiError)):
            raise
        try:
            broker_reported = _report_broker_failure(exc, args)
        except BaseException:
            broker_reported = False
        if not broker_reported:
            _print_cli_error("review-sensei:", exc)
        if getattr(args, "exit_semantics", "review") == "operational":
            return 1
        if not broker_reported:
            _print_cli_error("review-sensei: reason=invalid-input")
        return REVIEW_EXIT_INCOMPLETE
