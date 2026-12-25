"""Command-line interface package for ReviewSensei."""

from __future__ import annotations

import argparse as argparse
import hashlib as hashlib
import importlib.metadata  # noqa: F401
import json as json
import math as math
import os as os
import re as re
import subprocess as subprocess
import sys as sys
from collections.abc import (
    Callable as Callable,
)
from collections.abc import (
    Iterable as Iterable,
)
from collections.abc import (
    Mapping as Mapping,
)
from dataclasses import (
    replace as replace,
)
from datetime import (
    datetime as datetime,
)
from datetime import (
    timezone as timezone,
)
from pathlib import (
    Path as Path,
)
from typing import (
    Any as Any,
)
from typing import (
    NoReturn as NoReturn,
)

from ..baseline import (
    RECOVERABLE_FALLBACK_REASONS as RECOVERABLE_FALLBACK_REASONS,
)
from ..baseline import (
    BaselinePersistenceError as BaselinePersistenceError,
)
from ..baseline import (
    ReviewBaseline as ReviewBaseline,
)
from ..baseline import (
    admission_context_document as admission_context_document,
)
from ..baseline import (
    baseline_history_document as baseline_history_document,
)
from ..baseline import (
    plan_verification_scope as plan_verification_scope,
)
from ..baseline import (
    reconcile_overflow_review as reconcile_overflow_review,
)
from ..configuration import (
    BACKEND_DEFAULTS as BACKEND_DEFAULTS,
)
from ..configuration import (
    IGNORED_PROVIDER_ENVIRONMENT_SETTINGS as IGNORED_PROVIDER_ENVIRONMENT_SETTINGS,
)
from ..configuration import (
    ProductConfiguration as ProductConfiguration,
)
from ..configuration import (
    documented_backend_names as documented_backend_names,
)
from ..configuration import (
    internal_backend_names as internal_backend_names,
)
from ..configuration import (
    load_configuration as load_configuration,
)
from ..configuration import (
    resolve_inference as resolve_inference,
)
from ..context import (
    ContextSnapshot as ContextSnapshot,
)
from ..context import (
    RepositoryContextStore as RepositoryContextStore,
)
from ..context import (
    ReviewContextSelection as ReviewContextSelection,
)
from ..context import (
    SymbolAwareContextPolicy as SymbolAwareContextPolicy,
)
from ..context import (
    build_review_context_selection as build_review_context_selection,
)
from ..diff import (
    analyze_diff as analyze_diff,
)
from ..document_context import (
    VERSION_ONLY_ACTION_POLICY as VERSION_ONLY_ACTION_POLICY,
)
from ..document_context import (
    DocumentSelectionReport as DocumentSelectionReport,
)
from ..document_context import (
    SupplementalDocumentPolicy as SupplementalDocumentPolicy,
)
from ..errors import (
    ContextLoadError as ContextLoadError,
)
from ..errors import (
    ReviewInputError as ReviewInputError,
)
from ..errors import (
    ReviewSenseiError as ReviewSenseiError,
)
from ..failure_observation import exception_kind as _exception_kind  # noqa: F401,
from ..failure_observation import notify_cli_failure as _notify_cli_failure  # noqa: F401,
from ..learnings import (
    DEFAULT_LEARNING_DIRECTORY as DEFAULT_LEARNING_DIRECTORY,
)
from ..learnings import (
    LearningStore as LearningStore,
)
from ..learnings import (
    build_learning_diagnostic_report as build_learning_diagnostic_report,
)
from ..learnings import (
    load_learning_feedback as load_learning_feedback,
)
from ..learnings import (
    load_repository_learnings as load_repository_learnings,
)
from ..learnings import (
    summarize_learning_feedback as summarize_learning_feedback,
)
from ..models import (
    LearningEntry as LearningEntry,
)
from ..models import (
    ReviewRequest as ReviewRequest,
)
from ..models import (
    ReviewResult as ReviewResult,
)
from ..models import (
    ReviewTransaction as ReviewTransaction,
)
from ..models import (
    build_transaction_configuration_context as build_transaction_configuration_context,
)
from ..models import (
    transaction_stage_identity as transaction_stage_identity,
)
from ..outcomes import (
    DEFAULT_RECOVERY_TTL_SECONDS as DEFAULT_RECOVERY_TTL_SECONDS,
)
from ..outcomes import (
    REVIEW_EXIT_INCOMPLETE as REVIEW_EXIT_INCOMPLETE,
)
from ..outcomes import (
    REVIEW_EXIT_REQUIRED_FIXES as REVIEW_EXIT_REQUIRED_FIXES,
)
from ..outcomes import (
    RecoveryArtifact as RecoveryArtifact,
)
from ..outcomes import (
    ResourceBudget as ResourceBudget,
)
from ..outcomes import (
    RunOutcome as RunOutcome,
)
from ..outcomes import (
    emit_host_outcome as emit_host_outcome,
)
from ..outcomes import (
    recovery_expires_at as recovery_expires_at,
)
from ..outcomes import (
    review_exit_code as review_exit_code,
)
from ..outcomes import (
    review_exit_reason as review_exit_reason,
)
from ..outcomes import (
    run_outcome_exit_code as run_outcome_exit_code,
)
from ..planning import (
    DEFAULT_TOTAL_WORK_BUDGET as DEFAULT_TOTAL_WORK_BUDGET,
)
from ..planning import (
    related_paths_for_change as related_paths_for_change,
)
from ..presentation import (
    RENDER_FORMATS as RENDER_FORMATS,
)
from ..presentation import (
    render_review as render_review,
)
from ..provider_config import (
    openrouter_policy_from_env as openrouter_policy_from_env,
)
from ..provider_config import (
    openrouter_timeout_default as openrouter_timeout_default,
)
from ..provider_config import (
    openrouter_upstream_default as openrouter_upstream_default,
)
from ..provider_config import (
    validate_profile_provider_match as validate_profile_provider_match,
)
from ..providers import (
    ProviderSettings as ProviderSettings,
)
from ..providers import (
    default_registry as default_registry,
)
from ..providers.decision import (
    default_decision_registry as default_decision_registry,
)
from ..providers.openai_compatible import (
    is_allowlisted_openai_compatible_endpoint as is_allowlisted_openai_compatible_endpoint,
)
from ..providers.openrouter import (
    OpenRouterRoutingPolicy as OpenRouterRoutingPolicy,
)
from ..providers.openrouter import (
    is_allowlisted_openrouter_endpoint as is_allowlisted_openrouter_endpoint,
)
from ..providers.profiles import (
    get_provider_profile as get_provider_profile,
)
from ..providers.routing import (
    bind_stage_providers as bind_stage_providers,
)
from ..service import (
    DEFAULT_STAGES as DEFAULT_STAGES,
)
from ..service import (
    ReviewRun as ReviewRun,
)
from ..service import (
    ReviewService as ReviewService,
)
from ..service import (
    same_admitted_primary as same_admitted_primary,
)
from ..session import (
    SessionRecord as SessionRecord,
)
from ..session import (
    has_unconsumed_successor_grant as has_unconsumed_successor_grant,
)
from ..session import (
    read_session_baseline as read_session_baseline,
)
from ..validation import (
    DEFAULT_REVIEW_LIMITS as DEFAULT_REVIEW_LIMITS,
)
from ..validation import (
    read_bounded_utf8 as read_bounded_utf8,
)
from ..work_recovery import (
    WorkRecoveryStore as WorkRecoveryStore,
)
from ..workflow import (
    prepare_diff as prepare_diff,
)
from .inference_config import (
    _CANONICAL_BACKEND_ADAPTERS as _CANONICAL_BACKEND_ADAPTERS,
)
from .inference_config import (
    _REVIEW_ENVIRON_KEYS as _REVIEW_ENVIRON_KEYS,
)
from .inference_config import (
    DEFAULT_CLOUD_BASE_URL as DEFAULT_CLOUD_BASE_URL,
)
from .inference_config import (
    DEFAULT_CLOUD_MODEL as DEFAULT_CLOUD_MODEL,
)
from .inference_config import (
    DEFAULT_LOCAL_BASE_URL as DEFAULT_LOCAL_BASE_URL,
)
from .inference_config import (
    DEFAULT_LOCAL_MODEL as DEFAULT_LOCAL_MODEL,
)
from .inference_config import (
    DEFAULT_LOCAL_SESSION_SLOT as DEFAULT_LOCAL_SESSION_SLOT,
)
from .inference_config import (
    DEFAULT_OPENAI_BASE_URL as DEFAULT_OPENAI_BASE_URL,
)
from .inference_config import (
    DEFAULT_OPENAI_MODEL as DEFAULT_OPENAI_MODEL,
)
from .inference_config import (
    DEFAULT_OPENROUTER_BASE_URL as DEFAULT_OPENROUTER_BASE_URL,
)
from .inference_config import (
    DEFAULT_OPENROUTER_MODEL as DEFAULT_OPENROUTER_MODEL,
)
from .inference_config import (
    DEFAULT_OPENROUTER_UPSTREAM as DEFAULT_OPENROUTER_UPSTREAM,
)
from .inference_config import (
    DEFAULT_PROVIDER_MODE as DEFAULT_PROVIDER_MODE,
)
from .inference_config import (
    _adapter_for_provider as _adapter_for_provider,
)
from .inference_config import (
    _add_allow_custom_endpoint_argument as _add_allow_custom_endpoint_argument,
)
from .inference_config import (
    _apply_provider_defaults as _apply_provider_defaults,
)
from .inference_config import (
    _assign_if_present as _assign_if_present,
)
from .inference_config import (
    _canonical_backend_adapters as _canonical_backend_adapters,
)
from .inference_config import (
    _cli_option_set as _cli_option_set,
)
from .inference_config import (
    _default_ollama_base_url as _default_ollama_base_url,
)
from .inference_config import (
    _default_ollama_model as _default_ollama_model,
)
from .inference_config import (
    _env_flag as _env_flag,
)
from .inference_config import (
    _explicit_cli_options as _explicit_cli_options,
)
from .inference_config import (
    _explicit_cli_value as _explicit_cli_value,
)
from .inference_config import (
    _is_registered_option_token as _is_registered_option_token,
)
from .inference_config import (
    _openai_timeout_default as _openai_timeout_default,
)
from .inference_config import (
    _openrouter_policy_from_args as _openrouter_policy_from_args,
)
from .inference_config import (
    _openrouter_timeout_default as _openrouter_timeout_default,
)
from .inference_config import (
    _openrouter_upstream_default as _openrouter_upstream_default,
)
from .inference_config import (
    _positive_float as _positive_float,
)
from .inference_config import (
    _provider_mode as _provider_mode,
)
from .inference_config import (
    _provider_settings_from_args as _provider_settings_from_args,
)
from .inference_config import (
    _require_allowlisted_openai_endpoint as _require_allowlisted_openai_endpoint,
)
from .inference_config import (
    _require_allowlisted_openrouter_configuration as _require_allowlisted_openrouter_configuration,
)
from .inference_config import (
    _resolve_api_key as _resolve_api_key,
)
from .inference_config import (
    _review_environ as _review_environ,
)
from .inference_config import (
    _review_exit_status as _review_exit_status,
)
from .inference_config import (
    _validate_live_profile_gates as _validate_live_profile_gates,
)
from .inference_config import (
    _validate_profile_cli_args as _validate_profile_cli_args,
)
from .inference_config import (
    _validate_unqualified_profile_gate as _validate_unqualified_profile_gate,
)
from .inference_config import (
    _warn_ignored_provider_environment as _warn_ignored_provider_environment,
)
from .inference_config import (
    resolve_review_inference as resolve_review_inference,
)
from .parsers import (
    _add_work_recovery_arguments as _add_work_recovery_arguments,
)
from .parsers import (
    _assess_delivery_parser as _assess_delivery_parser,
)
from .parsers import (
    _config_parser as _config_parser,
)
from .parsers import (
    _doctor_parser as _doctor_parser,
)
from .parsers import (
    _evaluate_convergence_parser as _evaluate_convergence_parser,
)
from .parsers import (
    _evaluate_parser as _evaluate_parser,
)
from .parsers import (
    _learnings_parser as _learnings_parser,
)
from .parsers import (
    _parser as _parser,
)
from .parsers import (
    _plan_parser as _plan_parser,
)
from .parsers import (
    _prepare_diff_parser as _prepare_diff_parser,
)
from .parsers import (
    _promotion_parser as _promotion_parser,
)
from .replay_and_session import (
    _LOCAL_REVISION as _LOCAL_REVISION,
)
from .replay_and_session import (
    _MAX_REPLAY_FILE_BYTES as _MAX_REPLAY_FILE_BYTES,
)
from .replay_and_session import (
    _MAX_REPLAY_TREE_BYTES as _MAX_REPLAY_TREE_BYTES,
)
from .replay_and_session import (
    _MAX_REPLAY_TREE_FILES as _MAX_REPLAY_TREE_FILES,
)
from .replay_and_session import (
    _REPLAY_READ_CHUNK_BYTES as _REPLAY_READ_CHUNK_BYTES,
)
from .replay_and_session import (
    _SKIP_REPLAY_DIRS as _SKIP_REPLAY_DIRS,
)
from .replay_and_session import (
    _checkpoint_cache_request as _checkpoint_cache_request,
)
from .replay_and_session import (
    _local_change_revision as _local_change_revision,
)
from .replay_and_session import (
    _local_session_replay_context as _local_session_replay_context,
)
from .replay_and_session import (
    _local_session_repository as _local_session_repository,
)
from .replay_and_session import (
    _operational_exit_semantics as _operational_exit_semantics,
)
from .replay_and_session import (
    _package_version as _package_version,
)
from .replay_and_session import (
    _prepare_local_session as _prepare_local_session,
)
from .replay_and_session import (
    _ProviderArgumentParser as _ProviderArgumentParser,
)
from .replay_and_session import (
    _QuietArgumentParser as _QuietArgumentParser,
)
from .replay_and_session import (
    _record_replay_disabled_reason as _record_replay_disabled_reason,
)
from .replay_and_session import (
    _replay_file_digest as _replay_file_digest,
)
from .replay_and_session import (
    _replay_tree_digest as _replay_tree_digest,
)
from .replay_and_session import (
    _SemanticsScanError as _SemanticsScanError,
)
from .replay_and_session import (
    _transaction_provider_identity as _transaction_provider_identity,
)
from .review_command import (
    _main as _main,
)
from .review_command import (
    main as main,
)
from .subcommands import (
    _MOVED_TO_GITHUB_CLI as _MOVED_TO_GITHUB_CLI,
)
from .subcommands import (
    _OFFLINE_COMMANDS as _OFFLINE_COMMANDS,
)
from .subcommands import (
    _asserted_observed_identity as _asserted_observed_identity,
)
from .subcommands import (
    _configure_standard_streams as _configure_standard_streams,
)
from .subcommands import (
    _configured_resource_budget as _configured_resource_budget,
)
from .subcommands import (
    _delegate_moved_command as _delegate_moved_command,
)
from .subcommands import (
    _load_context_document as _load_context_document,
)
from .subcommands import (
    _load_reproducibility as _load_reproducibility,
)
from .subcommands import (
    _note_cleanup_failure as _note_cleanup_failure,
)
from .subcommands import (
    _parse_reproducibility_json as _parse_reproducibility_json,
)
from .subcommands import (
    _print_cli_error as _print_cli_error,
)
from .subcommands import (
    _print_offline_error as _print_offline_error,
)
from .subcommands import (
    _reconcile_hosted_result as _reconcile_hosted_result,
)
from .subcommands import (
    _report_broker_failure as _report_broker_failure,
)
from .subcommands import (
    _run_assess_delivery_command as _run_assess_delivery_command,
)
from .subcommands import (
    _run_config_command as _run_config_command,
)
from .subcommands import (
    _run_doctor_command as _run_doctor_command,
)
from .subcommands import (
    _run_evaluate as _run_evaluate,
)
from .subcommands import (
    _run_evaluate_convergence_command as _run_evaluate_convergence_command,
)
from .subcommands import (
    _run_learnings_command as _run_learnings_command,
)
from .subcommands import (
    _run_plan_command as _run_plan_command,
)
from .subcommands import (
    _run_promotion as _run_promotion,
)
from .subcommands import (
    _run_review_provider as _run_review_provider,
)
from .subcommands import (
    _sigterm_as_keyboard_interrupt as _sigterm_as_keyboard_interrupt,
)
from .subcommands import (
    _work_recovery_from_cli as _work_recovery_from_cli,
)
