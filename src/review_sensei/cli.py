from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import math
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NoReturn

from .baseline import (
    RECOVERABLE_FALLBACK_REASONS,
    BaselinePersistenceError,
    ReviewBaseline,
    admission_context_document,
    baseline_history_document,
    plan_verification_scope,
    reconcile_overflow_review,
)
from .configuration import (
    BACKEND_DEFAULTS,
    IGNORED_PROVIDER_ENVIRONMENT_SETTINGS,
    ProductConfiguration,
    documented_backend_names,
    internal_backend_names,
    load_configuration,
    resolve_inference,
)
from .context import (
    ContextSnapshot,
    RepositoryContextStore,
    ReviewContextSelection,
    SymbolAwareContextPolicy,
    build_review_context_selection,
)
from .diff import analyze_diff
from .document_context import (
    VERSION_ONLY_ACTION_POLICY,
    DocumentSelectionReport,
    SupplementalDocumentPolicy,
)
from .errors import ContextLoadError, ReviewInputError, ReviewSenseiError
from .failure_observation import (
    exception_kind as _exception_kind,
)
from .failure_observation import (
    notify_cli_failure as _notify_cli_failure,
)
from .learnings import (
    DEFAULT_LEARNING_DIRECTORY,
    LearningStore,
    build_learning_diagnostic_report,
    load_learning_feedback,
    load_repository_learnings,
    summarize_learning_feedback,
)
from .models import (
    LearningEntry,
    ReviewRequest,
    ReviewResult,
    ReviewTransaction,
    build_transaction_configuration_context,
    transaction_stage_identity,
)
from .outcomes import (
    DEFAULT_RECOVERY_TTL_SECONDS,
    REVIEW_EXIT_INCOMPLETE,
    REVIEW_EXIT_REQUIRED_FIXES,
    RecoveryArtifact,
    ResourceBudget,
    RunOutcome,
    emit_host_outcome,
    recovery_expires_at,
    review_exit_code,
    review_exit_reason,
    run_outcome_exit_code,
)
from .planning import DEFAULT_TOTAL_WORK_BUDGET, related_paths_for_change
from .presentation import RENDER_FORMATS, render_review
from .provider_config import (
    openrouter_policy_from_env,
    openrouter_timeout_default,
    openrouter_upstream_default,
    validate_profile_provider_match,
)
from .providers import ProviderSettings, default_registry
from .providers.decision import default_decision_registry
from .providers.openai_compatible import is_allowlisted_openai_compatible_endpoint
from .providers.openrouter import (
    OpenRouterRoutingPolicy,
    is_allowlisted_openrouter_endpoint,
)
from .providers.profiles import get_provider_profile
from .providers.routing import bind_stage_providers
from .service import DEFAULT_STAGES, ReviewRun, ReviewService, same_admitted_primary
from .session import (
    SessionRecord,
    has_unconsumed_successor_grant,
    read_session_baseline,
)
from .validation import DEFAULT_REVIEW_LIMITS, read_bounded_utf8
from .work_recovery import WorkRecoveryStore
from .workflow import prepare_diff

# The parser intentionally narrows the namespace type after argparse parsing;
# the generic overload on argparse.ArgumentParser is broader than this seam.
# mypy: disable-error-code=override

DEFAULT_PROVIDER_MODE = "local"
DEFAULT_LOCAL_MODEL = "qwen3.5:4b"
DEFAULT_CLOUD_MODEL = "deepseek-v4.1-flash:cloud"
DEFAULT_LOCAL_BASE_URL = "http://127.0.0.1:11434/api"
DEFAULT_CLOUD_BASE_URL = "https://ollama.com/api"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_OPENROUTER_MODEL = "deepseek/deepseek-v4.1-flash"
DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OPENROUTER_UPSTREAM = "morph"


def _provider_mode() -> str:
    return (
        os.getenv("REVIEWSENSEI_PROVIDER_MODE", DEFAULT_PROVIDER_MODE).strip().lower()
    )


def _env_flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _default_ollama_base_url() -> str:
    configured = os.getenv("OLLAMA_BASE_URL")
    if configured:
        return configured
    return (
        DEFAULT_CLOUD_BASE_URL
        if _provider_mode() == "cloud"
        else DEFAULT_LOCAL_BASE_URL
    )


def _default_ollama_model() -> str:
    configured = os.getenv("OLLAMA_MODEL")
    if configured:
        return configured
    if _provider_mode() == "cloud":
        return os.getenv("REVIEWSENSEI_CLOUD_MODEL", DEFAULT_CLOUD_MODEL)
    return os.getenv("REVIEWSENSEI_LOCAL_MODEL", DEFAULT_LOCAL_MODEL)


def _is_registered_option_token(
    token: str, option_actions: dict[str, argparse.Action]
) -> bool:
    if token in option_actions:
        return True
    return any(
        token.startswith(f"{option}=")
        for option in option_actions
        if option.startswith("--")
    )


def _explicit_cli_options(
    parser: argparse.ArgumentParser,
    arguments: list[str],
    *,
    subcommand: str | None = None,
) -> set[str]:
    """Return long options from *arguments* that include an explicit value."""

    option_actions = dict(parser._option_string_actions)
    if arguments:
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                selected = action.choices.get(subcommand or arguments[0])
                if selected is not None:
                    option_actions.update(selected._option_string_actions)
    long_options = sorted(
        (option for option in option_actions if option.startswith("--")),
        key=len,
        reverse=True,
    )
    explicit: set[str] = set()
    index = 0
    prior_option_unsatisfied = False
    while index < len(arguments):
        token = arguments[index]
        matched_option: str | None = None
        matched_action: argparse.Action | None = None
        for option in long_options:
            if token == option:
                matched_option = option
                matched_action = option_actions[option]
                break
            prefix = f"{option}="
            if token.startswith(prefix):
                if token[len(prefix) :]:
                    explicit.add(option)
                prior_option_unsatisfied = False
                index += 1
                matched_option = ""
                break
        if matched_option == "":
            continue
        if matched_option is None:
            index += 1
            continue
        assert matched_action is not None
        if matched_action.nargs == 0:
            explicit.add(matched_option)
            prior_option_unsatisfied = False
            index += 1
            continue
        if index + 1 >= len(arguments):
            prior_option_unsatisfied = True
            index += 1
            continue
        next_token = arguments[index + 1]
        if _is_registered_option_token(next_token, option_actions):
            prior_option_unsatisfied = True
            index += 1
            continue
        if not prior_option_unsatisfied:
            explicit.add(matched_option)
        prior_option_unsatisfied = False
        index += 2
    return explicit


def _cli_option_set(
    arguments: list[str],
    option: str,
    *,
    explicit: set[str] | None = None,
) -> bool:
    """Return True when *option* was explicitly passed on the command line."""

    if explicit is not None:
        return option in explicit
    prefix = f"{option}="
    if any(value.startswith(prefix) and value[len(prefix) :] for value in arguments):
        return True
    try:
        index = arguments.index(option)
    except ValueError:
        return False
    return bool(
        index + 1 < len(arguments)
        and arguments[index + 1]
        and not arguments[index + 1].startswith("-")
    )


def _validate_profile_cli_args(args: argparse.Namespace, argv: list[str]) -> None:
    """Ensure explicit profile and provider selections stay aligned."""

    profile_name = getattr(args, "profile", None)
    if not profile_name:
        return
    selected = get_provider_profile(profile_name)
    if bool(getattr(args, "allow_custom_endpoint", False)):
        raise ReviewInputError(
            "--allow-custom-endpoint cannot be combined with --profile"
        )
    explicit = getattr(args, "_explicit_cli_options", None)
    if _cli_option_set(argv, "--provider", explicit=explicit):
        provider_name = (
            _adapter_for_provider(getattr(args, "provider", None))
            or str(args.provider).strip().lower()
        )
        if provider_name == "fixture":
            raise ReviewInputError(
                "--provider fixture cannot be combined with --profile"
            )
        if provider_name != selected.provider:
            raise ReviewInputError(
                f"--provider {provider_name} does not match profile "
                f"'{selected.name}' (requires {selected.provider})"
            )
    if _cli_option_set(argv, "--api-key-env", explicit=explicit):
        actual = getattr(args, "api_key_env", None)
        expected = selected.api_key_env
        if expected is None:
            raise ReviewInputError(
                f"--api-key-env cannot be combined with profile '{selected.name}'"
            )
        if actual != expected:
            raise ReviewInputError(
                f"--api-key-env {actual} does not match profile "
                f"'{selected.name}' (requires {expected})"
            )
    if _cli_option_set(argv, "--base-url", explicit=explicit):
        actual = getattr(args, "base_url", None)
        if actual is not None and actual.rstrip("/") != selected.base_url.rstrip("/"):
            raise ReviewInputError(
                f"--base-url cannot override profile '{selected.name}' endpoint"
            )


def _openai_timeout_default() -> float:
    configured = os.getenv("REVIEWSENSEI_OPENAI_TIMEOUT_SECONDS")
    source = "REVIEWSENSEI_OPENAI_TIMEOUT_SECONDS"
    if configured is None:
        configured = os.getenv("OPENAI_TIMEOUT_SECONDS", "120")
        source = "OPENAI_TIMEOUT_SECONDS"
    try:
        return _positive_float(configured)
    except argparse.ArgumentTypeError as exc:
        raise ReviewInputError(f"{source} must be a positive number") from exc


def _openrouter_timeout_default() -> float:
    return openrouter_timeout_default()


def _openrouter_upstream_default() -> str:
    return openrouter_upstream_default()


def _assign_if_present(args: argparse.Namespace, name: str, value: object) -> None:
    if hasattr(args, name):
        setattr(args, name, value)


def _apply_provider_defaults(args: argparse.Namespace, arguments: list[str]) -> None:
    """Resolve endpoint, model, credential, and timeout defaults by adapter."""

    if not hasattr(args, "provider"):
        return
    if getattr(args, "profile", None):
        return
    explicit = getattr(args, "_explicit_cli_options", None)
    provider = str(args.provider).strip().lower()
    if provider == "gemini":
        defaults = BACKEND_DEFAULTS["gemini"]
        for field, value in (
            ("base_url", defaults.base_url),
            ("model", defaults.model),
            ("api_key_env", defaults.credential_env),
            ("timeout_seconds", defaults.timeout_seconds),
        ):
            if not _cli_option_set(
                arguments, "--" + field.replace("_", "-"), explicit=explicit
            ):
                _assign_if_present(args, field, value)
    elif provider == "openai-compatible":
        if not _cli_option_set(arguments, "--base-url", explicit=explicit):
            _assign_if_present(
                args, "base_url", os.getenv("OPENAI_BASE_URL", DEFAULT_OPENAI_BASE_URL)
            )
        if not _cli_option_set(arguments, "--model", explicit=explicit):
            _assign_if_present(
                args, "model", os.getenv("OPENAI_MODEL", DEFAULT_OPENAI_MODEL)
            )
        if not _cli_option_set(arguments, "--api-key-env", explicit=explicit):
            _assign_if_present(args, "api_key_env", "OPENAI_API_KEY")
        if not _cli_option_set(arguments, "--timeout-seconds", explicit=explicit):
            _assign_if_present(args, "timeout_seconds", _openai_timeout_default())
    elif provider == "openrouter":
        if not _cli_option_set(arguments, "--base-url", explicit=explicit):
            _assign_if_present(
                args,
                "base_url",
                os.getenv("OPENROUTER_BASE_URL", DEFAULT_OPENROUTER_BASE_URL),
            )
        if not _cli_option_set(arguments, "--model", explicit=explicit):
            _assign_if_present(
                args,
                "model",
                os.getenv("OPENROUTER_MODEL", DEFAULT_OPENROUTER_MODEL),
            )
        if not _cli_option_set(arguments, "--api-key-env", explicit=explicit):
            _assign_if_present(args, "api_key_env", "OPENROUTER_API_KEY")
        if not _cli_option_set(arguments, "--timeout-seconds", explicit=explicit):
            _assign_if_present(args, "timeout_seconds", _openrouter_timeout_default())
    elif provider == "fixture":
        if not _cli_option_set(arguments, "--model", explicit=explicit):
            _assign_if_present(args, "model", "fixture-v1")
        if not _cli_option_set(arguments, "--api-key-env", explicit=explicit):
            _assign_if_present(args, "api_key_env", None)


def _add_allow_custom_endpoint_argument(
    parser: argparse.ArgumentParser, *, default: object = False
) -> None:
    parser.add_argument(
        "--allow-custom-endpoint",
        action="store_true",
        default=default,
        help=(
            "Allow an openai-compatible base URL outside api.openai.com; "
            "required for an explicit --base-url that is not allowlisted"
        ),
    )


def _validate_live_profile_gates(args: argparse.Namespace, argv: list[str]) -> None:
    _validate_profile_cli_args(args, argv)
    _validate_unqualified_profile_gate(args)


def _require_allowlisted_openrouter_configuration(args: argparse.Namespace) -> None:
    """Reject non-allowlisted OpenRouter endpoints using effective defaults."""

    provider = str(getattr(args, "provider", "")).strip().lower()
    if provider != "openrouter":
        return
    profile_name = getattr(args, "profile", None)
    base_url = (
        get_provider_profile(profile_name).base_url
        if profile_name
        else getattr(args, "base_url", None) or DEFAULT_OPENROUTER_BASE_URL
    )
    if not is_allowlisted_openrouter_endpoint(base_url):
        raise ReviewInputError("openrouter endpoint is not allowlisted")


def _require_allowlisted_openai_endpoint(args: argparse.Namespace) -> None:
    """Reject non-allowlisted OpenAI endpoints at the CLI boundary."""

    provider = str(getattr(args, "provider", "")).strip().lower()
    if provider != "openai-compatible":
        return
    if bool(getattr(args, "allow_custom_endpoint", False)):
        return
    base_url = str(getattr(args, "base_url", "") or "")
    if not is_allowlisted_openai_compatible_endpoint(base_url):
        raise ReviewInputError(
            "openai-compatible endpoint is not allowlisted; pass "
            "--allow-custom-endpoint only for an explicitly trusted service"
        )


def _openrouter_policy_from_args(args: argparse.Namespace) -> OpenRouterRoutingPolicy:
    profile_name = getattr(args, "profile", None)
    if profile_name:
        validate_profile_provider_match(
            profile_name=profile_name,
            provider_name=str(getattr(args, "provider", "")),
        )
        profile = get_provider_profile(profile_name)
        if profile.openrouter_policy is None:
            raise ReviewInputError(
                f"profile '{profile.name}' does not declare an OpenRouter routing policy"
            )
        return profile.openrouter_policy
    return openrouter_policy_from_env()


def _resolve_api_key(
    args: argparse.Namespace,
    *,
    argv: list[str],
) -> str | None:
    profile_name = getattr(args, "profile", None)
    if profile_name:
        profile = get_provider_profile(profile_name)
        if not profile.requires_api_key or not profile.api_key_env:
            return None
        api_key = os.getenv(profile.api_key_env)
        if not api_key:
            raise ReviewInputError(
                f"environment variable {profile.api_key_env} is unavailable"
            )
        return api_key
    provider_name = str(args.provider).strip().lower()
    if provider_name == "fixture":
        return None
    api_key_env = args.api_key_env
    api_key = os.getenv(api_key_env)
    if provider_name == "openrouter" and not api_key:
        raise ReviewInputError(f"environment variable {api_key_env} is unavailable")
    return api_key


def _validate_unqualified_profile_gate(args: argparse.Namespace) -> None:
    profile_name = getattr(args, "profile", None)
    if not profile_name:
        return
    profile = get_provider_profile(profile_name)
    if profile.qualification_status != "unqualified":
        return
    if getattr(args, "allow_unqualified_profile", False):
        return
    raise ReviewInputError(
        f"profile '{profile.name}' is unqualified; pass --allow-unqualified-profile "
        "to authorize remote egress before qualification evidence exists"
    )


def _provider_settings_from_args(
    args: argparse.Namespace,
    *,
    api_key: str | None,
    fixture_response: Path | None = None,
    argv: list[str] | None = None,
    openrouter_policy: OpenRouterRoutingPolicy | None = None,
) -> ProviderSettings:
    profile_name = getattr(args, "profile", None)
    explicit = getattr(args, "_explicit_cli_options", None)
    provider_name = str(args.provider).strip().lower()
    if provider_name == "openrouter" and openrouter_policy is None:
        openrouter_policy = _openrouter_policy_from_args(args)
    if provider_name == "openrouter":
        _require_allowlisted_openrouter_configuration(args)
    if profile_name:
        return ProviderSettings(
            name=provider_name,
            profile=profile_name,
            model=args.model
            if argv is None or _cli_option_set(argv, "--model", explicit=explicit)
            else None,
            base_url=(
                args.base_url
                if argv is None
                or _cli_option_set(argv, "--base-url", explicit=explicit)
                else None
            ),
            api_key=api_key,
            fixture_response=fixture_response,
            timeout_seconds=(
                args.timeout_seconds
                if argv is None
                or _cli_option_set(argv, "--timeout-seconds", explicit=explicit)
                else None
            ),
            allow_custom_endpoint=False,
            openrouter_policy=openrouter_policy,
        )
    if provider_name == "openai-compatible":
        _require_allowlisted_openai_endpoint(args)
    return ProviderSettings(
        name=provider_name,
        model=args.model,
        base_url=args.base_url,
        api_key=api_key,
        fixture_response=fixture_response,
        timeout_seconds=args.timeout_seconds,
        allow_custom_endpoint=bool(getattr(args, "allow_custom_endpoint", False)),
        openrouter_policy=openrouter_policy,
    )


def _canonical_backend_adapters() -> Mapping[str, str]:
    """Return the provider adapter for every packaged canonical backend.

    The backend names come from the packaged configuration table, so a
    backend added there cannot be forgotten here without failing loudly.
    """

    adapters = {
        "local-ollama": "ollama",
        "cloud-ollama": "ollama",
        "gemini": "gemini",
        "openrouter": "openrouter",
        "openai-compatible": "openai-compatible",
        "fixture": "fixture",
    }
    missing = sorted(set(BACKEND_DEFAULTS) - set(adapters))
    if missing:
        raise ReviewSenseiError(
            "canonical backends lack a provider adapter mapping: " + ", ".join(missing)
        )
    return {backend: adapters[backend] for backend in BACKEND_DEFAULTS}


_CANONICAL_BACKEND_ADAPTERS: Mapping[str, str] = _canonical_backend_adapters()
# The canonical resolver owns backend, model, endpoint, and credential
# selection.  Only the two documented overrides and the credential variables
# participate, so a retired provider-mode or provider-specific model chain has
# no runtime effect on a local review.
_REVIEW_ENVIRON_KEYS = (
    "GEMINI_API_KEY",
    "REVIEWSENSEI_PROVIDER",
    "REVIEWSENSEI_MODEL",
    "OLLAMA_API_KEY",
    "OPENROUTER_API_KEY",
    "OPENAI_API_KEY",
)


def _review_environ() -> dict[str, str]:
    return {
        name: os.environ[name] for name in _REVIEW_ENVIRON_KEYS if name in os.environ
    }


def _warn_ignored_provider_environment() -> None:
    """Report retired provider variables a shell or workflow still exports.

    The resolver ignores them, so an upgraded caller would otherwise infer a
    different backend, model, endpoint, or timeout than it asked for.  The
    warning names the supported replacement instead of failing the review,
    because installed workflows still export provider-mode variables.
    """

    for name, replacement in IGNORED_PROVIDER_ENVIRONMENT_SETTINGS.items():
        if os.environ.get(name, "").strip():
            print(
                f"review-sensei: warning: {name} has no effect on a review; "
                f"{replacement}",
                file=sys.stderr,
            )


def _explicit_cli_value(
    args: argparse.Namespace, argv: list[str], name: str
) -> object | None:
    """Return one option's value only when the caller passed it explicitly."""

    explicit = getattr(args, "_explicit_cli_options", None)
    if not _cli_option_set(argv, f"--{name}", explicit=explicit):
        return None
    return getattr(args, name.replace("-", "_"))


def _adapter_for_provider(value: object) -> str | None:
    """Return the registered adapter name for a canonical backend name."""

    if not isinstance(value, str):
        return None
    return _CANONICAL_BACKEND_ADAPTERS.get(value.strip().lower())


def resolve_review_inference(
    args: argparse.Namespace,
    argv: list[str],
) -> tuple[ProviderSettings, str | None]:
    """Resolve one review invocation's canonical inference configuration.

    Returns the provider settings the registry consumes and the resolved API
    key.  Named profiles keep their documented preset behavior; every other
    invocation resolves the canonical backend, model, endpoint, credential,
    and timeout from the command line, the two supported environment
    overrides, the selected configuration file, and the packaged defaults.
    """

    explicit = getattr(args, "_explicit_cli_options", None)
    _warn_ignored_provider_environment()
    cli_provider = _explicit_cli_value(args, argv, "provider")
    cli_model = _explicit_cli_value(args, argv, "model")
    cli_base_url = _explicit_cli_value(args, argv, "base-url")
    cli_api_key_env = _explicit_cli_value(args, argv, "api-key-env")
    for option, value in (
        ("--provider", cli_provider),
        ("--model", cli_model),
        ("--base-url", cli_base_url),
        ("--api-key-env", cli_api_key_env),
    ):
        if isinstance(value, str) and not value.strip():
            raise ReviewInputError(f"{option} requires a non-empty value")
    if getattr(args, "profile", None):
        profile = get_provider_profile(str(args.profile))
        adapter = _adapter_for_provider(getattr(args, "provider", None))
        if adapter is not None and adapter != profile.provider:
            raise ReviewInputError(
                f"--provider {args.provider} does not match profile "
                f"'{profile.name}' (requires {profile.provider})"
            )
        args.provider = profile.provider
        if not _cli_option_set(argv, "--model", explicit=explicit):
            args.model = profile.model
        api_key = _resolve_api_key(args, argv=argv)
        return (
            _provider_settings_from_args(
                args,
                api_key=api_key,
                fixture_response=getattr(args, "fixture_response", None),
                argv=argv,
            ),
            api_key,
        )
    configuration = load_configuration(getattr(args, "config", None))
    resolved = resolve_inference(
        configuration,
        cli_provider=cli_provider if isinstance(cli_provider, str) else None,
        cli_model=cli_model if isinstance(cli_model, str) else None,
        environ=_review_environ(),
    )
    args.provider = _CANONICAL_BACKEND_ADAPTERS[resolved.backend]
    args.model = cli_model if isinstance(cli_model, str) else resolved.model
    args.base_url = (
        cli_base_url if isinstance(cli_base_url, str) else None
    ) or resolved.base_url
    # File authority is bound to its endpoint; overriding the URL does not
    # silently authorize a different service to receive the selected key.
    args.allow_custom_endpoint = bool(
        getattr(args, "allow_custom_endpoint", False)
    ) or (resolved.authorizes_custom_endpoint(args.base_url))
    args.api_key_env = (
        cli_api_key_env if isinstance(cli_api_key_env, str) else None
    ) or resolved.credential_env
    cli_timeout = _explicit_cli_value(args, argv, "timeout-seconds")
    args.timeout_seconds = (
        cli_timeout
        if isinstance(cli_timeout, int | float)
        else resolved.timeout_seconds
    )
    if resolved.backend == "fixture":
        if not getattr(args, "fixture_response", None):
            raise ReviewInputError("--provider fixture requires --fixture-response")
        api_key = None
    else:
        if getattr(args, "fixture_response", None) is not None:
            raise ReviewInputError(
                "--fixture-response is only valid with --provider fixture"
            )
        api_key = _resolve_api_key(args, argv=argv)
        if not resolved.credential_required:
            # A backend that requires no credential never receives one
            # implicitly: a cloud key exported for another backend must not
            # travel to a local endpoint.  An explicit --api-key-env still
            # passes the named variable through.
            if not _cli_option_set(argv, "--api-key-env", explicit=explicit):
                api_key = None
        elif not api_key:
            raise ReviewInputError(
                f"environment variable {args.api_key_env} is unavailable"
            )
    return (
        _provider_settings_from_args(
            args,
            api_key=api_key,
            fixture_response=getattr(args, "fixture_response", None),
            argv=argv,
            openrouter_policy=(
                OpenRouterRoutingPolicy(resolved.upstream_provider)
                if resolved.backend == "openrouter"
                and resolved.upstream_provider is not None
                else None
            ),
        ),
        api_key,
    )


DEFAULT_LOCAL_SESSION_SLOT = 1


def _review_exit_status(
    args: argparse.Namespace,
    outcome: RunOutcome,
    *,
    required_fixes: bool = False,
    required_decisions: bool = False,
) -> int:
    """Return the review exit code and report its structured reason.

    The local review contract returns 0 for a completed review with no
    required fixes, 1 when required fixes remain, and 2 when the review could
    not complete or needs a human decision.  Host and launcher callers select
    the separate operational 0/1 contract with ``--exit-semantics``.
    """

    if getattr(args, "exit_semantics", "review") == "operational":
        return run_outcome_exit_code(outcome.status)
    code = review_exit_code(
        status=outcome.status,
        required_fixes=required_fixes,
        required_decisions=required_decisions,
    )
    if code == REVIEW_EXIT_INCOMPLETE:
        reason = (
            review_exit_reason(
                status=outcome.status,
                diagnostic=outcome.diagnostic,
                required_decisions=required_decisions,
            )
            or "review-incomplete"
        )
    elif code == REVIEW_EXIT_REQUIRED_FIXES:
        reason = "required-fixes-remain"
    else:
        return code
    print(f"review-sensei: reason={reason}: {outcome.status}", file=sys.stderr)
    return code


class _SemanticsScanError(Exception):
    """Internal: the quiet scanner below rejected the invocation."""


class _QuietArgumentParser(argparse.ArgumentParser):
    """Argument parser that reports failures without writing to stderr."""

    def error(self, message: str) -> NoReturn:
        raise _SemanticsScanError(message)


def _operational_exit_semantics(argv: list[str]) -> bool:
    """Detect the operational contract when the flags could not be parsed.

    A dedicated scanner resolves the option the same way the review parser
    would, so abbreviations and ``--exit-semantics=operational`` spellings
    stay classified even when the review invocation itself was rejected.
    """

    scanner = _QuietArgumentParser(add_help=False)
    scanner.add_argument("--exit-semantics", choices=("review", "operational"))
    try:
        namespace, _ = scanner.parse_known_args(argv)
    except _SemanticsScanError:
        return False
    return namespace.exit_semantics == "operational"


def _local_session_repository() -> str:
    """Return the local session identity for the current working copy.

    The identity follows the working copy root's directory name, so renaming
    or moving that directory starts a new durable session.  Inside a Git
    checkout the root is the directory that holds ``.git``, which keeps one
    identity when the CLI is invoked from a subdirectory.
    """

    root = Path.cwd()
    for candidate in (root, *root.parents):
        if (candidate / ".git").exists():
            root = candidate
            break
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", root.name).strip("-._")
    return f"local/{(slug or 'workspace')[:90]}"


_LOCAL_REVISION = re.compile(r"^[a-f0-9]{40}$")


def _local_change_revision(label: str, content: str) -> str:
    """Return the derived 40-character revision for one local change.

    The value is a truncated SHA-256 over the label and content, not a Git
    object id.  The transaction gate, the durable session ledger, and the
    context snapshots all validate identity as 40 lowercase hexadecimal
    characters, so the derived shape is deliberate and validated here: a
    future change to the derivation fails at its source instead of surfacing
    as a misleading commit-SHA error from the transaction gate.
    """

    payload = (label + "\0" + content).encode("utf-8")
    # Not a Git object id; the 40-hex shape is the ledger's identity contract.
    revision = hashlib.sha256(payload).hexdigest()[:40]
    if _LOCAL_REVISION.fullmatch(revision) is None:
        raise ReviewInputError(
            "the derived local session revision is not a 40-character "
            "lowercase hexadecimal identity"
        )
    return revision


_SKIP_REPLAY_DIRS = frozenset(
    {".git", "__pycache__", ".venv", "node_modules", ".mypy_cache", ".ruff_cache"}
)
_MAX_REPLAY_FILE_BYTES = 4 * 1024 * 1024
_MAX_REPLAY_TREE_FILES = 2048
_MAX_REPLAY_TREE_BYTES = 16 * 1024 * 1024
_REPLAY_READ_CHUNK_BYTES = 65536


def _replay_file_digest(
    path: Path,
    *,
    max_bytes: int | None = None,
) -> str | None:
    effective_max_bytes = _MAX_REPLAY_FILE_BYTES if max_bytes is None else max_bytes
    try:
        if path.is_file() and not path.is_symlink():
            hasher = hashlib.sha256()
            total_bytes = 0
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(_REPLAY_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > effective_max_bytes:
                        return "unbounded:byte_budget:" + os.urandom(16).hex()
                    hasher.update(chunk)
            return hasher.hexdigest()
    except OSError:
        return "unreadable:" + os.urandom(16).hex()
    return None


def _replay_tree_digest(
    root: Path,
    *,
    ignore_names: frozenset[str] = frozenset(),
    max_files: int | None = None,
    max_bytes: int | None = None,
) -> str | None:
    effective_max_files = _MAX_REPLAY_TREE_FILES if max_files is None else max_files
    effective_max_bytes = _MAX_REPLAY_TREE_BYTES if max_bytes is None else max_bytes
    try:
        if not root.exists() or root.is_symlink():
            return None
        if root.is_file():
            if root.name in ignore_names:
                return None
            return _replay_file_digest(root, max_bytes=effective_max_bytes)
        if not root.is_dir():
            return None
        hasher = hashlib.sha256()
        file_count = 0
        total_bytes = 0
        pending = [root]
        entries: list[tuple[str, Path]] = []
        while pending:
            current = pending.pop()
            for child in sorted(current.iterdir(), key=lambda p: p.name):
                if child.is_symlink():
                    continue
                if child.is_dir():
                    if child.name not in _SKIP_REPLAY_DIRS:
                        if len(pending) >= effective_max_files:
                            return "unbounded:file_count:" + os.urandom(16).hex()
                        pending.append(child)
                elif child.is_file():
                    if child.name in ignore_names:
                        continue
                    if len(entries) >= effective_max_files:
                        return "unbounded:file_count:" + os.urandom(16).hex()
                    rel = child.relative_to(root).as_posix()
                    entries.append((rel, child))
        for rel, file_path in sorted(entries, key=lambda item: item[0]):
            file_count += 1
            hasher.update(rel.encode("utf-8") + b"\0")
            with file_path.open("rb") as handle:
                while True:
                    chunk = handle.read(_REPLAY_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > effective_max_bytes:
                        return "unbounded:byte_budget:" + os.urandom(16).hex()
                    hasher.update(chunk)
            hasher.update(b"\0")
        return hasher.hexdigest() if file_count or entries else None
    except OSError:
        return "unreadable:" + os.urandom(16).hex()


def _record_replay_disabled_reason(args: argparse.Namespace, digest: str) -> None:
    if getattr(args, "replay_disabled_reason", None) is not None:
        return
    if digest.startswith("unbounded:file_count:"):
        args.replay_disabled_reason = "file_count_exceeded"
    elif digest.startswith("unbounded:"):
        args.replay_disabled_reason = "byte_budget_exceeded"
    elif digest.startswith("unreadable:"):
        args.replay_disabled_reason = "io_error"


def _local_session_replay_context(args: argparse.Namespace) -> str:
    """Return a deterministic replay-context suffix for local session revisions."""

    fields: dict[str, object] = {}
    for key in (
        "config",
        "profile",
        "provider",
        "base_url",
        "model",
        "review_mode",
        "instructions",
        "learning_root",
        "context_root",
        "categories_dir",
        "stages_dir",
        "enable_symbol_context",
        "orchestrate_large_changes",
    ):
        value = getattr(args, key, None)
        if value is not None and value is not False and value != "":
            fields[key] = str(value) if isinstance(value, Path) else value
    raw_config = getattr(args, "config", None)
    if isinstance(raw_config, Path):
        active_config = raw_config
    elif isinstance(raw_config, str) and raw_config.strip():
        active_config = Path(raw_config)
    else:
        active_config = Path(".reviewsensei.yml")
    digest = _replay_file_digest(active_config)
    if digest is not None:
        fields["config_sha256"] = digest
        _record_replay_disabled_reason(args, digest)
    for dir_key in ("learning_root", "context_root", "categories_dir", "stages_dir"):
        raw_dir = getattr(args, dir_key, None)
        if isinstance(raw_dir, (Path, str)) and str(raw_dir).strip():
            ignored = (
                frozenset({".reviewsensei.yml"})
                if dir_key in {"context_root", "learning_root"}
                else frozenset()
            )
            tree_digest = _replay_tree_digest(Path(raw_dir), ignore_names=ignored)
            if tree_digest is not None:
                fields[f"{dir_key}_sha256"] = tree_digest
                _record_replay_disabled_reason(args, tree_digest)
    disabled_reason = getattr(args, "replay_disabled_reason", None)
    if isinstance(disabled_reason, str) and disabled_reason:
        fields["replay_disabled_reason"] = disabled_reason
    if not fields:
        return ""
    return "\0" + json.dumps(fields, sort_keys=True, separators=(",", ":"))


def _prepare_local_session(
    args: argparse.Namespace, *, hosted_session_ledger: bool
) -> None:
    """Fill in the identity and storage a persistent local session needs.

    A local session reuses the durable session/transaction state under the
    platform per-user state directory, so the caller never has to supply a
    ledger path, a pull-request identity, or commit SHAs.  The head revision
    is derived from the supplied diff and effective replay context, so the
    same change stays stable across repeated local runs and an edited diff or
    changed review configuration/model/policy starts a distinct revision.
    """

    if hosted_session_ledger:
        raise ReviewInputError(
            "--local-session cannot be combined with --github-session-ledger"
        )
    from .session import default_local_session_root

    if args.session_ledger is None:
        args.session_ledger = default_local_session_root()
    if not args.repository:
        args.repository = _local_session_repository()
    if args.pull_request is None:
        args.pull_request = DEFAULT_LOCAL_SESSION_SLOT
    replay_context = _local_session_replay_context(args)
    if args.head_sha is None:
        diff = read_bounded_utf8(
            args.diff,
            maximum=DEFAULT_TOTAL_WORK_BUDGET.max_total_diff_bytes,
            label="diff",
        )
        args.head_sha = _local_change_revision(
            "review-sensei-local-head", diff + replay_context
        )
    if args.base_sha is None:
        args.base_sha = _local_change_revision(
            "review-sensei-local-base", args.repository + replay_context
        )


def _checkpoint_cache_request(
    request: ReviewRequest,
    *,
    base_sha: str | None,
    head_sha: str | None,
) -> ReviewRequest:
    """Return the request the durable checkpoint binds to the trusted SHAs.

    The live inference request deliberately stays unbound: ADR 0053 keeps F2 off
    the inference path, so `service.run` must never derive coverage or cache
    identity from the trusted SHAs. Only this copy carries them, and it is used
    solely to derive the checkpoint cache key, which keeps the invariant in one
    place instead of depending on where a caller happens to build the key.
    """

    return replace(
        request,
        base_sha=(base_sha or "").strip().lower() or None,
        head_sha=(head_sha or "").strip().lower() or None,
    )


def _transaction_provider_identity(
    settings: ProviderSettings,
) -> tuple[dict[str, object], str | None]:
    """Return secret-free provider identity and the effective model.

    ``ProviderSettings`` is the same normalized object passed to stage
    routing. Named profiles intentionally leave omitted fields as ``None`` in
    that object, so fill those values from the immutable profile definition
    before hashing. Credentials are deliberately excluded.
    """

    provider_name = settings.name.strip().lower()
    profile = get_provider_profile(settings.profile) if settings.profile else None
    model = settings.model or (profile.model if profile is not None else None)
    base_url = settings.base_url or (profile.base_url if profile is not None else None)
    timeout_seconds = settings.timeout_seconds
    max_output_tokens = settings.max_output_tokens
    allow_custom_endpoint = settings.allow_custom_endpoint
    routing_policy = settings.openrouter_policy
    if profile is not None:
        timeout_seconds = (
            settings.timeout_seconds
            if settings.timeout_seconds is not None
            else profile.timeout_seconds
        )
        max_output_tokens = (
            settings.max_output_tokens
            if settings.max_output_tokens is not None
            else profile.max_output_tokens
        )
        allow_custom_endpoint = settings.allow_custom_endpoint
        routing_policy = settings.openrouter_policy or profile.openrouter_policy
    provider_identity: dict[str, object] = {
        "name": provider_name,
        "profile": profile.name if profile is not None else None,
        "base_url": base_url,
        "timeout_seconds": timeout_seconds,
        "max_output_tokens": max_output_tokens,
        "allow_custom_endpoint": allow_custom_endpoint,
        "openrouter_policy": (
            dict(routing_policy.identity_fields())
            if routing_policy is not None
            else None
        ),
    }
    return provider_identity, model


class _ProviderArgumentParser(argparse.ArgumentParser):
    """Argument parser that applies adapter-specific defaults after parsing."""

    def parse_args(
        self,
        args: Iterable[str] | None = None,
        namespace: argparse.Namespace | None = None,
    ) -> argparse.Namespace:
        raw_arguments = list(args) if args is not None else sys.argv[1:]
        parsed = super().parse_args(args, namespace)
        parsed._explicit_cli_options = _explicit_cli_options(self, raw_arguments)
        _apply_provider_defaults(parsed, raw_arguments)
        return parsed


def _package_version() -> str:
    try:
        return importlib.metadata.version("review-sensei")
    except importlib.metadata.PackageNotFoundError as exc:
        raise ReviewInputError("review-sensei package metadata is unavailable") from exc


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return parsed


def _parser(*, include_hosted: bool = False) -> argparse.ArgumentParser:
    parser = _ProviderArgumentParser(
        prog="review-sensei",
        description="Run a provider-neutral AI review against a unified diff.",
        epilog=(
            "Additional commands use the same first-token dispatch as "
            "prepare-diff, evaluate, github, and promotion: config, doctor, "
            "plan, learnings, evaluate-convergence, prepare-diff, evaluate, "
            "github, promotion, resolve-hosted-openrouter."
        ),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the installed ReviewSensei version and exit",
    )
    parser.add_argument("--diff", type=Path, help="Path to a unified diff file")
    _add_work_recovery_arguments(parser)
    parser.add_argument(
        "--config",
        type=Path,
        help=(
            "Canonical .reviewsensei.yml configuration file "
            "(default: ./.reviewsensei.yml)"
        ),
    )
    parser.add_argument(
        "--profile",
        default=None,
        help=(
            "Named provider profile (local-private, fast-triage, deep-verification, "
            "openrouter-sonnet, openrouter-gpt)"
        ),
    )
    parser.add_argument(
        "--provider",
        default=None,
        help=(
            "Canonical inference backend: "
            f"{', '.join(documented_backend_names())}, or "
            f"{', '.join(internal_backend_names())} for a repository test "
            "seam. Defaults to inference.backend, the REVIEWSENSEI_PROVIDER "
            "override, or 'local-ollama'"
        ),
    )
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--api-key-env", default=None)
    parser.add_argument(
        "--fixture-response",
        type=Path,
        help=(
            "Path to a response file for --provider fixture; rejected for "
            "other providers"
        ),
    )
    parser.add_argument(
        "--timeout-seconds",
        type=_positive_float,
        default=None,
    )
    _add_allow_custom_endpoint_argument(parser)
    parser.add_argument(
        "--allow-unqualified-profile",
        action="store_true",
        help=(
            "Authorize live review with an unqualified provider profile before "
            "qualification evidence exists"
        ),
    )
    parser.add_argument("--repository")
    parser.add_argument("--pull-request", type=int)
    parser.add_argument("--title")
    parser.add_argument("--instructions")
    parser.add_argument(
        "--base-sha",
        help=(
            "Exact reviewed base commit SHA; also the trusted snapshot for "
            "symbol-aware context"
        ),
    )
    parser.add_argument(
        "--head-sha",
        help=(
            "Exact reviewed head commit SHA; recorded only as coverage metadata "
            "and never used as the context snapshot or trusted configuration"
        ),
    )
    parser.add_argument(
        "--learning-root",
        type=Path,
        help=(
            "Checked-out target-branch repository containing approved learnings "
            "under .github/review-sensei/learnings"
        ),
    )
    parser.add_argument(
        "--learning-directory",
        type=Path,
        default=DEFAULT_LEARNING_DIRECTORY,
        help="Repository-relative directory containing learning JSON files",
    )
    parser.add_argument(
        "--context-root",
        type=Path,
        default=os.getenv("REVIEWSENSEI_CONTEXT_ROOT"),
        help=(
            "Trusted target-branch checkout used for explicitly configured lens "
            "documents; defaults to --learning-root when omitted"
        ),
    )
    parser.add_argument(
        "--enable-symbol-context",
        action="store_true",
        help=(
            "Opt in to bounded Python symbol-aware source context from the "
            "trusted base snapshot. Default remains documents and learnings only."
        ),
    )
    parser.add_argument(
        "--symbol-context-allowed-path",
        action="append",
        default=[],
        help="Allowed repository-relative path pattern for symbol-aware context",
    )
    parser.add_argument(
        "--context-selection-output",
        type=Path,
        help="Write document selection inventory/provenance JSON (no document contents)",
    )
    parser.add_argument(
        "--symbol-context-max-files",
        type=int,
        default=16,
        help="Maximum files selected by symbol-aware context (default: 16)",
    )
    parser.add_argument(
        "--symbol-context-max-bytes",
        type=int,
        default=128 * 1024,
        help="Maximum total bytes selected by symbol-aware context (default: 131072)",
    )
    parser.add_argument(
        "--symbol-context-max-depth",
        type=int,
        default=1,
        help="Maximum relationship depth for symbol-aware context (default: 1)",
    )
    parser.add_argument(
        "--orchestrate-large-changes",
        action="store_true",
        help=(
            "Opt in to bounded chunk orchestration for changes that exceed a "
            "single per-request diff while remaining within the total-work budget"
        ),
    )
    parser.add_argument(
        "--no-learning-proposals",
        action="store_false",
        dest="propose_learnings",
        help="Do not ask the provider to propose durable repository learnings",
    )
    parser.add_argument(
        "--categories-dir",
        type=Path,
        default=os.getenv("REVIEWSENSEI_CATEGORIES_DIR"),
        help="Trusted directory containing reusable review category JSON files",
    )
    parser.add_argument(
        "--stages-dir",
        type=Path,
        default=os.getenv("REVIEWSENSEI_STAGES_DIR"),
        help="Trusted directory containing ordered stage configuration JSON files",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write the rendered review to a file instead of stdout",
    )
    parser.add_argument(
        "--format",
        choices=RENDER_FORMATS,
        default="text",
        help=(
            "Review output format: text (default, readable terminal text), "
            "markdown, or json (the versioned review-result document). "
            "Only the selected format is written to --output or stdout; "
            "progress and errors stay on stderr"
        ),
    )
    parser.add_argument(
        "--exit-semantics",
        choices=("review", "operational"),
        default="review",
        help=(
            "Exit contract: 'review' (default) returns 0 with no required "
            "fixes, 1 when required fixes remain, and 2 when the review could "
            "not complete; 'operational' keeps the host/launcher contract of "
            "0 for non-failure outcomes (including partial and skipped runs) "
            "and 1 for failures or required human action; neither code "
            "establishes full review coverage or approval"
        ),
    )
    parser.add_argument(
        "--transaction",
        action="store_true",
        help=(
            "Opt into the identity-bound analysis/publication transaction; "
            "use --configuration-context-output when the later publisher "
            "needs a serialized trusted configuration context"
        ),
    )
    parser.add_argument(
        "--configuration-context-output",
        type=Path,
        help=(
            "Write the trusted, secret-free configuration context needed to "
            "publish an identity-bound result; this also opts into the "
            "transaction and requires an operator review mode plus an explicit "
            "session ledger. Protect the emitted file: it becomes trusted "
            "admission input for the later github review command"
        ),
    )
    parser.add_argument(
        "--admission-context-output",
        type=Path,
        help=(
            "Write the trusted, secret-free admission context (prior baseline "
            "and current review context cache key) needed to publish a later "
            "verification round; this also opts into the transaction. Protect "
            "the emitted file: it becomes trusted admission input for the "
            "later github review command"
        ),
    )
    parser.add_argument(
        "--outcome",
        type=Path,
        help="Write the structured run-outcome JSON for this invocation",
    )
    parser.add_argument(
        "--checkpoint-evidence-output",
        type=Path,
        help=(
            "Retain the full validated result before durable checkpointing; "
            "diagnostic evidence only, never publication authorization. "
            "This opt-in file contains review content"
        ),
    )
    parser.add_argument(
        "--checkpoint-diagnostics-output",
        type=Path,
        help="Write sanitized count/byte diagnostics when baseline persistence overflows",
    )
    parser.add_argument(
        "--recovery-artifact",
        type=Path,
        help="Write an opt-in, identity-bound publication recovery artifact",
    )
    parser.add_argument(
        "--recovery-ttl-seconds",
        type=int,
        default=DEFAULT_RECOVERY_TTL_SECONDS,
        help="Expiry window for --recovery-artifact (max 86400 seconds)",
    )
    parser.add_argument(
        "--review-mode",
        help=(
            "Review-convergence mode: merge-focused (default), advisory, or "
            "strict. Legacy settings must be migrated before execution. "
            "Operator modes enforce C5 round "
            "admission before inference when a session ledger is present."
        ),
    )
    parser.add_argument(
        "--local-session",
        action="store_true",
        help=(
            "Run one explicit persistent-local session: opt into the "
            "identity-bound transaction and store its ledger in the "
            "platform-appropriate per-user state directory. No internal "
            "artifact paths are required; override the location with "
            "--session-ledger"
        ),
    )
    parser.add_argument(
        "--session-ledger",
        type=Path,
        help=(
            "Local directory for the issue #136 durable session ledger; "
            "defaults to the platform per-user state directory when "
            "--local-session is set, otherwise a session ledger must be "
            "supplied explicitly. Operator modes reserve before inference "
            "and refuse unadmitted rounds."
        ),
    )
    if include_hosted:
        reanalysis = parser.add_mutually_exclusive_group()
        reanalysis.add_argument(
            "--rescan",
            action="store_true",
            help="Authorize one fresh attempt for a published incomplete head from a verified human Actions event.",
        )
        reanalysis.add_argument(
            "--review-remaining",
            action="store_true",
            help="Continue exact authenticated partial coverage for one new human event; refuses missing/stale scope instead of starting a full rescan.",
        )
        parser.add_argument(
            "--github-session-ledger",
            action="store_true",
            help=(
                "Checkpoint the identity-bound transaction into the "
                "broker-attested GitHub issue-comment session ledger; the hosted "
                "publication boundary reads that same comment, so a fresh runner "
                "continues the durable rounds and baselines. Requires --transaction."
            ),
        )
        parser.add_argument(
            "--repository-id",
            type=int,
            help="GitHub repository database ID required for the hosted session ledger",
        )
        parser.add_argument(
            "--app-slug",
            default="reviewsensei[bot]",
            help=(
                "App login whose issue comments are trusted as the hosted session marker"
            ),
        )
        parser.add_argument(
            "--oidc-token",
            help="Optional GitHub Actions OIDC assertion for the hosted ledger.",
        )
    return parser


def _prepare_diff_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei prepare-diff",
        description="Validate refs and prepare a bounded unified diff.",
    )
    parser.add_argument("--base-ref")
    parser.add_argument("--head-ref")
    parser.add_argument("--head-repository")
    parser.add_argument("--repository", type=Path, default=Path("."))
    parser.add_argument("--output", type=Path, default=Path("pr.patch"))
    parser.add_argument("--max-diff-bytes", type=int)
    parser.add_argument("--max-diff-lines", type=int)
    parser.add_argument("--max-diff-files", type=int)
    parser.add_argument("--max-diff-hunks", type=int)
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the installed ReviewSensei version and exit",
    )
    return parser


def _evaluate_parser() -> argparse.ArgumentParser:
    parser = _ProviderArgumentParser(
        prog="review-sensei evaluate",
        description="Run a provider-neutral evaluation against a versioned corpus.",
    )
    parser.add_argument(
        "--corpus", type=Path, default=Path("evaluation/v1/corpus.json")
    )
    parser.add_argument(
        "--mode",
        choices=("fixture", "live"),
        default="fixture",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help=(
            "Named provider profile (local-private, fast-triage, deep-verification, "
            "openrouter-sonnet, openrouter-gpt)"
        ),
    )
    parser.add_argument(
        "--provider", default=os.getenv("REVIEWSENSEI_PROVIDER", "ollama")
    )
    parser.add_argument("--base-url", default=_default_ollama_base_url())
    parser.add_argument("--model", default=_default_ollama_model())
    parser.add_argument("--api-key-env", default="OLLAMA_API_KEY")
    parser.add_argument(
        "--timeout-seconds",
        type=_positive_float,
        default=os.getenv("OLLAMA_TIMEOUT_SECONDS", "900"),
    )
    _add_allow_custom_endpoint_argument(parser)
    parser.add_argument(
        "--allow-unqualified-profile",
        action="store_true",
        help=(
            "Authorize live provider use with an unqualified profile before "
            "qualification evidence exists"
        ),
    )
    parser.add_argument("--provider-version")
    parser.add_argument(
        "--allow-live-model",
        action="store_true",
        help="Acknowledge that a live provider may be called.",
    )
    parser.add_argument(
        "--allow-data-egress",
        action="store_true",
        help="Acknowledge that synthetic corpus data may leave the machine.",
    )
    parser.add_argument(
        "--learning-root",
        type=Path,
        help="Trusted target-branch checkout used for --compare-learnings",
    )
    parser.add_argument(
        "--learning-directory",
        type=Path,
        default=DEFAULT_LEARNING_DIRECTORY,
        help="Repository-relative learnings directory for --compare-learnings",
    )
    parser.add_argument(
        "--learning-id",
        action="append",
        default=[],
        help="Limit --compare-learnings to selected approved learning ids",
    )
    parser.add_argument(
        "--compare-learnings",
        action="store_true",
        help=(
            "Compare fixture cases with and without selected approved learnings. "
            "Reports estimates, not causal proof."
        ),
    )
    parser.add_argument("--output", type=Path)
    return parser


def _doctor_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei doctor",
        description="Run bounded, read-only installation diagnostics.",
    )
    parser.add_argument(
        "--config", type=Path, help="Canonical .reviewsensei.yml configuration file"
    )
    parser.add_argument("--stages-dir", type=Path)
    parser.add_argument("--categories-dir", type=Path)
    parser.add_argument("--context-root", type=Path)
    parser.add_argument(
        "--network",
        action="store_true",
        help="Run optional read-only probes (never generate, never mint tokens).",
    )
    parser.add_argument("--repository")
    parser.add_argument("--profile")
    parser.add_argument("--provider")
    parser.add_argument("--base-url")
    _add_allow_custom_endpoint_argument(parser)
    parser.add_argument("--model")
    parser.add_argument("--api-key-env")
    parser.add_argument("--compatibility-manifest", type=Path)
    parser.add_argument(
        "--review-mode",
        help=(
            "Review-convergence mode: merge-focused (default), advisory, or "
            "strict. Legacy settings must be migrated before execution. "
            "Operator modes apply trusted blocker admission at publication."
        ),
    )
    parser.add_argument(
        "--session-ledger",
        type=Path,
        help=(
            "Local directory for the issue #136 C3 durable session ledger. "
            "Also reads REVIEWSENSEI_SESSION_LEDGER. Requires --repository "
            "and --pull-request. Display only; doctor never writes."
        ),
    )
    parser.add_argument("--pull-request", type=int)
    parser.add_argument(
        "--allow-data-egress",
        action="store_true",
        help="Authorize read-only probes of a non-loopback provider endpoint.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _plan_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei plan",
        description="Preview a review execution plan without provider or GitHub calls.",
    )
    parser.add_argument(
        "--config", type=Path, help="Canonical .reviewsensei.yml configuration file"
    )
    parser.add_argument("--diff", type=Path)
    parser.add_argument(
        "--diff-inventory-only",
        action="store_true",
        help="Emit only the exact original text diff inventory. Requires --diff and --json.",
    )
    parser.add_argument(
        "--repository",
        help="PR repository identity used when displaying --session-ledger",
    )
    parser.add_argument(
        "--pull-request",
        type=int,
        help="PR number used when displaying --session-ledger",
    )
    parser.add_argument("--title")
    parser.add_argument("--stage", action="append", default=[])
    parser.add_argument("--profile")
    parser.add_argument("--provider")
    parser.add_argument("--base-url")
    _add_allow_custom_endpoint_argument(parser)
    parser.add_argument("--model")
    parser.add_argument("--api-key-env")
    parser.add_argument("--provider-mode")
    parser.add_argument(
        "--review-mode",
        help=(
            "Review-convergence mode: merge-focused (default), advisory, or "
            "strict. Legacy settings must be migrated before execution. "
            "Operator modes apply trusted blocker admission at publication."
        ),
    )
    parser.add_argument("--base-sha")
    parser.add_argument("--head-sha")
    parser.add_argument("--categories-dir", type=Path)
    parser.add_argument(
        "--session-ledger",
        type=Path,
        help=(
            "Local directory for the issue #136 C3 durable session ledger. "
            "Also reads REVIEWSENSEI_SESSION_LEDGER. Display only; plan never writes."
        ),
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _learnings_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei learnings",
        description=(
            "Inspect approved learning lifecycle diagnostics or opt-in finding "
            "feedback without mutating trusted knowledge."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    diagnose = subparsers.add_parser(
        "diagnose",
        help="Report stale, conflicting, or untraceable approved learnings",
    )
    # ADR 0005 forbids implicitly scanning the current working directory, so
    # the trusted target/base checkout must be supplied explicitly.
    diagnose.add_argument(
        "--learning-root",
        type=Path,
        required=True,
        help="Explicit trusted target/base checkout root to inspect",
    )
    diagnose.add_argument(
        "--learning-directory",
        type=Path,
        default=DEFAULT_LEARNING_DIRECTORY,
    )
    diagnose.add_argument("--json", action="store_true", dest="as_json")
    feedback = subparsers.add_parser(
        "feedback",
        help="Summarize opt-in finding feedback without treating silence as approval",
    )
    feedback.add_argument("--file", type=Path, required=True)
    feedback.add_argument("--learning-root", type=Path)
    feedback.add_argument(
        "--learning-directory",
        type=Path,
        default=DEFAULT_LEARNING_DIRECTORY,
    )
    feedback.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _run_evaluate(args: argparse.Namespace, *, argv: list[str]) -> int:
    from .evaluation import (
        compare_learning_effect,
        endpoint_scope,
        evaluate_fixture,
        evaluate_live,
        load_corpus,
    )

    if args.mode == "fixture":
        if args.allow_live_model:
            raise ReviewInputError("--allow-live-model is only valid with --mode live")
        if args.allow_data_egress:
            raise ReviewInputError("--allow-data-egress is only valid with --mode live")
        corpus = load_corpus(args.corpus)
        if args.compare_learnings:
            store = (
                load_repository_learnings(
                    args.learning_root, directory=args.learning_directory
                )
                if args.learning_root
                else LearningStore()
            )
            selected = store.selectable_entries
            if args.learning_id:
                wanted = set(args.learning_id)
                selected = tuple(entry for entry in selected if entry.id in wanted)
            report = compare_learning_effect(corpus, selected)
            rendered = json.dumps(report, indent=2) + "\n"
            if args.output:
                args.output.write_text(rendered, encoding="utf-8")
            else:
                sys.stdout.write(rendered)
            # The comparison already ran the fixture evaluation with the
            # selected learnings, so adding this flag must not drop the
            # fixture pass/fail contract callers depend on.
            return 0 if report["with_learnings_passed"] else 1
        report = evaluate_fixture(corpus)
    else:
        if args.compare_learnings:
            raise ReviewInputError(
                "--compare-learnings is only valid with --mode fixture"
            )
        if not args.allow_live_model:
            raise ReviewInputError("--mode live requires --allow-live-model")
        if not args.provider_version:
            raise ReviewInputError("--mode live requires --provider-version")
        _validate_live_profile_gates(args, argv)
        if args.profile:
            profile = get_provider_profile(args.profile)
            scope = "loopback" if profile.endpoint_scope == "local" else "remote"
            live_model = profile.model
        else:
            scope = endpoint_scope(args.base_url)
            live_model = args.model
        if scope == "remote" and not args.allow_data_egress:
            raise ReviewInputError(
                "--mode live with a remote endpoint requires --allow-data-egress"
            )
        corpus = load_corpus(args.corpus)
        provider = default_registry().create(
            _provider_settings_from_args(
                args,
                api_key=_resolve_api_key(args, argv=argv),
                argv=argv,
            )
        )
        report = evaluate_live(
            corpus,
            provider,
            provider_version=args.provider_version,
            model=provider.model or live_model,
            endpoint_scope=scope,
        )
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if report["passed"] else 1


def _parse_reproducibility_json(value: str) -> dict[str, object]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ReviewInputError("reproducibility must be a JSON object") from exc
    if not isinstance(parsed, dict):
        raise ReviewInputError("reproducibility must be a JSON object")
    return parsed


def _load_reproducibility(args: argparse.Namespace) -> dict[str, object]:
    if getattr(args, "reproducibility_file", None) is not None:
        return _parse_reproducibility_json(
            read_bounded_utf8(
                args.reproducibility_file,
                maximum=16 * 1024,
                label="reproducibility",
            )
        )
    return _parse_reproducibility_json(args.reproducibility_json)


def _load_context_document(path: Path, *, label: str) -> dict[str, object]:
    """Load a bounded trusted context document for publication admission."""

    try:
        value = json.loads(read_bounded_utf8(path, maximum=64 * 1024, label=label))
    except json.JSONDecodeError as exc:
        raise ReviewInputError(f"{label} must be a JSON object") from exc
    if not isinstance(value, dict):
        raise ReviewInputError(f"{label} must be a JSON object")
    return value


def _promotion_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei promotion",
        description=(
            "Emit or validate a promotion-record from evaluation report files. "
            "This command never calls a live provider."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    emit = subparsers.add_parser(
        "emit",
        help="Build a promotion-record from independent evaluation reports",
    )
    emit.add_argument("--report", type=Path, action="append", required=True)
    emit.add_argument("--observed-revision", required=True)
    emit.add_argument("--evaluated-at", required=True)
    reproducibility = emit.add_mutually_exclusive_group(required=True)
    reproducibility.add_argument("--reproducibility-json")
    reproducibility.add_argument("--reproducibility-file", type=Path)
    emit.add_argument(
        "--rollback-decision",
        choices=("revert-to-baseline", "hold", "none"),
        default="revert-to-baseline",
    )
    emit.add_argument(
        "--status",
        choices=("supported", "insufficient", "unsupported"),
    )
    emit.add_argument("--output", type=Path)

    validate = subparsers.add_parser(
        "validate",
        help="Validate a promotion-record against evaluation reports",
    )
    validate.add_argument("--record", type=Path, required=True)
    validate.add_argument("--report", type=Path, action="append", required=True)
    validate.add_argument(
        "--require-supported",
        action="store_true",
        help="Fail unless the record is a validated supported promotion.",
    )
    return parser


def _run_promotion(argv: list[str]) -> int:
    from .evaluation import (
        load_evaluation_report,
        promotion_record_from_reports,
        require_supported_promotion,
        validate_promotion_against_report,
        validate_promotion_record,
    )

    args = _promotion_parser().parse_args(argv)
    reports = [load_evaluation_report(path) for path in args.report]
    if args.command == "emit":
        record = promotion_record_from_reports(
            reports,
            observed_revision=args.observed_revision,
            reproducibility=_load_reproducibility(args),
            evaluated_at=args.evaluated_at,
            rollback_decision=args.rollback_decision,
            status=args.status,
        )
        rendered = json.dumps(record.to_dict(), indent=2) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0
    record = validate_promotion_record(
        json.loads(
            read_bounded_utf8(args.record, maximum=262144, label="promotion record")
        )
    )
    if args.require_supported:
        require_supported_promotion(record, reports)
    else:
        for report in reports:
            validate_promotion_against_report(record, report)
    sys.stdout.write(json.dumps(record.to_dict(), indent=2) + "\n")
    return 0


def _add_work_recovery_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--work-recovery-dir",
        type=Path,
        help="Private run directory for opt-in authenticated work receipts.",
    )
    parser.add_argument(
        "--work-recovery-key-file",
        type=Path,
        help="Host-owned private authentication key file; requires diagnostics artifact policy.",
    )


def _configured_resource_budget(
    budget: ResourceBudget, configuration: ProductConfiguration
) -> ResourceBudget:
    return configuration.advanced.apply_review_budget(budget)


def _work_recovery_from_cli(
    args: argparse.Namespace, configuration: ProductConfiguration
) -> WorkRecoveryStore | None:
    directory = getattr(args, "work_recovery_dir", None)
    key_path = getattr(args, "work_recovery_key_file", None)
    if directory is None and key_path is None:
        return None
    if (
        directory is None
        or key_path is None
        or configuration.advanced.review_work.mode != "unified"
        or configuration.github.artifacts != "diagnostics"
    ):
        raise ReviewInputError(
            "work recovery requires both paths, unified mode and explicit diagnostics artifact policy"
        )
    try:
        if key_path.is_symlink() or (
            os.name == "posix"
            and (
                key_path.stat().st_mode & 0o077 or key_path.stat().st_uid != os.getuid()
            )
        ):
            raise ReviewInputError("work recovery key file must be private")
        with key_path.open("rb") as stream:
            key = stream.read(4097)
        if not 32 <= len(key) <= 4096:
            raise ValueError("key size")
    except (OSError, ValueError):
        raise ReviewInputError(
            "work recovery key file is unavailable or invalid"
        ) from None
    return WorkRecoveryStore(directory, key=key, artifacts="diagnostics")


def _print_offline_error(exc: BaseException) -> None:
    print(f"review-sensei: {exc}", file=sys.stderr)


def _run_doctor_command(arguments: list[str]) -> int:
    args = _doctor_parser().parse_args(arguments)
    try:
        from .diagnostics import (
            DOCTOR_ACTION_REQUIRED,
            DOCTOR_UNKNOWN,
            render_diagnostic,
            run_doctor,
        )

        report = run_doctor(
            config=args.config,
            stages_dir=args.stages_dir,
            categories_dir=args.categories_dir,
            context_root=args.context_root,
            include_network=args.network,
            review_mode=args.review_mode,
            repository=args.repository,
            profile=args.profile,
            provider=args.provider,
            base_url=args.base_url,
            allow_custom_endpoint=args.allow_custom_endpoint,
            model=args.model,
            api_key_env=args.api_key_env,
            compatibility_manifest=args.compatibility_manifest,
            allow_data_egress=args.allow_data_egress,
            session_ledger=args.session_ledger,
            pull_request=args.pull_request,
        )
        sys.stdout.write(render_diagnostic(report, as_json=args.as_json))
        return (
            DOCTOR_ACTION_REQUIRED
            if report["status"] == "action"
            else DOCTOR_UNKNOWN
            if report["status"] == "unknown"
            else 0
        )
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2
    except Exception as exc:  # pragma: no cover - unexpected diagnostic failure
        _print_offline_error(
            RuntimeError(f"unexpected diagnostic failure: {type(exc).__name__}")
        )
        return 2


def _run_plan_command(arguments: list[str]) -> int:
    parser = _plan_parser()
    args = parser.parse_args(arguments)
    try:
        if args.diff_inventory_only:
            from .diff_inventory import build_diff_inventory

            if args.diff is None or not args.as_json:
                raise ReviewInputError(
                    "--diff-inventory-only requires --diff and --json"
                )
            if any(
                value != parser.get_default(name)
                for name, value in vars(args).items()
                if name not in {"diff_inventory_only", "diff", "as_json"}
            ):
                raise ReviewInputError(
                    "--diff-inventory-only accepts only --diff and --json"
                )
            inventory_diff = read_bounded_utf8(
                args.diff,
                maximum=DEFAULT_REVIEW_LIMITS.max_diff_bytes,
                label="diff",
            )
            output = (
                json.dumps(
                    build_diff_inventory(inventory_diff),
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            )
            if len(output.encode("utf-8")) > min(
                DEFAULT_REVIEW_LIMITS.max_diff_bytes,
                DEFAULT_REVIEW_LIMITS.max_result_bytes,
            ):
                raise ReviewInputError("diff inventory exceeds the result size limit")
            sys.stdout.write(output)
            return 0

        from .diagnostics import build_plan, render_diagnostic

        diff = (
            read_bounded_utf8(
                args.diff,
                maximum=DEFAULT_REVIEW_LIMITS.max_diff_bytes,
                label="diff",
            )
            if args.diff
            else None
        )
        report = build_plan(
            config=args.config,
            diff=diff,
            repository=args.repository,
            pull_request=args.pull_request,
            title=args.title,
            stages=args.stage,
            profile=args.profile,
            provider=args.provider,
            base_url=args.base_url,
            allow_custom_endpoint=args.allow_custom_endpoint,
            model=args.model,
            api_key_env=args.api_key_env,
            provider_mode=args.provider_mode,
            review_mode=args.review_mode,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            categories_dir=args.categories_dir,
            session_ledger=args.session_ledger,
        )
        sys.stdout.write(render_diagnostic(report, as_json=args.as_json))
        return 0 if report["status"] == "ready" else 3
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2
    except Exception as exc:  # pragma: no cover - unexpected diagnostic failure
        _print_offline_error(
            RuntimeError(f"unexpected diagnostic failure: {type(exc).__name__}")
        )
        return 2


def _run_learnings_command(arguments: list[str]) -> int:
    args = _learnings_parser().parse_args(arguments)
    try:
        if args.command == "diagnose":
            store = load_repository_learnings(
                args.learning_root, directory=args.learning_directory
            )
            report = build_learning_diagnostic_report(store)
            if args.as_json:
                sys.stdout.write(json.dumps(report, indent=2) + "\n")
            else:
                diagnostics = report["diagnostics"]
                if not isinstance(diagnostics, list) or not diagnostics:
                    sys.stdout.write("No learning lifecycle diagnostics.\n")
                else:
                    for item in diagnostics:
                        if not isinstance(item, dict):
                            continue
                        related = item.get("related_ids") or []
                        detail = item.get("detail") or ""
                        suffix = f" {detail}".rstrip() if detail else ""
                        related_text = (
                            f" related={','.join(str(value) for value in related)}"
                            if related
                            else ""
                        )
                        sys.stdout.write(
                            f"{item.get('code')} {item.get('entry_id')}"
                            f"{related_text}{suffix}\n"
                        )
                sys.stdout.write(
                    "Diagnostics are advisory; approved entries are unchanged.\n"
                )
            return 0
        records = load_learning_feedback(args.file)
        known_ids: tuple[str, ...] | None = None
        if args.learning_root:
            store = load_repository_learnings(
                args.learning_root, directory=args.learning_directory
            )
            known_ids = tuple(entry.id for entry in store.all_entries)
        summary = summarize_learning_feedback(records, known_learning_ids=known_ids)
        if args.as_json:
            sys.stdout.write(json.dumps(summary, indent=2) + "\n")
        else:
            by_outcome = summary["by_outcome"]
            sys.stdout.write(f"records {summary['record_count']}\n")
            if isinstance(by_outcome, dict):
                for outcome, count in by_outcome.items():
                    sys.stdout.write(f"{outcome} {count}\n")
            without_feedback = summary["known_learning_ids_without_feedback"]
            if summary["known_learning_ids_scope"] == "unset":
                sys.stdout.write(
                    "known learnings without feedback (not enumerated: no "
                    "approved store loaded; pass --learning-root)\n"
                )
            elif isinstance(without_feedback, list):
                # Shown so text readers can tell an empty list apart from an
                # unavailable one.
                sys.stdout.write(
                    "known learnings without feedback "
                    f"{', '.join(str(value) for value in without_feedback) or 'none'}\n"
                )
            sys.stdout.write("Absence of feedback is not approval.\n")
        return 0
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 1


def _evaluate_convergence_parser() -> argparse.ArgumentParser:
    from .sequence import UNAVAILABLE_EVIDENCE_IDENTITY

    parser = argparse.ArgumentParser(
        prog="review-sensei evaluate-convergence",
        description=(
            "Replay a frozen synthetic review sequence against a convergence "
            "policy. Observation-only; does not publish or change the runtime default. "
            "With --observed, exit 0 only when cutover_status is passed. A completed "
            "not_ready report is still written and the process exits 1. Invalid "
            "input, including a legacy review mode, exits 1 without a report."
        ),
    )
    parser.add_argument(
        "--review-mode",
        default="merge-focused",
        help="Policy to replay (default merge-focused). Publication default is merge-focused.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Write JSON instead of a short summary",
    )
    parser.add_argument(
        "--compare-default",
        action="store_true",
        help="Also replay the compatible legacy default for observation-only comparison",
    )
    parser.add_argument(
        "--observed",
        action="store_true",
        help=(
            "Run the real-component offline evidence harness with mocked model "
            "and GitHub edges. Exit 0 only when the cutover gate passes."
        ),
    )
    parser.add_argument(
        "--source-identity",
        default=os.getenv("GITHUB_SHA", UNAVAILABLE_EVIDENCE_IDENTITY),
        help=(
            "Exact source revision for --observed evidence "
            "(default: GITHUB_SHA, or the sentinel unavailable). "
            "Recorded as asserted; not authenticated as a Git SHA."
        ),
    )
    parser.add_argument(
        "--package-identity",
        default=_package_version(),
        help="Exact package identity for --observed evidence",
    )
    parser.add_argument(
        "--workflow-identity",
        default=os.getenv("GITHUB_WORKFLOW_REF", UNAVAILABLE_EVIDENCE_IDENTITY),
        help=(
            "Exact workflow identity for --observed evidence "
            "(default: GITHUB_WORKFLOW_REF, or the sentinel unavailable). "
            "Recorded as asserted; not authenticated as a workflow ref."
        ),
    )
    return parser


def _asserted_observed_identity(value: object) -> str:
    from .sequence import UNAVAILABLE_EVIDENCE_IDENTITY

    if not isinstance(value, str) or not value.strip():
        return UNAVAILABLE_EVIDENCE_IDENTITY
    return value


def _run_evaluate_convergence_command(
    arguments: list[str], *, observed_runner: Callable[..., Any] | None = None
) -> int:
    args = _evaluate_convergence_parser().parse_args(arguments)
    try:
        from .convergence import (
            DEFAULT_REVIEW_MODE,
            resolve_review_convergence_policy,
        )
        from .sequence import (
            ObservedEvidenceIdentity,
            SequenceStep,
            compare_sequence_policies,
            identity_is_unavailable,
            replay_review_sequence,
        )

        policy = resolve_review_convergence_policy(mode=args.review_mode)
        steps = (
            SequenceStep(
                head_sha="a" * 40,
                blocking_identities=("defect-a", "defect-b"),
                expected_material_finding_ids=("material-a",),
                fixture_material_finding_ids=("material-a",),
                label="initial",
            ),
            SequenceStep(
                head_sha="b" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                # Fixture emits nothing here. material-a is labelled on the
                # initial step only, so dropping that emission fails the gate.
                expected_material_finding_ids=("material-a",),
                fixture_material_finding_ids=(),
                label="verification-emits-nothing",
            ),
            SequenceStep(
                head_sha="c" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                label="second-verification",
            ),
            SequenceStep(
                head_sha="e" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                label="third-verification",
            ),
            SequenceStep(
                head_sha="f" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                label="fourth-verification",
            ),
            SequenceStep(
                head_sha="1" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                label="fifth-verification",
            ),
            SequenceStep(
                head_sha="d" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                latest_head_reviewed=True,
                coverage_complete=True,
                label="at-cap",
            ),
        )
        if args.observed and args.compare_default:
            raise ReviewInputError(
                "observed evidence and legacy comparison cannot run in one report"
            )
        if args.observed:
            if observed_runner is None:
                raise ReviewInputError(
                    "observed evidence moved to review-sensei-github evaluate-observed"
                )
            run_observed_review_sequence = observed_runner
            source_identity = _asserted_observed_identity(args.source_identity)
            package_identity = _asserted_observed_identity(args.package_identity)
            workflow_identity = _asserted_observed_identity(args.workflow_identity)
            observed = run_observed_review_sequence(
                steps,
                policy,
                evidence_identity=ObservedEvidenceIdentity(
                    source_identity=source_identity,
                    package_identity=package_identity,
                    workflow_identity=workflow_identity,
                    configuration_digest=policy.digest(),
                    fixture_identity="observed-convergence-fixture-v1",
                    command=(
                        "review-sensei evaluate-convergence --observed "
                        f"--review-mode {policy.mode}"
                    ),
                ),
            )
            payload = observed.to_dict()
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2) + "\n")
            else:
                sys.stdout.write(
                    f"mode={observed.mode} events={len(observed.events)} "
                    f"cutover_status={observed.cutover_status} "
                    f"approval_events={observed.approval_events}\n"
                )
            unavailable_fields = [
                label
                for label, value in (
                    ("source", source_identity),
                    ("package", package_identity),
                    ("workflow", workflow_identity),
                )
                if identity_is_unavailable(value)
            ]
            if unavailable_fields:
                named = ", ".join(unavailable_fields)
                verb = "is" if len(unavailable_fields) == 1 else "are"
                sys.stderr.write(
                    "observed evidence identity unavailable for "
                    f"{named}; cutover_status cannot pass until {named} {verb} "
                    "explicit\n"
                )
            return 0 if observed.cutover_status == "passed" else 1
        report = replay_review_sequence(steps, policy)
        if args.compare_default:
            payload = compare_sequence_policies(steps, proposed=policy)
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2) + "\n")
            else:
                sys.stdout.write(
                    f"default={payload['publication_default']} "
                    f"proposed={report.mode} handoffs={report.handoffs}\n"
                )
            return 0
        if args.as_json:
            sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
        else:
            sys.stdout.write(
                f"mode={report.mode} default={DEFAULT_REVIEW_MODE} "
                f"handoffs={report.handoffs}\n"
            )
        return 0
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 1


def _config_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei config",
        description=(
            "Validate and explain the canonical .reviewsensei.yml configuration. "
            "These commands make no inference calls and request no write capability."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, summary in (
        (
            "validate",
            "Validate the configuration and the effective provider/model combination",
        ),
        ("show", "Print the effective configuration"),
    ):
        subparser = subparsers.add_parser(name, help=summary)
        subparser.add_argument(
            "--config",
            type=Path,
            help="Alternative configuration file (default: .reviewsensei.yml)",
        )
        subparser.add_argument(
            "--provider", default=None, help="Preview an invocation backend override"
        )
        subparser.add_argument(
            "--model", default=None, help="Preview an invocation model override"
        )
        if name == "show":
            subparser.add_argument(
                "--explain",
                action="store_true",
                help="Include provenance and the omitted fields' default sources",
            )
    return parser


def _run_config_command(arguments: list[str]) -> int:
    args = _config_parser().parse_args(arguments)
    try:
        from .configuration import (
            ConfigurationError,
            customization_directories,
            load_configuration,
            render_configuration,
            resolve_inference,
            retired_environment_remedies,
        )

        configuration = load_configuration(args.config)
        resolved = resolve_inference(
            configuration,
            cli_provider=args.provider,
            cli_model=args.model,
        )
        retired = retired_environment_remedies(
            os.environ, include_provider_overrides=False
        )
        if retired:
            detail = "; ".join(
                f"{name} ({replacement})" for name, replacement in retired
            )
            raise ConfigurationError(
                f"retired settings have no effect: {detail}. Move them into "
                f"{configuration.source or '.reviewsensei.yml'}",
                source="environment",
            )
        customization = customization_directories(configuration)
        if args.command == "validate":
            print(
                "configuration valid: "
                f"{configuration.source or 'none (packaged defaults)'} "
                f"(schema {configuration.schema}); backend {resolved.backend}; "
                f"model {resolved.model}"
            )
            return 0
        sys.stdout.write(
            render_configuration(
                configuration,
                resolved,
                explain=bool(getattr(args, "explain", False)),
                customization=customization,
            )
        )
        return 0
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2


_OFFLINE_COMMANDS = {
    "doctor": _run_doctor_command,
    "plan": _run_plan_command,
    "learnings": _run_learnings_command,
    "evaluate-convergence": _run_evaluate_convergence_command,
}


def _configure_standard_streams() -> None:
    """Write UTF-8 to stdout and stderr whatever codec the platform chose."""

    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            # Windows pipes default to a legacy locale codec (cp1252) that
            # cannot encode the emoji markers in rendered markdown.
            reconfigure(encoding="utf-8")
        except (OSError, ValueError):
            continue


def _reconcile_hosted_result(
    service: object,
    *,
    admission_baseline: object,
    verification_scope: object,
    convergence_policy: object | None = None,
    changed_lines: Mapping[str, frozenset[int]] | None = None,
    deleted_lines: Mapping[str, frozenset[int]] | None = None,
    current_key: Any = None,
    changed_paths: tuple[str, ...] = (),
    prior_partial: object | None = None,
) -> object:
    """Reconcile prior obligations and freeze trusted verdict before retention."""

    from .convergence import ReviewConvergencePolicy, admit_review_result
    from .models import ReviewResult
    from .review_verdict import (
        ReviewVerdict,
        bind_review_verdict,
        comment_admission,
        comment_selection_digest,
    )

    def adjust(run: object) -> object:
        result = getattr(run, "result", None)
        if not isinstance(result, ReviewResult):
            return run
        reconciled = result
        coverage = getattr(verification_scope, "coverage_mode", None)
        baseline = (
            admission_baseline
            if isinstance(admission_baseline, ReviewBaseline)
            else None
        )
        if (
            isinstance(convergence_policy, ReviewConvergencePolicy)
            and convergence_policy.quality == "high-signal"
            and baseline is not None
        ):
            coverage = "full" if coverage in {None, "incremental"} else coverage
        if baseline is not None and (
            coverage in {"incremental", "fallback-full"}
            or coverage == "full"
            and isinstance(convergence_policy, ReviewConvergencePolicy)
            and convergence_policy.quality == "high-signal"
        ):
            reconciled = reconcile_overflow_review(
                result,
                baseline,
                coverage_mode=coverage,
                retain_matched_obligations=isinstance(
                    convergence_policy, ReviewConvergencePolicy
                )
                and convergence_policy.quality == "high-signal",
            )
        if (
            isinstance(convergence_policy, ReviewConvergencePolicy)
            and convergence_policy.quality == "high-signal"
        ):
            reconciled = admit_review_result(
                reconciled,
                convergence_policy,
                baseline=baseline,
                current_key=current_key,
                changed_paths=changed_paths,
                changed_lines=changed_lines,
                deleted_lines=deleted_lines,
            )
            if (
                isinstance(prior_partial, ReviewResult)
                and prior_partial.review_verdict is not None
            ):
                prior = prior_partial.review_verdict
                prior.require_policy(convergence_policy)
                current = reconciled.review_verdict
                if current is not None:
                    current.require_policy(convergence_policy)
                reconciled = replace(
                    reconciled,
                    review_verdict=ReviewVerdict(
                        convergence_policy.digest(),
                        comment_selection_digest(reconciled.comments),
                        prior.unselected_blocking_defect
                        or bool(current and current.unselected_blocking_defect),
                        prior.unselected_human_decision
                        or bool(current and current.unselected_human_decision),
                        selected_admission=comment_admission(reconciled.comments),
                    ),
                )
            reconciled = bind_review_verdict(reconciled, policy=convergence_policy)
        if reconciled is result:
            return run
        status, diagnostic = service._run_outcome_for_result(reconciled)  # type: ignore[attr-defined]
        return replace(
            run,  # type: ignore[type-var]
            result=reconciled,
            outcome=replace(run.outcome, status=status, diagnostic=diagnostic),  # type: ignore[attr-defined]
        )

    return adjust


def _run_review_provider(
    service: object, request: object, **kwargs: object
) -> ReviewRun:
    """Call the provider, or replay an accepted Actions attempt.

    The operation entry runs only for a hosted session ledger when the policy
    is enabled and this process has an Actions run id and App id. Every other
    caller keeps the existing provider call.
    """

    hosted = kwargs.pop("hosted_session_ledger", False)
    operation_entry = kwargs.pop("operation_entry", "disabled")
    for hosted_key in ("ledger", "repository", "repository_id", "pull_request"):
        kwargs.pop(hosted_key, None)
    supplied_reservation = kwargs.pop("analysis_reservation_id", None)
    # This engine provider does not accept a reservation argument. Reject an
    # empty or non-string value here so a caller cannot smuggle one through.
    # A real reservation is applied by the hosted provider, not by dropping it.
    if supplied_reservation is not None and (
        not isinstance(supplied_reservation, str) or not supplied_reservation.strip()
    ):
        raise ReviewInputError("analysis reservation id must be a non-empty string")
    adjust = kwargs.pop("adjust", None)
    if hosted is True and operation_entry == "enabled":
        raise ReviewInputError("Actions operation entry requires review-sensei-github")

    def produced() -> ReviewRun:
        run = service.run(request, **kwargs)  # type: ignore[attr-defined]
        admission = getattr(run, "context_admission", None)
        if admission:
            print(
                "review-sensei: context-admission "
                + json.dumps(admission, ensure_ascii=True, sort_keys=True),
                file=sys.stderr,
            )
        if callable(adjust):
            run = adjust(run)
        if not isinstance(run, ReviewRun):
            raise ReviewInputError("review provider returned an invalid result")
        return run

    return produced()


_MOVED_TO_GITHUB_CLI = frozenset(
    {"github", "host-plan", "resolve-hosted-openrouter", "setup"}
)


def _report_broker_failure(error: BaseException, args: argparse.Namespace) -> bool:
    """Render a catalogued broker failure without importing the hosted package."""

    from .broker_diagnostics import exception_broker_diagnostic

    diagnostic = exception_broker_diagnostic(error)
    if diagnostic is None:
        return False
    transient = type(error).__name__ == "GitHubHTTPTransientError"
    token = "broker_temporarily_unavailable" if transient else "broker_rejected"
    print(f"review-sensei: {diagnostic.message()}", file=sys.stderr)
    print(f"review-sensei: reason={token}", file=sys.stderr)
    try:
        emit_host_outcome(
            RunOutcome(
                status="action_required",
                diagnostic=token,
                stage_summary=diagnostic.metadata(),
            ),
            output_path=getattr(args, "outcome", None),
        )
    except (OSError, ValueError, ReviewSenseiError):
        print("review-sensei: broker diagnostic output unavailable", file=sys.stderr)
    return True


def _delegate_moved_command(args_list: list[str]) -> int:
    """Run a command that now lives in review-sensei-github.

    The engine does not import that package. A missing install surfaces as
    the subprocess failure.
    """

    forwarded = list(args_list)
    if forwarded and forwarded[0] == "github":
        forwarded = forwarded[1:]
    if not forwarded:
        forwarded = ["--help"]
    # Always a subprocess. An in-process call would depend on whether some
    # earlier import had already loaded the hosted CLI, and patches in the
    # parent would not apply to a child the same way.
    print(
        "review-sensei: this command moved to review-sensei-github",
        file=sys.stderr,
    )
    completed = subprocess.run(
        [sys.executable, "-m", "review_sensei_github", *forwarded],
        check=False,
    )
    return int(completed.returncode)


def _note_cleanup_failure(primary: BaseException, cleanup: BaseException) -> None:
    _notify_cli_failure(primary, cleanup)
    try:
        primary.add_note(
            "analysis reservation cleanup failed: kind=" + _exception_kind(cleanup)
        )
    except BaseException:
        pass


def _print_cli_error(*messages: object) -> None:
    try:
        print(*messages, file=sys.stderr)
    except BaseException:
        pass


def _sigterm_as_keyboard_interrupt():
    """Context manager: deliver SIGTERM as KeyboardInterrupt.

    GitHub Actions cancellation escalates to SIGTERM, whose default action
    kills the process before reservation cleanup can run. Raising
    KeyboardInterrupt unwinds through the same cleanup as SIGINT. Outside
    the main thread (or on platforms without SIGTERM) this is a no-op.
    """

    import signal
    from contextlib import contextmanager

    @contextmanager
    def _manager():
        if not hasattr(signal, "SIGTERM"):
            yield
            return

        def _raise_interrupt(signum, frame):
            raise KeyboardInterrupt

        try:
            previous = signal.signal(signal.SIGTERM, _raise_interrupt)
        except (ValueError, OSError):
            yield
            return
        try:
            yield
        finally:
            signal.signal(signal.SIGTERM, previous)

    return _manager()


def main(argv: list[str] | None = None, *, hosted_hooks: object | None = None) -> int:
    """Normalize cancellation after command-specific cleanup has unwound."""
    try:
        with _sigterm_as_keyboard_interrupt():
            return _main(argv, hosted_hooks=hosted_hooks)
    except KeyboardInterrupt:
        _print_cli_error("review-sensei: cancelled")
        return 130


def _main(argv: list[str] | None = None, *, hosted_hooks: object | None = None) -> int:
    _configure_standard_streams()
    args_list = list(argv) if argv is not None else sys.argv[1:]
    if args_list and args_list[0] in _MOVED_TO_GITHUB_CLI:
        return _delegate_moved_command(args_list)
    # The default review command is flag-based, so optional commands cannot be
    # required argparse subparsers. config/doctor/plan/learnings/
    # evaluate-convergence use the same first-token command map as prepare-diff,
    # evaluate, github, and promotion.
    if args_list and args_list[0] in _OFFLINE_COMMANDS:
        return _OFFLINE_COMMANDS[args_list[0]](args_list[1:])
    if args_list and args_list[0] == "config":
        return _run_config_command(args_list[1:])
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
    analysis_cleanup: Callable[[BaseException, bool], None] | None = None
    try:
        if args.version:
            print(_package_version())
            return 0
        if not args.diff:
            raise ReviewInputError("--diff is required")
        _validate_live_profile_gates(args, args_list)
        hosted_session_ledger = bool(getattr(args, "github_session_ledger", False))
        local_session = bool(getattr(args, "local_session", False))
        transaction_requested = (
            bool(getattr(args, "transaction", False))
            or local_session
            or args.configuration_context_output is not None
            or args.admission_context_output is not None
        )
        if not transaction_requested and (
            args.checkpoint_evidence_output is not None
            or args.checkpoint_diagnostics_output is not None
        ):
            raise ReviewInputError(
                "checkpoint diagnostics require an identity-bound transaction"
            )
        if local_session:
            _prepare_local_session(args, hosted_session_ledger=hosted_session_ledger)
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
            from .convergence import (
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
        provider_settings, api_key = resolve_review_inference(args, args_list)
        if args.categories_dir and not args.stages_dir:
            raise ReviewInputError("--categories-dir requires --stages-dir")
        limits = DEFAULT_REVIEW_LIMITS
        work_configuration = load_configuration(getattr(args, "config", None))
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
        resource_budget = _configured_resource_budget(
            ResourceBudget.for_limits(limits), work_configuration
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
            from .planning import plan_change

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
        if args.stages_dir:
            from .stages import (
                category_catalog_for_configured_stages,
                load_stages_from_dir,
            )

            stages = load_stages_from_dir(
                args.stages_dir,
                category_catalog=category_catalog_for_configured_stages(
                    args.categories_dir
                ),
            )
        from .convergence import (
            OPERATOR_REVIEW_MODES,
            resolve_review_convergence_policy,
        )
        from .session import (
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
            from .session import LocalSessionLedger
            from .session_phases import AnalysisSessionPhases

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
            emit_host_outcome(outcome, output_path=args.outcome)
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
                from .convergence import evaluate_round_admission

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
                    emit_host_outcome(outcome, output_path=args.outcome)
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
                    emit_host_outcome(outcome, output_path=args.outcome)
                    return _review_exit_status(args, outcome)

        provider, stage_providers = bind_stage_providers(
            registry=default_registry(),
            settings=provider_settings,
            stages=stages if stages is not None else DEFAULT_STAGES,
        )

        service = ReviewService(
            provider,
            stages=stages,
            stage_providers=stage_providers,
            work_budgets=work_budgets,
            budget=resource_budget,
            decision_configuration=work_configuration.decision,
            decision_provider=default_decision_registry().create(
                work_configuration.decision, os.environ
            ),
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
        context_selection = build_review_context_selection(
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

        from .generated_mirrors import (
            VerifiedMirrorAttestation,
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
                hosted_policy_cfg = getattr(
                    getattr(
                        getattr(
                            getattr(hosted_hooks, "ledger", None),
                            "caller",
                            None,
                        ),
                        "accounting",
                        None,
                    ),
                    "configuration",
                    None,
                )
                mirror_policy_commit = (
                    getattr(hosted_policy_cfg, "commit", None) or resolved_base_sha
                )
                verified_mirrors = verify_generated_mirrors(
                    Path(top.stdout.strip()),
                    rules=work_configuration.advanced.generated_mirrors,
                    base_sha=resolved_base_sha,
                    head_sha=resolved_head_sha,
                    policy_commit=mirror_policy_commit,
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
                effective_stages = stages if stages is not None else DEFAULT_STAGES
                stage_identity, category_policy = transaction_stage_identity(
                    effective_stages
                )
                transaction_configuration_context = (
                    build_transaction_configuration_context(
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
                                prior_baseline = read_session_baseline(ledger, prior)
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
                                if not matched and prior.quarantine_lineage is not None:
                                    from .quarantine_lineage import (
                                        full_analysis_reservation,
                                    )

                                    matched = tx_prior.reservation_id == (
                                        full_analysis_reservation(
                                            prior.quarantine_lineage["scope_sha256"],
                                            candidate_reservation,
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
                                    legacy_selection = build_review_context_selection(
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
                        # Preserve idempotency for an unchanged legacy attempt
                        # whose current context is proved by its full baseline.
                        if prior.transaction is not None and isinstance(history, dict):
                            try:
                                previous = read_session_baseline(ledger, prior)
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
                if (
                    current_key is not None
                    and loaded.status in {"ok", "migrated"}
                    and loaded.record is not None
                    and loaded.record.quarantine_lineage is not None
                    and rescan_request is None
                ):
                    from .quarantine_lineage import full_analysis_reservation

                    inherited = read_session_baseline(ledger, loaded.record)
                    quarantine_lineage = loaded.record.quarantine_lineage
                    manifest = quarantine_lineage["origin_manifest"]
                    assert isinstance(manifest, dict)
                    if (
                        inherited is not None
                        and inherited.generation < manifest["binding"]["generation"]
                    ):
                        reservation = full_analysis_reservation(
                            quarantine_lineage["scope_sha256"], reservation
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
                from .rescan import (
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
                emit_host_outcome(outcome, output_path=args.outcome)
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
        quarantine_full_analysis = False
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
                persisted_baseline = read_session_baseline(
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
            # This round classifies the new head against the durable baseline,
            # so the publication boundary of the same run needs the exact
            # baseline and current key this analysis admitted with. The
            # transaction alone cannot reconstruct either.
            from .quarantine_lineage import is_full_analysis_transaction

            quarantine_full_analysis = is_full_analysis_transaction(
                prepared_round.record, current_key
            )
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
            if quarantine_full_analysis or (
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
                not quarantine_full_analysis
                and (rescan_request is None or remaining_requested)
                and irrecoverable_grant is None
            ):
                scope = plan_verification_scope(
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
                else _run_review_provider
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
                from .decision_evidence_sources import local_decision_evidence_fetcher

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
            emit_host_outcome(outcome, output_path=args.outcome)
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
                    from .baseline import baseline_from_review
                    from .session import next_session_generation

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
                            baseline_history_document(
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
        emit_host_outcome(outcome, output_path=args.outcome)
        rendered = render_review(result, output_format=args.format)
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        if args.recovery_artifact:
            if not args.repository or args.pull_request is None:
                raise ReviewInputError(
                    "recovery artifacts require --repository and --pull-request"
                )
            if not outcome.base_sha or not outcome.head_sha:
                raise ReviewInputError(
                    "recovery artifacts require --base-sha and --head-sha"
                )
            artifact_created_at = datetime.now(timezone.utc)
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
                from .decision_shadow import replay_finalized_shadow, shadow_observation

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
