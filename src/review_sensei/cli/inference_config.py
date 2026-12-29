"""ReviewSensei CLI subpackage module."""

# mypy: disable-error-code=override

from __future__ import annotations

import argparse
import math
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from ..configuration import (
    BACKEND_DEFAULTS,
    IGNORED_PROVIDER_ENVIRONMENT_SETTINGS,
    ProductConfiguration,
    ProviderEnvironment,
    ResolvedInference,
    load_configuration,
    resolve_inference,
)
from ..errors import ProviderError, ReviewInputError, ReviewSenseiError
from ..llm_routing import (
    LLMRouteError,
    RouteLayer,
    RouteValue,
    parse_invocation_provider_options,
    review_route_environment_names,
    stage_suffix,
    validate_stage_ids,
)
from ..outcomes import (
    REVIEW_EXIT_INCOMPLETE,
    REVIEW_EXIT_REQUIRED_FIXES,
    RunOutcome,
    review_exit_code,
    review_exit_reason,
    run_outcome_exit_code,
)
from ..provider_config import (
    openrouter_policy_from_env,
    openrouter_timeout_default,
    openrouter_upstream_default,
    require_ollama_cli_route_options,
    validate_profile_provider_match,
)
from ..providers import ProviderSettings
from ..providers.native_cli import NATIVE_CLI_BACKENDS, NativeCLIBinding
from ..providers.openai_compatible import (
    DEFAULT_OPENAI_BASE_URL as DEFAULT_OPENAI_BASE_URL,
)
from ..providers.openai_compatible import (
    OPENAI_CHAT_BACKENDS,
    is_allowlisted_openai_compatible_endpoint,
    require_openai_chat_endpoint,
    supports_first_party_chat_endpoint,
)
from ..providers.openrouter import (
    OpenRouterRoutingPolicy,
    is_allowlisted_openrouter_endpoint,
)
from ..providers.profiles import ProviderProfile, get_provider_profile
from ..providers.registry import profile_limits
from ..providers.routing import resolve_stage_profile_name
from ..stage_limits import LIMIT_FIELDS, StageLimits
from ..stages import Stage

DEFAULT_PROVIDER_MODE = "local"
DEFAULT_LOCAL_BASE_URL = "http://127.0.0.1:11434/api"
DEFAULT_CLOUD_BASE_URL = "https://ollama.com/api"
DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OPENROUTER_UPSTREAM = "morph"


def _env_flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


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
        provider_name = str(args.provider).strip().lower()
        if provider_name == "fixture":
            raise ReviewInputError(
                "--provider fixture cannot be combined with --profile"
            )
        if not selected.accepts_provider(provider_name):
            raise LLMRouteError(
                "llm_route_incompatible",
                f"--provider {provider_name} does not match profile "
                f"'{selected.name}' (requires {selected.backend})",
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
    """Reject unsupported OpenAI Chat routes at the CLI boundary."""

    provider = str(getattr(args, "provider", "")).strip().lower()
    if provider not in OPENAI_CHAT_BACKENDS:
        return
    base_url = str(getattr(args, "base_url", "") or "")
    if provider == "openai":
        require_openai_chat_endpoint(
            base_url,
            allow_custom_endpoint=bool(getattr(args, "allow_custom_endpoint", False)),
        )
        return
    first_party = is_allowlisted_openai_compatible_endpoint(base_url)
    if first_party and not supports_first_party_chat_endpoint(base_url):
        raise LLMRouteError(
            "llm_route_incompatible", "first-party profile must use Chat Completions"
        )
    if not first_party and not bool(getattr(args, "allow_custom_endpoint", False)):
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
            model=args.model,
            reasoning_effort=getattr(args, "_sensei_reasoning_effort", None),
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
    if provider_name in OPENAI_CHAT_BACKENDS:
        _require_allowlisted_openai_endpoint(args)
    return ProviderSettings(
        name=provider_name,
        model=args.model,
        reasoning_effort=getattr(args, "_sensei_reasoning_effort", None),
        base_url=args.base_url,
        api_key=api_key,
        fixture_response=fixture_response,
        timeout_seconds=args.timeout_seconds,
        allow_custom_endpoint=bool(getattr(args, "allow_custom_endpoint", False)),
        openrouter_policy=openrouter_policy,
        native_cli_binding=(
            NativeCLIBinding.from_environment(provider_name, os.environ)
            if provider_name in NATIVE_CLI_BACKENDS
            else None
        ),
    )


def _canonical_backend_adapters() -> Mapping[str, str]:
    """Return the provider adapter for every packaged canonical backend.

    The backend names come from the packaged configuration table, so a
    backend added there cannot be forgotten here without failing loudly.
    """

    adapters = {
        "local-ollama": "ollama",
        "cloud-ollama": "ollama",
        "ollama-cli": "ollama-cli",
        "gemini": "gemini",
        "openrouter": "openrouter",
        "openai": "openai",
        "openai-compatible": "openai-compatible",
        "fixture": "fixture",
        **{name: name for name in NATIVE_CLI_BACKENDS},
    }
    missing = sorted(set(BACKEND_DEFAULTS) - set(adapters))
    if missing:
        raise ReviewSenseiError(
            "canonical backends lack a provider adapter mapping: " + ", ".join(missing)
        )
    return {backend: adapters[backend] for backend in BACKEND_DEFAULTS}


_CANONICAL_BACKEND_ADAPTERS: Mapping[str, str] = _canonical_backend_adapters()


# Retired provider-specific variable chains cannot participate in route
# selection. Keys continue to use the existing validated credentials path.
def _review_environ(
    stage: str = "primary", *, allow_local_overrides: bool = True
) -> Mapping[str, str]:
    keys = (
        review_route_environment_names(stage)
        if allow_local_overrides
        else frozenset({"REVIEWSENSEI_PROVIDER", "REVIEWSENSEI_MODEL"})
    )
    credential_names = frozenset(
        backend.credential_env
        for backend in BACKEND_DEFAULTS.values()
        if backend.credential_env is not None
    )
    return ProviderEnvironment(os.environ, keys | credential_names)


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


def invocation_limits(
    args: argparse.Namespace, argv: list[str] | None = None
) -> dict[str, object]:
    return {
        name: value
        for name in LIMIT_FIELDS
        if (
            value := (
                getattr(args, name, None)
                if argv is None
                else _explicit_cli_value(args, argv, name.replace("_", "-"))
            )
        )
        is not None
    }


def _adapter_for_provider(value: object) -> str | None:
    """Return the registered adapter name for a canonical backend name."""

    if not isinstance(value, str):
        return None
    return _CANONICAL_BACKEND_ADAPTERS.get(value.strip().lower())


def apply_profile_limits(
    route: ResolvedInference, profile: ProviderProfile
) -> ResolvedInference:
    selected = profile_limits(route.limits, profile)
    return replace(route, timeout_seconds=selected.timeout_seconds, limits=selected)


def resolve_review_inference(
    args: argparse.Namespace,
    argv: list[str],
    *,
    stage: str = "primary",
    include_shared_routing: bool = True,
    allow_reasoning: bool = True,
    configuration: ProductConfiguration | None = None,
) -> tuple[ProviderSettings, str | None]:
    """Resolve one explicit route before existing transport and key checks."""
    from ..evaluation import endpoint_scope

    _warn_ignored_provider_environment()
    cli_provider = _explicit_cli_value(args, argv, "provider")
    cli_model = _explicit_cli_value(args, argv, "model")
    cli_reasoning = _explicit_cli_value(args, argv, "reasoning")
    cli_raw_options = _explicit_cli_value(args, argv, "provider-options")
    args._sensei_limits = invocation_limits(args, argv)
    if not include_shared_routing and set(args._sensei_limits) - {"timeout_seconds"}:
        raise LLMRouteError(
            "llm_route_incompatible",
            "this admitted review path does not accept stage budget overrides",
        )
    if not include_shared_routing and (
        cli_reasoning is not None or cli_raw_options is not None
    ):
        raise LLMRouteError(
            "llm_route_incompatible",
            "this admitted review path does not support reasoning route overrides",
        )
    cli_options = (
        parse_invocation_provider_options(cli_raw_options)
        if isinstance(cli_raw_options, str)
        else None
    )
    args._sensei_provider_options = cli_options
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
    if configuration is None:
        configuration = load_configuration(
            getattr(args, "config", None),
            include_shared_routing=include_shared_routing,
        )

    def bind_reasoning(effort: str | None, endpoint: str) -> None:
        if effort is not None and not allow_reasoning:
            raise LLMRouteError(
                "llm_route_incompatible",
                "reasoning is not supported by the current transaction or recovery identity",
            )
        if (
            effort is not None
            and args._sensei_backend != "ollama-cli"
            and not is_allowlisted_openai_compatible_endpoint(endpoint)
        ):
            raise LLMRouteError(
                "llm_route_incompatible",
                "requested reasoning is not qualified for the selected endpoint",
            )
        args._sensei_reasoning_effort = effort

    def validate_evaluation_endpoint(base_url: str) -> None:
        if stage != "evaluation":
            return
        if endpoint_scope(base_url) == "remote" and not args.allow_data_egress:
            raise ReviewInputError(
                "--mode live with a remote endpoint requires --allow-data-egress"
            )

    if getattr(args, "profile", None):
        profile = get_provider_profile(str(args.profile))
        if isinstance(cli_provider, str) and not profile.accepts_provider(cli_provider):
            raise LLMRouteError(
                "llm_route_incompatible",
                f"--provider {cli_provider} does not match profile "
                f"'{profile.name}' (requires {profile.backend})",
            )
        args.provider = profile.provider
        resolved_profile = resolve_inference(
            configuration,
            cli_provider=profile.backend,
            cli_model=cli_model if isinstance(cli_model, str) else None,
            cli_reasoning=cli_reasoning if isinstance(cli_reasoning, str) else None,
            cli_provider_options=cli_options,
            cli_limits=args._sensei_limits,
            environ=_review_environ(
                stage, allow_local_overrides=include_shared_routing
            ),
            stage=stage,
            defer_credentials=True,
        )
        resolved_profile = apply_profile_limits(resolved_profile, profile)
        args._sensei_backend = resolved_profile.backend
        args.model = resolved_profile.model
        args.base_url = profile.base_url
        if args.model != profile.model:
            raise LLMRouteError(
                "llm_route_incompatible",
                f"selected model is not the qualified model for profile '{profile.name}'",
            )
        bind_reasoning(resolved_profile.reasoning_effort, profile.base_url)
        validate_evaluation_endpoint(profile.base_url)
        configuration.validate_role_credentials(
            cli_base_url if isinstance(cli_base_url, str) else profile.base_url,
            profile.api_key_env if profile.requires_api_key else None,
        )
        api_key = _resolve_api_key(args, argv=argv)
        return (
            _provider_settings_from_args(
                args,
                api_key=api_key,
                fixture_response=getattr(args, "fixture_response", None),
                argv=argv,
            ).with_limits(resolved_profile.limits),
            api_key,
        )
    resolved = resolve_inference(
        configuration,
        cli_provider=cli_provider if isinstance(cli_provider, str) else None,
        cli_model=cli_model if isinstance(cli_model, str) else None,
        cli_reasoning=cli_reasoning if isinstance(cli_reasoning, str) else None,
        cli_provider_options=cli_options,
        cli_limits=args._sensei_limits,
        environ=_review_environ(stage, allow_local_overrides=include_shared_routing),
        defer_credentials=True,
        stage=stage,
    )
    args._sensei_backend = resolved.backend
    args.provider = _CANONICAL_BACKEND_ADAPTERS[resolved.backend]
    args.model = resolved.model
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
    if resolved.backend == "ollama-cli":
        require_ollama_cli_route_options(
            base_url=args.base_url,
            api_key_env=args.api_key_env,
            allow_custom_endpoint=args.allow_custom_endpoint,
        )
        if stage == "evaluation":
            raise LLMRouteError(
                "llm_route_incompatible",
                "evaluation does not support the native Ollama CLI transport",
            )
    use_key = resolved.credential_required or cli_api_key_env is not None
    if resolved.backend in NATIVE_CLI_BACKENDS:
        if (
            not include_shared_routing
            or stage not in {"primary"}
            or cli_base_url is not None
            or cli_api_key_env is not None
            or args.allow_custom_endpoint
        ):
            raise LLMRouteError(
                "llm_route_incompatible",
                "native CLI supports standalone primary and verification only, without HTTP overrides",
            )
        args._sensei_reasoning_effort = resolved.reasoning_effort
    else:
        bind_reasoning(resolved.reasoning_effort, args.base_url)
    validate_evaluation_endpoint(args.base_url)
    configuration.validate_role_credentials(
        args.base_url, args.api_key_env if use_key else None
    )
    args.timeout_seconds = resolved.timeout_seconds
    if resolved.backend == "fixture":
        if not getattr(args, "fixture_response", None):
            raise ReviewInputError("--provider fixture requires --fixture-response")
        api_key = None
    else:
        if getattr(args, "fixture_response", None) is not None:
            raise ReviewInputError(
                "--fixture-response is only valid with --provider fixture"
            )
        # Validate the final endpoint before reading the selected key. A local
        # backend only uses a key when the caller explicitly names one.
        _require_allowlisted_openai_endpoint(args)
        _require_allowlisted_openrouter_configuration(args)
        api_key = _resolve_api_key(args, argv=argv) if use_key else None
        if resolved.credential_required and not api_key:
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
        ).with_limits(resolved.limits),
        api_key,
    )


def _configured_discovery_stages(
    configuration: ProductConfiguration,
    stages: Sequence[Stage],
    run_profile: str | None,
) -> dict[str, Stage]:
    """Match scoped overrides only to explicitly registered native stage IDs."""
    declared = {
        f"primary-{stage.id}": stage for stage in stages if stage.id is not None
    }
    if len(declared) != sum(stage.id is not None for stage in stages):
        raise LLMRouteError("llm_route_invalid_stage", "duplicate primary stage ID")
    validate_stage_ids(declared)
    registered = {stage_suffix(stage_id) for stage_id in declared}
    shared = configuration.shared_routes
    yaml_stages = (
        {
            stage
            for stage in shared.review_stages
            if stage.startswith(("primary-", "primary_", "primary."))
        }
        if shared is not None
        else set()
    )
    if not yaml_stages.issubset(declared):
        raise LLMRouteError(
            "llm_route_invalid_stage", "routing contains an unknown primary stage ID"
        )
    prefix = "SENSEI_REVIEW_"
    # Match the entire field suffix, including multiword operational fields.
    suffixes = (
        "_MODEL",
        "_PROVIDER",
        "_REASONING",
        *("_" + key.upper() for key in LIMIT_FIELDS),
    )
    configured_suffixes = {
        name.removeprefix(prefix).removesuffix(suffix)
        for name in os.environ
        if name.startswith("SENSEI_REVIEW_PRIMARY_")
        for suffix in suffixes
        if name.endswith(suffix)
        and name != prefix + "PRIMARY" + suffix
        and os.environ.get(name, "").strip()
    } | {stage_suffix(stage_id) for stage_id in yaml_stages}
    if not configured_suffixes.issubset(registered):
        raise LLMRouteError(
            "llm_route_invalid_stage", "routing contains an unknown primary stage ID"
        )
    primary_profile = get_provider_profile(run_profile) if run_profile else None
    for stage in stages:
        if stage.provider_profile is None:
            continue
        try:
            name = resolve_stage_profile_name(
                run_profile=run_profile, stage_profile=stage.provider_profile
            )
        except ProviderError as exc:
            raise LLMRouteError("llm_route_incompatible", str(exc)) from exc
        if (
            primary_profile
            and name != primary_profile.name
            and (
                stage.id is None
                or stage_suffix(f"primary-{stage.id}") not in configured_suffixes
            )
        ):
            raise LLMRouteError(
                "llm_route_unconfigured",
                "profile narrowing requires an explicit stage route",
            )
    return {
        stage_id: stage
        for stage_id, stage in declared.items()
        if stage_suffix(stage_id) in configured_suffixes
    }


def _plan_primary_stage_routes(
    configuration: ProductConfiguration,
    *,
    stages: Sequence[Stage],
    backend: str,
    model: str | None,
    explicit_provider: str | None,
    explicit_model: str | None,
    explicit_reasoning: str | None = None,
    explicit_options: Mapping[str, Mapping[str, object]] | None = None,
    explicit_limits: Mapping[str, object] | None = None,
    primary_limits: StageLimits = StageLimits(),
    run_profile: str | None = None,
    endpoint: str | None = None,
) -> Mapping[str, ResolvedInference]:
    """Resolve registered stages once, before creating any adapters."""
    routes: dict[str, ResolvedInference] = {}
    primary_profile = get_provider_profile(run_profile) if run_profile else None
    # Like primary, a named stage resolves an explicit adapter alias against
    # the profile's scope. Do not inject a provider when none was specified.
    if (
        primary_profile
        and explicit_provider
        and primary_profile.accepts_provider(explicit_provider)
    ):
        explicit_provider = primary_profile.backend
    inherited = RouteLayer(
        RouteValue(backend, "primary", "admitted primary backend"),
        RouteValue(model, "primary", "admitted primary model") if model else None,
        limits=primary_limits,
    )
    for stage_id, stage in _configured_discovery_stages(
        configuration, stages, run_profile
    ).items():
        if backend == "fixture":
            raise LLMRouteError(
                "llm_route_incompatible",
                "fixture runs cannot select live stage routing",
            )
        selected = resolve_inference(
            configuration,
            cli_provider=explicit_provider,
            cli_model=explicit_model,
            cli_reasoning=explicit_reasoning,
            cli_provider_options=explicit_options,
            cli_limits=explicit_limits,
            environ=_review_environ(stage_id),
            defer_credentials=True,
            stage=stage_id,
            inherited_primary=inherited,
        )
        if primary_profile is not None:
            # Only the existing named-profile policy may narrow a remote run
            # to an explicitly selected local stage. Never infer its model.
            profile = (
                get_provider_profile(stage.provider_profile)
                if stage.provider_profile
                else primary_profile
            )
            selected = apply_profile_limits(selected, profile)
            narrowing = profile.name != primary_profile.name
            if (
                selected.backend != profile.backend
                or selected.base_url != profile.base_url
                or selected.reasoning_effort is not None
                or selected.model != (profile.model if narrowing else model)
                or (narrowing and profile.endpoint_scope != "local")
            ):
                raise LLMRouteError(
                    "llm_route_incompatible",
                    "stage route is not qualified for the selected profile",
                )
        elif selected.backend != backend:
            raise LLMRouteError(
                "llm_route_incompatible",
                "review discovery stage cannot switch provider on an admitted route",
            )
        if (
            selected.reasoning_effort is not None
            and selected.backend not in NATIVE_CLI_BACKENDS
            and selected.backend != "ollama-cli"
            and endpoint is not None
            and not supports_first_party_chat_endpoint(endpoint)
        ):
            raise LLMRouteError(
                "llm_route_incompatible",
                "stage reasoning requires first-party OpenAI Chat",
            )
        routes[stage.name] = selected
    return MappingProxyType(routes)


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


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return parsed


def _facade() -> Any:
    assert __package__ is not None
    return sys.modules[__package__]
