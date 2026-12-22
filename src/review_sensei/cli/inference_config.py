"""ReviewSensei CLI subpackage module."""

# mypy: disable-error-code=override

from __future__ import annotations

import argparse
import math
import os
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from ..configuration import (
    BACKEND_DEFAULTS,
    IGNORED_PROVIDER_ENVIRONMENT_SETTINGS,
    load_configuration,
    resolve_inference,
)
from ..errors import ReviewInputError, ReviewSenseiError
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
    validate_profile_provider_match,
)
from ..providers import ProviderSettings
from ..providers.openai_compatible import is_allowlisted_openai_compatible_endpoint
from ..providers.openrouter import (
    OpenRouterRoutingPolicy,
    is_allowlisted_openrouter_endpoint,
)
from ..providers.profiles import get_provider_profile
from ..role_routing import validate_core_role_credentials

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


class _ReviewEnvironment(Mapping[str, str]):
    """Resolve only the credential name selected by the canonical review route."""

    def __getitem__(self, name: str) -> str:
        if name not in _REVIEW_ENVIRON_KEYS:
            raise KeyError(name)
        return os.environ[name]

    def __iter__(self) -> Iterator[str]:
        return (name for name in os.environ if name in _REVIEW_ENVIRON_KEYS)

    def __len__(self) -> int:
        return sum(1 for _ in self)


def _review_environ() -> Mapping[str, str]:
    return _ReviewEnvironment()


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
        config = load_configuration(getattr(args, "config", None))
        if config.is_declared("routing"):
            decision = config.decision
            validate_core_role_credentials(
                cli_base_url if isinstance(cli_base_url, str) else profile.base_url,
                profile.api_key_env if profile.requires_api_key else None,
                decision.endpoint if decision.enabled else None,
                decision.api_key_env if decision.enabled else None,
            )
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
    if configuration.is_declared("routing"):
        decision = configuration.decision
        validate_core_role_credentials(
            args.base_url,
            args.api_key_env
            if resolved.credential_required or cli_api_key_env
            else None,
            decision.endpoint if decision.enabled else None,
            decision.api_key_env if decision.enabled else None,
        )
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
